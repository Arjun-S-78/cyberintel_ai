"""NVD CVE API v2.0 connector and normalizer."""
from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from app.core.config import Settings, get_settings
from app.ingestion.http import fetch_json, load_json_file, save_raw_json
from app.ingestion.schemas import IngestionBatch, NormalizedDocument, parse_datetime

logger = logging.getLogger(__name__)

NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{cve_id}"
_MAX_CPES_IN_TEXT = 25
_MAX_CPES_IN_META = 50
_MAX_REFS_IN_META = 20


def _dedupe_preserve_order(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in values:
        cleaned = item.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def _extract_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions") or []
    english = [d.get("value", "").strip() for d in descriptions if d.get("lang") == "en" and d.get("value")]
    if english:
        return "\n\n".join(_dedupe_preserve_order(english))
    fallback = [d.get("value", "").strip() for d in descriptions if d.get("value")]
    return "\n\n".join(_dedupe_preserve_order(fallback))


def _extract_cvss(cve: dict[str, Any]) -> dict[str, Any]:
    metrics = cve.get("metrics") or {}
    for key, version_label in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        data = primary.get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or primary.get("baseSeverity")
        vector = data.get("vectorString")
        return {
            "cvss_version": version_label,
            "cvss_score": float(score) if score is not None else None,
            "cvss_severity": str(severity).upper() if severity else None,
            "cvss_vector": str(vector) if vector else None,
        }
    return {
        "cvss_version": None,
        "cvss_score": None,
        "cvss_severity": None,
        "cvss_vector": None,
    }


def _extract_cwes(cve: dict[str, Any]) -> list[str]:
    cwes: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            if desc.get("lang") == "en" and desc.get("value"):
                val = str(desc["value"]).strip()
                if val and val != "NVD-CWE-noinfo":
                    cwes.append(val)
    return sorted(set(cwes))


def _extract_cpes_and_products(cve: dict[str, Any]) -> tuple[list[str], list[str]]:
    cpes: list[str] = []
    products: list[str] = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if match.get("vulnerable") is False:
                    continue
                criteria = str(match.get("criteria") or "").strip()
                if not criteria:
                    continue
                cpes.append(criteria)
                parts = criteria.split(":")
                if len(parts) >= 5 and parts[3] not in {"", "*"} and parts[4] not in {"", "*"}:
                    products.append(f"{parts[3]}:{parts[4]}")
    return sorted(set(cpes)), sorted(set(products))


def _extract_references(cve: dict[str, Any]) -> list[str]:
    refs = [str(ref.get("url") or "").strip() for ref in cve.get("references") or []]
    return sorted(set(r for r in refs if r))


def parse_nvd_cve(entry: dict[str, Any]) -> NormalizedDocument:
    """Convert a single NVD API 2.0 vulnerability item into a ``NormalizedDocument``."""
    cve = entry.get("cve") if isinstance(entry.get("cve"), dict) else entry
    cve_id = str(cve.get("id") or "").strip()
    if not cve_id:
        raise ValueError("NVD entry missing cve.id")

    description = _extract_description(cve)
    if not description:
        description = f"No description provided for {cve_id}."

    cvss = _extract_cvss(cve)
    cwes = _extract_cwes(cve)
    cpes, products = _extract_cpes_and_products(cve)
    references = _extract_references(cve)
    vuln_status = cve.get("vulnStatus")
    published = parse_datetime(cve.get("published"))
    last_modified = parse_datetime(cve.get("lastModified"))
    url = NVD_DETAIL_URL.format(cve_id=cve_id)

    first_sentence = description.splitlines()[0].split(". ")[0].strip()
    if len(first_sentence) > 140:
        first_sentence = first_sentence[:137].rstrip() + "..."
    title = f"{cve_id}: {first_sentence}" if first_sentence else cve_id

    lines = [f"CVE ID: {cve_id}"]
    if vuln_status:
        lines.append(f"Status: {vuln_status}")
    if cvss["cvss_score"] is not None:
        cvss_line = f"CVSS v{cvss['cvss_version']}: {cvss['cvss_score']}"
        if cvss["cvss_severity"]:
            cvss_line += f" ({cvss['cvss_severity']})"
        if cvss["cvss_vector"]:
            cvss_line += f" {cvss['cvss_vector']}"
        lines.append(cvss_line)
    if cwes:
        lines.append(f"Weaknesses (CWE): {', '.join(cwes)}")
    if products:
        lines.append(f"Affected Products: {', '.join(products[:_MAX_CPES_IN_TEXT])}")
    lines.append("")
    lines.append("Description:")
    lines.append(description)
    if cpes:
        lines.append("")
        lines.append("Affected CPEs:")
        lines.extend(cpes[:_MAX_CPES_IN_TEXT])
    if references:
        lines.append("")
        lines.append("References:")
        lines.extend(references[:_MAX_REFS_IN_META])

    meta: dict[str, Any] = {
        "cve_id": cve_id,
        "vuln_status": vuln_status,
        "cvss_version": cvss["cvss_version"],
        "cvss_score": cvss["cvss_score"],
        "cvss_severity": cvss["cvss_severity"],
        "cvss_vector": cvss["cvss_vector"],
        "cwes": cwes,
        "products": products[:_MAX_CPES_IN_META],
        "cpes": cpes[:_MAX_CPES_IN_META],
        "references": references[:_MAX_REFS_IN_META],
    }

    return NormalizedDocument(
        source="nvd",
        external_id=cve_id,
        title=title,
        text="\n".join(lines),
        publication_date=published,
        source_last_modified=last_modified,
        url=url,
        meta=meta,
    )


def parse_nvd_payload(payload: dict[str, Any], *, source_url: str = "") -> IngestionBatch:
    """Parse an NVD CVE API v2.0 JSON payload into normalized documents."""
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("NVD payload missing 'vulnerabilities' list")

    docs: list[NormalizedDocument] = []
    failures = 0
    for item in vulnerabilities:
        try:
            docs.append(parse_nvd_cve(item))
        except Exception as exc:  # noqa: BLE001
            failures += 1
            logger.warning("Failed to parse NVD item: %s", exc)

    source_version = str(payload.get("timestamp")) if payload.get("timestamp") else None
    return IngestionBatch(
        source="nvd",
        source_url=source_url,
        source_version=source_version,
        documents=docs,
        parse_failures=failures,
    )


def _format_nvd_timestamp(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def fetch_nvd(
    *,
    settings: Settings | None = None,
    client: httpx.Client | None = None,
    from_file: Path | None = None,
    cve_id: str | None = None,
    since_days: int | None = None,
    max_records: int | None = None,
    request_interval_seconds: float | None = None,
) -> IngestionBatch:
    """Fetch and normalize CVEs from NVD API v2.0 (or a local JSON snapshot)."""
    cfg = settings or get_settings()
    if from_file is not None:
        payload = load_json_file(from_file)
        batch = parse_nvd_payload(payload, source_url=str(from_file))
        if max_records is not None:
            batch.documents = batch.documents[:max_records]
        return batch

    api_key = cfg.nvd_api_key.get_secret_value() if cfg.nvd_api_key else None
    headers = {"apiKey": api_key} if api_key else None
    delay = (
        request_interval_seconds
        if request_interval_seconds is not None
        else (0.65 if api_key else 6.1)
    )

    base_params: dict[str, Any] = {}
    if cve_id:
        base_params["cveId"] = cve_id.strip().upper()
    if since_days is not None:
        if since_days <= 0 or since_days > 120:
            raise ValueError("since_days must be between 1 and 120 for NVD API v2.0")
        now = datetime.now(timezone.utc)
        base_params["lastModStartDate"] = _format_nvd_timestamp(now - timedelta(days=since_days))
        base_params["lastModEndDate"] = _format_nvd_timestamp(now)

    page_size = min(cfg.nvd_results_per_page, max_records) if max_records else cfg.nvd_results_per_page
    start_index = 0
    all_docs: list[NormalizedDocument] = []
    total_failures = 0
    latest_timestamp: str | None = None
    page_num = 0

    while True:
        params = {**base_params, "startIndex": start_index, "resultsPerPage": page_size}
        if page_num > 0 and delay > 0:
            time.sleep(delay)

        payload = fetch_json(
            cfg.nvd_api_url,
            client=client,
            params=params,
            headers=headers,
            timeout=cfg.ingestion_http_timeout_seconds,
            backoff_seconds=cfg.ingestion_retry_backoff_seconds,
        )
        save_raw_json(cfg.data_dir, "nvd", f"nvd_page_{start_index}.json", payload)

        batch = parse_nvd_payload(payload, source_url=cfg.nvd_api_url)
        if batch.source_version:
            latest_timestamp = batch.source_version
        all_docs.extend(batch.documents)
        total_failures += batch.parse_failures

        if max_records is not None and len(all_docs) >= max_records:
            all_docs = all_docs[:max_records]
            break

        total_results = int(payload.get("totalResults") or 0)
        returned_count = len(payload.get("vulnerabilities") or [])
        start_index += returned_count
        page_num += 1

        if returned_count == 0 or start_index >= total_results:
            break
        if max_records is not None:
            page_size = min(cfg.nvd_results_per_page, max_records - len(all_docs))

    return IngestionBatch(
        source="nvd",
        source_url=cfg.nvd_api_url,
        source_version=latest_timestamp,
        documents=all_docs,
        parse_failures=total_failures,
    )
