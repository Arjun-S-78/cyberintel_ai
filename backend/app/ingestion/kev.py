"""CISA Known Exploited Vulnerabilities (KEV) connector and normalizer."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import httpx

from app.core.config import Settings, get_settings
from app.ingestion.http import fetch_json, load_json_file, save_raw_json
from app.ingestion.schemas import IngestionBatch, NormalizedDocument, parse_datetime

logger = logging.getLogger(__name__)

KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def parse_kev_entry(entry: dict[str, Any]) -> NormalizedDocument:
    """Convert a single CISA KEV catalog entry into a ``NormalizedDocument``."""
    cve_id = str(entry.get("cveID") or "").strip().upper()
    if not cve_id:
        raise ValueError("KEV entry missing cveID")

    vendor = str(entry.get("vendorProject") or "").strip()
    product = str(entry.get("product") or "").strip()
    vuln_name = str(entry.get("vulnerabilityName") or "").strip()
    short_desc = str(entry.get("shortDescription") or "").strip()
    required_action = str(entry.get("requiredAction") or "").strip()
    date_added = str(entry.get("dateAdded") or "").strip()
    due_date = str(entry.get("dueDate") or "").strip()
    ransomware = str(entry.get("knownRansomwareCampaignUse") or "").strip()
    notes = str(entry.get("notes") or "").strip()
    cwes = sorted({str(c).strip() for c in (entry.get("cwes") or []) if str(c).strip()})

    title = f"{cve_id}: {vuln_name}" if vuln_name else cve_id

    lines = [
        f"CVE ID: {cve_id}",
        "CISA KEV Status: Known Exploited Vulnerability",
    ]
    if vendor or product:
        lines.append(f"Vendor / Product: {vendor} {product}".strip())
    if date_added:
        lines.append(f"Date Added to KEV: {date_added}")
    if due_date:
        lines.append(f"Remediation Due Date: {due_date}")
    if ransomware:
        lines.append(f"Known Ransomware Campaign Use: {ransomware}")
    if cwes:
        lines.append(f"Weaknesses (CWE): {', '.join(cwes)}")
    if short_desc:
        lines.extend(["", "Description:", short_desc])
    if required_action:
        lines.extend(["", "Required Action:", required_action])
    if notes:
        lines.extend(["", "Notes:", notes])

    pub_dt = parse_datetime(date_added)
    meta: dict[str, Any] = {
        "cve_id": cve_id,
        "kev": True,
        "vendor_project": vendor or None,
        "product": product or None,
        "vulnerability_name": vuln_name or None,
        "date_added": date_added or None,
        "due_date": due_date or None,
        "required_action": required_action or None,
        "known_ransomware_campaign_use": ransomware or None,
        "cwes": cwes,
    }

    return NormalizedDocument(
        source="kev",
        external_id=cve_id,
        title=title,
        text="\n".join(lines),
        publication_date=pub_dt,
        source_last_modified=pub_dt,
        url=KEV_CATALOG_URL,
        meta=meta,
    )


def parse_kev_payload(payload: dict[str, Any], *, source_url: str = "") -> IngestionBatch:
    """Parse the CISA KEV JSON catalog into normalized documents."""
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise ValueError("KEV payload missing 'vulnerabilities' list")

    docs: list[NormalizedDocument] = []
    failures = 0
    for entry in vulnerabilities:
        try:
            docs.append(parse_kev_entry(entry))
        except Exception as exc:  # noqa: BLE001
            failures += 1
            logger.warning("Failed to parse KEV entry: %s", exc)

    catalog_version = str(payload.get("catalogVersion")) if payload.get("catalogVersion") else None
    return IngestionBatch(
        source="kev",
        source_url=source_url,
        source_version=catalog_version,
        documents=docs,
        parse_failures=failures,
    )


def fetch_kev(
    *,
    settings: Settings | None = None,
    client: httpx.Client | None = None,
    from_file: Path | None = None,
    max_records: int | None = None,
) -> IngestionBatch:
    """Fetch and normalize the CISA KEV catalog (or a local JSON file)."""
    cfg = settings or get_settings()
    if from_file is not None:
        payload = load_json_file(from_file)
        batch = parse_kev_payload(payload, source_url=str(from_file))
    else:
        payload = fetch_json(
            cfg.kev_feed_url,
            client=client,
            timeout=cfg.ingestion_http_timeout_seconds,
            backoff_seconds=cfg.ingestion_retry_backoff_seconds,
        )
        save_raw_json(cfg.data_dir, "kev", "known_exploited_vulnerabilities.json", payload)
        batch = parse_kev_payload(payload, source_url=cfg.kev_feed_url)

    if max_records is not None:
        batch.documents = batch.documents[:max_records]
    return batch
