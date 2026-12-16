"""MITRE ATT&CK (Enterprise STIX 2.1) connector and normalizer."""
from __future__ import annotations

import logging
from collections import defaultdict
from pathlib import Path
from typing import Any

import httpx

from app.core.config import Settings, get_settings
from app.ingestion.http import fetch_json, load_json_file, save_raw_json
from app.ingestion.schemas import IngestionBatch, NormalizedDocument, parse_datetime

logger = logging.getLogger(__name__)

SUPPORTED_STIX_TYPES = {
    "attack-pattern",
    "intrusion-set",
    "malware",
    "tool",
    "course-of-action",
    "x-mitre-tactic",
}

TYPE_LABELS = {
    "attack-pattern": "Technique",
    "intrusion-set": "Threat Group",
    "malware": "Malware",
    "tool": "Tool",
    "course-of-action": "Mitigation",
    "x-mitre-tactic": "Tactic",
}


def _extract_attack_ref(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            ext_id = str(ref["external_id"]).strip()
            url = str(ref.get("url") or "").strip() or None
            return ext_id, url
    return None, None


def _is_active(obj: dict[str, Any]) -> bool:
    return not bool(obj.get("revoked")) and not bool(obj.get("x_mitre_deprecated"))


def _extract_bundle_version(objects: list[dict[str, Any]]) -> str | None:
    for obj in objects:
        if obj.get("type") == "x-mitre-collection" and obj.get("x_mitre_version"):
            return str(obj["x_mitre_version"])
    for obj in objects:
        if obj.get("type") == "x-mitre-matrix" and obj.get("modified"):
            return str(obj["modified"])
    return None


def _build_relationship_indexes(
    objects: list[dict[str, Any]],
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Build deterministic maps from target STIX ID -> sorted mitigation/actor labels."""
    id_to_label: dict[str, str] = {}
    for obj in objects:
        if not _is_active(obj):
            continue
        stix_id = obj.get("id")
        ext_id, _ = _extract_attack_ref(obj)
        name = str(obj.get("name") or "").strip()
        if stix_id and ext_id and name:
            id_to_label[str(stix_id)] = f"{ext_id} ({name})"

    mitigations_by_target: dict[str, set[str]] = defaultdict(set)
    actors_by_target: dict[str, set[str]] = defaultdict(set)

    for obj in objects:
        if obj.get("type") != "relationship" or not _is_active(obj):
            continue
        rel_type = obj.get("relationship_type")
        src = str(obj.get("source_ref") or "")
        tgt = str(obj.get("target_ref") or "")
        src_label = id_to_label.get(src)
        if not src_label or not tgt:
            continue
        if rel_type == "mitigates":
            mitigations_by_target[tgt].add(src_label)
        elif rel_type == "uses":
            actors_by_target[tgt].add(src_label)

    return (
        {k: sorted(v) for k, v in mitigations_by_target.items()},
        {k: sorted(v) for k, v in actors_by_target.items()},
    )


def parse_attack_object(
    obj: dict[str, Any],
    *,
    mitigations: list[str] | None = None,
    used_by: list[str] | None = None,
) -> NormalizedDocument:
    """Convert a single active STIX 2.1 MITRE ATT&CK object into a ``NormalizedDocument``."""
    stix_type = str(obj.get("type") or "").strip()
    if stix_type not in SUPPORTED_STIX_TYPES:
        raise ValueError(f"Unsupported STIX object type: {stix_type}")

    ext_id, url = _extract_attack_ref(obj)
    if not ext_id:
        raise ValueError(f"ATT&CK object {obj.get('id')} missing mitre-attack external_id")

    name = str(obj.get("name") or "").strip() or ext_id
    description = str(obj.get("description") or "").strip() or f"MITRE ATT&CK {name} ({ext_id})."
    tactics = sorted(
        {
            str(phase["phase_name"]).strip()
            for phase in (obj.get("kill_chain_phases") or [])
            if phase.get("kill_chain_name") == "mitre-attack" and phase.get("phase_name")
        }
    )
    platforms = sorted({str(p).strip() for p in (obj.get("x_mitre_platforms") or []) if str(p).strip()})
    data_sources = sorted({str(d).strip() for d in (obj.get("x_mitre_data_sources") or []) if str(d).strip()})
    detection = str(obj.get("x_mitre_detection") or "").strip()
    aliases = sorted({str(a).strip() for a in (obj.get("aliases") or obj.get("x_mitre_aliases") or []) if str(a).strip()})
    is_subtechnique = bool(obj.get("x_mitre_is_subtechnique", False))

    kind_label = TYPE_LABELS[stix_type]
    title = f"{ext_id}: {name}"

    lines = [
        f"ATT&CK ID: {ext_id}",
        f"Type: {kind_label}",
        f"Name: {name}",
    ]
    if tactics:
        lines.append(f"Tactics: {', '.join(tactics)}")
    if platforms:
        lines.append(f"Platforms: {', '.join(platforms)}")
    if aliases:
        lines.append(f"Aliases: {', '.join(aliases)}")
    if data_sources:
        lines.append(f"Data Sources: {', '.join(data_sources)}")
    lines.extend(["", "Description:", description])
    if detection:
        lines.extend(["", "Detection:", detection])
    if mitigations:
        lines.extend(["", f"Mitigations: {', '.join(mitigations)}"])
    if used_by:
        lines.extend(["", f"Used By: {', '.join(used_by)}"])

    meta: dict[str, Any] = {
        "attack_id": ext_id,
        "stix_id": obj.get("id"),
        "stix_type": stix_type,
        "entity_type": kind_label.lower(),
        "name": name,
        "is_subtechnique": is_subtechnique,
        "tactics": tactics,
        "platforms": platforms,
        "data_sources": data_sources,
        "aliases": aliases,
        "mitigations": mitigations or [],
        "used_by": used_by or [],
    }

    return NormalizedDocument(
        source="attack",
        external_id=ext_id,
        title=title,
        text="\n".join(lines),
        publication_date=parse_datetime(obj.get("created")),
        source_last_modified=parse_datetime(obj.get("modified")),
        url=url,
        meta=meta,
    )


def parse_attack_bundle(payload: dict[str, Any], *, source_url: str = "") -> IngestionBatch:
    """Parse a MITRE ATT&CK STIX 2.1 bundle into normalized documents."""
    objects = payload.get("objects")
    if not isinstance(objects, list):
        raise ValueError("ATT&CK STIX bundle missing 'objects' list")

    mitigations_map, actors_map = _build_relationship_indexes(objects)
    docs: list[NormalizedDocument] = []
    failures = 0

    for obj in objects:
        if obj.get("type") not in SUPPORTED_STIX_TYPES or not _is_active(obj):
            continue
        ext_id, _ = _extract_attack_ref(obj)
        if not ext_id:
            continue
        stix_id = str(obj.get("id") or "")
        try:
            docs.append(
                parse_attack_object(
                    obj,
                    mitigations=mitigations_map.get(stix_id),
                    used_by=actors_map.get(stix_id),
                )
            )
        except Exception as exc:  # noqa: BLE001
            failures += 1
            logger.warning("Failed to parse ATT&CK object %s: %s", stix_id or ext_id, exc)

    return IngestionBatch(
        source="attack",
        source_url=source_url,
        source_version=_extract_bundle_version(objects),
        documents=docs,
        parse_failures=failures,
    )


def fetch_attack(
    *,
    settings: Settings | None = None,
    client: httpx.Client | None = None,
    from_file: Path | None = None,
    max_records: int | None = None,
) -> IngestionBatch:
    """Fetch and normalize the MITRE ATT&CK Enterprise STIX 2.1 bundle."""
    cfg = settings or get_settings()
    if from_file is not None:
        payload = load_json_file(from_file)
        batch = parse_attack_bundle(payload, source_url=str(from_file))
    else:
        payload = fetch_json(
            cfg.attack_stix_url,
            client=client,
            timeout=cfg.ingestion_http_timeout_seconds,
            backoff_seconds=cfg.ingestion_retry_backoff_seconds,
        )
        save_raw_json(cfg.data_dir, "attack", "enterprise-attack.json", payload)
        batch = parse_attack_bundle(payload, source_url=cfg.attack_stix_url)

    if max_records is not None:
        batch.documents = batch.documents[:max_records]
    return batch
