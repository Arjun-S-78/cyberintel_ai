"""Unit tests for NVD CVE, CISA KEV, and MITRE ATT&CK parsers and HTTP connectors."""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.ingestion.attack import fetch_attack, parse_attack_bundle
from app.ingestion.http import fetch_json
from app.ingestion.kev import fetch_kev, parse_kev_payload
from app.ingestion.nvd import fetch_nvd, parse_nvd_payload
from app.main import app


def _sample_nvd_payload(description: str = "Remote code execution in Example Server.") -> dict:
    return {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "timestamp": "2025-01-15T00:00:00.000",
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2025-0001",
                    "published": "2025-01-10T10:00:00.000",
                    "lastModified": "2025-01-12T12:00:00.000",
                    "vulnStatus": "Analyzed",
                    "descriptions": [
                        {"lang": "es", "value": "Ejecucion remota."},
                        {"lang": "en", "value": description},
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "cvssData": {
                                    "baseScore": 9.8,
                                    "baseSeverity": "CRITICAL",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                },
                            }
                        ]
                    },
                    "weaknesses": [
                        {
                            "type": "Primary",
                            "description": [
                                {"lang": "en", "value": "CWE-94"},
                                {"lang": "en", "value": "NVD-CWE-noinfo"},
                            ],
                        }
                    ],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:example:server:1.0:*:*:*:*:*:*:*",
                                        },
                                        {
                                            "vulnerable": False,
                                            "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*",
                                        },
                                    ]
                                }
                            ]
                        }
                    ],
                    "references": [{"url": "https://example.com/advisory/1"}],
                }
            }
        ],
    }


def _sample_kev_payload(required_action: str = "Apply vendor patch immediately.") -> dict:
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2025.01.15",
        "vulnerabilities": [
            {
                "cveID": "CVE-2025-0001",
                "vendorProject": "Example",
                "product": "Server",
                "vulnerabilityName": "Example Server RCE Vulnerability",
                "dateAdded": "2025-01-11",
                "shortDescription": "Example Server allows unauthenticated RCE.",
                "requiredAction": required_action,
                "dueDate": "2025-02-01",
                "knownRansomwareCampaignUse": "Known",
                "cwes": ["CWE-94"],
            }
        ],
    }


def _sample_attack_bundle(description: str = "Adversaries may abuse PowerShell commands.") -> dict:
    return {
        "type": "bundle",
        "id": "bundle--1234",
        "objects": [
            {"type": "x-mitre-collection", "id": "x-mitre-collection--1", "x_mitre_version": "16.1"},
            {
                "type": "attack-pattern",
                "id": "attack-pattern--1",
                "name": "PowerShell",
                "description": description,
                "created": "2020-01-01T00:00:00.000Z",
                "modified": "2024-06-01T00:00:00.000Z",
                "x_mitre_platforms": ["Windows"],
                "x_mitre_is_subtechnique": True,
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": "T1059.001",
                        "url": "https://attack.mitre.org/techniques/T1059/001",
                    }
                ],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--revoked",
                "name": "Old Technique",
                "revoked": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}],
            },
            {
                "type": "course-of-action",
                "id": "course-of-action--1",
                "name": "Execution Prevention",
                "description": "Block unsigned scripts.",
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": "M1038",
                        "url": "https://attack.mitre.org/mitigations/M1038",
                    }
                ],
            },
            {
                "type": "relationship",
                "id": "relationship--1",
                "relationship_type": "mitigates",
                "source_ref": "course-of-action--1",
                "target_ref": "attack-pattern--1",
            },
        ],
    }


def test_nvd_parser_extracts_metadata_and_deterministic_hash() -> None:
    batch_a = parse_nvd_payload(_sample_nvd_payload(), source_url="https://nvd.example")
    batch_b = parse_nvd_payload(_sample_nvd_payload(), source_url="https://nvd.example")

    assert batch_a.source_version == "2025-01-15T00:00:00.000"
    assert len(batch_a.documents) == 1
    doc = batch_a.documents[0]
    assert doc.external_id == "CVE-2025-0001"
    assert doc.meta["cvss_score"] == 9.8
    assert doc.meta["cvss_severity"] == "CRITICAL"
    assert doc.meta["cwes"] == ["CWE-94"]
    assert doc.meta["products"] == ["example:server"]
    assert len(doc.meta["cpes"]) == 1
    assert doc.compute_content_hash() == batch_b.documents[0].compute_content_hash()

    changed = parse_nvd_payload(_sample_nvd_payload(description="Updated description."))
    assert changed.documents[0].compute_content_hash() != doc.compute_content_hash()


def test_nvd_parser_falls_back_to_cvss_v2() -> None:
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2010-0001",
                    "descriptions": [{"lang": "en", "value": "Legacy flaw."}],
                    "metrics": {
                        "cvssMetricV2": [
                            {
                                "type": "Primary",
                                "baseSeverity": "HIGH",
                                "cvssData": {"baseScore": 7.5, "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P"},
                            }
                        ]
                    },
                }
            }
        ]
    }
    doc = parse_nvd_payload(payload).documents[0]
    assert doc.meta["cvss_version"] == "2.0"
    assert doc.meta["cvss_score"] == 7.5
    assert doc.meta["cvss_severity"] == "HIGH"


def test_fetch_nvd_paginates_and_sends_api_key(tmp_path: Path) -> None:
    seen_headers: list[str | None] = []
    seen_offsets: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers.get("apiKey"))
        start = request.url.params.get("startIndex", "0")
        seen_offsets.append(start)
        if start == "0":
            body = {
                "totalResults": 2,
                "timestamp": "2025-01-15T00:00:00.000",
                "vulnerabilities": [_sample_nvd_payload()["vulnerabilities"][0]],
            }
        else:
            item = json.loads(json.dumps(_sample_nvd_payload()["vulnerabilities"][0]))
            item["cve"]["id"] = "CVE-2025-0002"
            body = {"totalResults": 2, "timestamp": "2025-01-15T00:00:00.000", "vulnerabilities": [item]}
        return httpx.Response(200, json=body)

    settings = Settings(data_dir=str(tmp_path), nvd_api_key="secret-nvd-key", nvd_results_per_page=1)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        batch = fetch_nvd(settings=settings, client=client, request_interval_seconds=0.0)

    assert [d.external_id for d in batch.documents] == ["CVE-2025-0001", "CVE-2025-0002"]
    assert seen_offsets == ["0", "1"]
    assert seen_headers == ["secret-nvd-key", "secret-nvd-key"]
    assert (tmp_path / "raw" / "nvd" / "nvd_page_0.json").exists()


def test_kev_parser_and_fetch(tmp_path: Path) -> None:
    payload = _sample_kev_payload()
    batch = parse_kev_payload(payload, source_url="https://kev.example")
    assert batch.source_version == "2025.01.15"
    assert len(batch.documents) == 1
    doc = batch.documents[0]
    assert doc.source == "kev"
    assert doc.external_id == "CVE-2025-0001"
    assert doc.meta["kev"] is True
    assert doc.meta["vendor_project"] == "Example"

    local_file = tmp_path / "kev.json"
    local_file.write_text(json.dumps(payload), encoding="utf-8")
    loaded = fetch_kev(from_file=local_file)
    assert loaded.documents[0].compute_content_hash() == doc.compute_content_hash()


def test_attack_parser_filters_revoked_and_enriches_mitigations(tmp_path: Path) -> None:
    bundle = _sample_attack_bundle()
    batch = parse_attack_bundle(bundle, source_url="https://attack.example")

    assert batch.source_version == "16.1"
    ids = {d.external_id for d in batch.documents}
    assert ids == {"T1059.001", "M1038"}

    tech = next(d for d in batch.documents if d.external_id == "T1059.001")
    assert tech.meta["tactics"] == ["execution"]
    assert tech.meta["platforms"] == ["Windows"]
    assert tech.meta["mitigations"] == ["M1038 (Execution Prevention)"]
    assert "M1038 (Execution Prevention)" in tech.text

    local_file = tmp_path / "attack.json"
    local_file.write_text(json.dumps(bundle), encoding="utf-8")
    loaded = fetch_attack(from_file=local_file, max_records=1)
    assert len(loaded.documents) == 1


def test_fetch_json_retries_on_429() -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        data = fetch_json("https://example.test/data", client=client, backoff_seconds=0.0)
    assert data == {"ok": True}
    assert attempts == 2


def test_ingestion_api_validates_request_payload() -> None:
    client = TestClient(app)
    res = client.post("/api/ingestion/runs", json={"source": "invalid"})
    assert res.status_code == 422

    res = client.post("/api/ingestion/runs", json={"source": "nvd", "since_days": 999})
    assert res.status_code == 422
