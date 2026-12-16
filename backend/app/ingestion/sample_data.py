"""Curated sample NVD, CISA KEV, and MITRE ATT&CK payloads for offline/quick-start evaluation."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import IngestionRun
from app.ingestion.attack import parse_attack_bundle
from app.ingestion.kev import parse_kev_payload
from app.ingestion.nvd import parse_nvd_payload
from app.ingestion.service import create_ingestion_run
from app.ingestion.store import persist_batch
from app.processing import process_documents
from app.vector_store import QdrantStore, index_chunks

SAMPLE_NVD_PAYLOAD: dict[str, Any] = {
    "timestamp": "2025-02-01T00:00:00.000",
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-44228",
                "published": "2021-12-10T10:15:00.000",
                "lastModified": "2024-05-01T00:00:00.000",
                "vulnStatus": "Analyzed",
                "descriptions": [
                    {
                        "lang": "en",
                        "value": "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints, enabling remote code execution.",
                    }
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "type": "Primary",
                            "cvssData": {
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            },
                        }
                    ]
                },
                "weaknesses": [{"type": "Primary", "description": [{"lang": "en", "value": "CWE-502"}]}],
                "configurations": [
                    {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"}]}]}
                ],
                "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}],
            }
        },
        {
            "cve": {
                "id": "CVE-2023-34362",
                "published": "2023-06-02T14:15:00.000",
                "lastModified": "2024-03-10T00:00:00.000",
                "vulnStatus": "Analyzed",
                "descriptions": [
                    {
                        "lang": "en",
                        "value": "In Progress MOVEit Transfer before 2021.0.6, a SQL injection vulnerability has been found in the MOVEit Transfer web application that could allow an unauthenticated attacker to gain access to the database.",
                    }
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
                "weaknesses": [{"type": "Primary", "description": [{"lang": "en", "value": "CWE-89"}]}],
                "configurations": [
                    {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:progress:moveit_transfer:2022.1.0:*:*:*:*:*:*:*"}]}]}
                ],
                "references": [{"url": "https://community.progress.com/s/article/MOVEit-Transfer-Critical-Vulnerability"}],
            }
        },
        {
            "cve": {
                "id": "CVE-2023-4966",
                "published": "2023-10-10T16:15:00.000",
                "lastModified": "2024-02-15T00:00:00.000",
                "vulnStatus": "Analyzed",
                "descriptions": [
                    {
                        "lang": "en",
                        "value": "Sensitive information disclosure (Citrix Bleed) in NetScaler ADC and NetScaler Gateway when configured as a Gateway or AAA virtual server, allowing session token hijacking via buffer over-read.",
                    }
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "type": "Primary",
                            "cvssData": {
                                "baseScore": 9.4,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
                            },
                        }
                    ]
                },
                "weaknesses": [{"type": "Primary", "description": [{"lang": "en", "value": "CWE-119"}]}],
                "configurations": [
                    {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:citrix:netscaler_adc:13.1:*:*:*:*:*:*:*"}]}]}
                ],
                "references": [{"url": "https://support.citrix.com/article/CTX579459"}],
            }
        },
        {
            "cve": {
                "id": "CVE-2024-21762",
                "published": "2024-02-09T18:15:00.000",
                "lastModified": "2024-04-20T00:00:00.000",
                "vulnStatus": "Analyzed",
                "descriptions": [
                    {
                        "lang": "en",
                        "value": "An out-of-bounds write vulnerability in Fortinet FortiOS SSL VPN may allow a remote unauthenticated attacker to execute arbitrary code via specially crafted HTTP requests.",
                    }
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
                "weaknesses": [{"type": "Primary", "description": [{"lang": "en", "value": "CWE-787"}]}],
                "configurations": [
                    {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:o:fortinet:fortios:7.4.2:*:*:*:*:*:*:*"}]}]}
                ],
                "references": [{"url": "https://fortiguard.com/psirt/FG-IR-24-015"}],
            }
        },
    ],
}

SAMPLE_KEV_PAYLOAD: dict[str, Any] = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2025.02.01-sample",
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j2",
            "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
            "dateAdded": "2021-12-10",
            "shortDescription": "Apache Log4j2 contains a remote code execution vulnerability via JNDI lookup.",
            "requiredAction": "Apply updates per vendor instructions or mitigate by disabling JNDI lookups.",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known",
            "cwes": ["CWE-502"],
        },
        {
            "cveID": "CVE-2023-34362",
            "vendorProject": "Progress",
            "product": "MOVEit Transfer",
            "vulnerabilityName": "Progress MOVEit Transfer SQL Injection Vulnerability",
            "dateAdded": "2023-06-02",
            "shortDescription": "Progress MOVEit Transfer contains a SQL injection vulnerability exploited by Cl0p ransomware.",
            "requiredAction": "Apply vendor security patches and audit unauthorized files and accounts.",
            "dueDate": "2023-06-23",
            "knownRansomwareCampaignUse": "Known",
            "cwes": ["CWE-89"],
        },
        {
            "cveID": "CVE-2023-4966",
            "vendorProject": "Citrix",
            "product": "NetScaler ADC and NetScaler Gateway",
            "vulnerabilityName": "Citrix NetScaler ADC and Gateway Buffer Overflow Vulnerability",
            "dateAdded": "2023-10-18",
            "shortDescription": "Citrix Bleed allows unauthenticated session token disclosure and hijacking.",
            "requiredAction": "Apply patched firmware and terminate all active and persistent sessions.",
            "dueDate": "2023-11-08",
            "knownRansomwareCampaignUse": "Known",
            "cwes": ["CWE-119"],
        },
        {
            "cveID": "CVE-2024-21762",
            "vendorProject": "Fortinet",
            "product": "FortiOS",
            "vulnerabilityName": "Fortinet FortiOS Out-of-Bounds Write Vulnerability",
            "dateAdded": "2024-02-09",
            "shortDescription": "FortiOS SSL VPN out-of-bounds write allows unauthenticated remote code execution.",
            "requiredAction": "Upgrade FortiOS to patched release or disable SSL VPN until patched.",
            "dueDate": "2024-02-16",
            "knownRansomwareCampaignUse": "Unknown",
            "cwes": ["CWE-787"],
        },
    ],
}

SAMPLE_ATTACK_BUNDLE: dict[str, Any] = {
    "type": "bundle",
    "id": "bundle--sample-attack",
    "objects": [
        {"type": "x-mitre-collection", "id": "x-mitre-collection--sample", "x_mitre_version": "16.1-sample"},
        {
            "type": "attack-pattern",
            "id": "attack-pattern--t1190",
            "name": "Exploit Public-Facing Application",
            "description": "Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network, including SQL injection, JNDI injection, or SSL VPN buffer overflows.",
            "created": "2018-04-18T17:59:24.739Z",
            "modified": "2024-04-01T00:00:00.000Z",
            "x_mitre_platforms": ["Linux", "Network", "Windows"],
            "x_mitre_detection": "Monitor application logs and web application firewall alerts for anomalous HTTP payloads and unexpected child processes.",
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}],
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1190", "url": "https://attack.mitre.org/techniques/T1190"}
            ],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--t1059-001",
            "name": "PowerShell",
            "description": "Adversaries may abuse PowerShell commands and scripts for execution, encoded command payloads, and downloading second-stage tooling.",
            "created": "2017-05-31T21:30:00.000Z",
            "modified": "2024-04-01T00:00:00.000Z",
            "x_mitre_platforms": ["Windows"],
            "x_mitre_is_subtechnique": True,
            "x_mitre_detection": "Enable PowerShell Script Block Logging (Event ID 4104) and inspect process creation for encoded commands.",
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1059.001", "url": "https://attack.mitre.org/techniques/T1059/001"}
            ],
        },
        {
            "type": "attack-pattern",
            "id": "attack-pattern--t1078",
            "name": "Valid Accounts",
            "description": "Adversaries may obtain and abuse credentials or hijacked session tokens of existing accounts to gain Initial Access, Persistence, or Privilege Escalation.",
            "created": "2017-05-31T21:30:00.000Z",
            "modified": "2024-04-01T00:00:00.000Z",
            "x_mitre_platforms": ["Identity Provider", "Linux", "Windows"],
            "x_mitre_detection": "Monitor authentication logs for impossible travel, anomalous session token reuse, and out-of-hours VPN logins.",
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "initial-access"},
                {"kill_chain_name": "mitre-attack", "phase_name": "persistence"},
            ],
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1078", "url": "https://attack.mitre.org/techniques/T1078"}
            ],
        },
        {
            "type": "course-of-action",
            "id": "course-of-action--m1048",
            "name": "Application Isolation and Sandboxing",
            "description": "Restrict execution of code to a virtual environment or sandboxed container on or in transit to an endpoint system to limit exploit impact.",
            "created": "2019-06-11T00:00:00.000Z",
            "modified": "2024-04-01T00:00:00.000Z",
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "M1048", "url": "https://attack.mitre.org/mitigations/M1048"}
            ],
        },
        {
            "type": "relationship",
            "id": "relationship--m1048-t1190",
            "relationship_type": "mitigates",
            "source_ref": "course-of-action--m1048",
            "target_ref": "attack-pattern--t1190",
        },
    ],
}


def load_sample_corpus(
    session: Session,
    *,
    settings: Settings | None = None,
    index_vectors: bool = True,
) -> dict[str, Any]:
    """Ingest curated NVD, KEV, and ATT&CK sample records, chunk, and index into Qdrant."""
    cfg = settings or get_settings()
    batches = [
        ("nvd", parse_nvd_payload(SAMPLE_NVD_PAYLOAD, source_url="sample://nvd")),
        ("kev", parse_kev_payload(SAMPLE_KEV_PAYLOAD, source_url="sample://kev")),
        ("attack", parse_attack_bundle(SAMPLE_ATTACK_BUNDLE, source_url="sample://attack")),
    ]

    runs: list[IngestionRun] = []
    for source, batch in batches:
        run = create_ingestion_run(session, source)
        persist_batch(session, batch, run)
        run.status = "succeeded"
        run.finished_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(run)
        runs.append(run)

    proc = process_documents(session, settings=cfg)
    chunks_indexed = 0
    if index_vectors:
        store = QdrantStore(cfg.qdrant_url, cfg.qdrant_collection)
        if proc.deleted_chunk_ids:
            store.delete_points(proc.deleted_chunk_ids)
        idx = index_chunks(session, store=store, settings=cfg)
        chunks_indexed = idx.chunks_indexed

    return {
        "runs": runs,
        "documents_scanned": proc.documents_scanned,
        "chunks_created": proc.chunks_created,
        "chunks_indexed": chunks_indexed,
    }
