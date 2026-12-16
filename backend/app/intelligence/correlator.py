"""Cross-source threat correlation (NVD + CISA KEV + MITRE ATT&CK) and priority risk scoring."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Document

# Defensive CWE -> MITRE ATT&CK technique mapping for cross-framework correlation.
CWE_TO_ATTACK_MAP: dict[str, list[str]] = {
    "CWE-78": ["T1059", "T1059.001", "T1190"],
    "CWE-79": ["T1189", "T1190"],
    "CWE-89": ["T1190"],
    "CWE-94": ["T1059", "T1059.001", "T1190"],
    "CWE-119": ["T1190", "T1203"],
    "CWE-287": ["T1078", "T1190"],
    "CWE-306": ["T1078", "T1190"],
    "CWE-502": ["T1059", "T1190"],
    "CWE-787": ["T1190", "T1203"],
    "CWE-862": ["T1078", "T1068"],
}


@dataclass(slots=True)
class CorrelatedVulnerability:
    cve_id: str
    title: str
    risk_score: int
    priority_tier: str
    cvss_score: float | None
    cvss_severity: str | None
    in_kev: bool
    ransomware_use: str | None
    due_date: str | None
    required_action: str | None
    cwes: list[str]
    products: list[str]
    mapped_attack: list[dict[str, str]] = field(default_factory=list)
    score_breakdown: dict[str, int] = field(default_factory=dict)
    nvd_url: str | None = None
    kev_url: str | None = None


def compute_risk_score(
    *,
    cvss_score: float | None,
    in_kev: bool,
    ransomware_use: str | None,
    mapped_attack_count: int,
) -> tuple[int, str, dict[str, int]]:
    """Compute deterministic 0-100 threat priority score and SLA tier."""
    cvss_pts = round(min(10.0, max(0.0, float(cvss_score or 0.0))) * 4.0)  # max 40
    kev_pts = 30 if in_kev else 0
    ransom_pts = 15 if (ransomware_use or "").strip().lower() == "known" else 0
    attack_pts = min(15, mapped_attack_count * 5) if mapped_attack_count > 0 else 0

    total = min(100, cvss_pts + kev_pts + ransom_pts + attack_pts)
    if total >= 80:
        tier = "P0-CRITICAL"
    elif total >= 60:
        tier = "P1-HIGH"
    elif total >= 35:
        tier = "P2-MEDIUM"
    else:
        tier = "P3-LOW"

    return total, tier, {
        "cvss": cvss_pts,
        "kev_active_exploit": kev_pts,
        "ransomware": ransom_pts,
        "attack_exposure": attack_pts,
    }


def _find_mapped_attack(
    cwes: list[str],
    attack_by_id: dict[str, Document],
    attack_docs: list[Document],
    desc_text: str,
) -> list[dict[str, str]]:
    matched_ids: list[str] = []
    for cwe in cwes:
        for tid in CWE_TO_ATTACK_MAP.get(cwe.upper(), []):
            if tid in attack_by_id and tid not in matched_ids:
                matched_ids.append(tid)

    lowered = desc_text.lower()
    for doc in attack_docs:
        if doc.external_id in matched_ids:
            continue
        name = str((doc.meta or {}).get("name") or "").strip().lower()
        if len(name) >= 5 and name in lowered:
            matched_ids.append(doc.external_id)

    results: list[dict[str, str]] = []
    for ext_id in matched_ids[:6]:
        doc = attack_by_id.get(ext_id)
        if doc is None:
            continue
        meta = doc.meta or {}
        results.append(
            {
                "external_id": doc.external_id,
                "name": str(meta.get("name") or doc.title),
                "entity_type": str(meta.get("entity_type") or "technique"),
                "tactics": ", ".join(meta.get("tactics") or []),
                "url": doc.url or "",
            }
        )
    return results


def build_correlated_vulnerabilities(session: Session) -> list[CorrelatedVulnerability]:
    """Correlate all NVD, CISA KEV, and MITRE ATT&CK documents into prioritized dossiers."""
    docs = list(session.scalars(select(Document)).all())
    nvd_by_cve = {d.external_id: d for d in docs if d.source == "nvd"}
    kev_by_cve = {d.external_id: d for d in docs if d.source == "kev"}
    attack_docs = [d for d in docs if d.source == "attack"]
    attack_by_id = {d.external_id: d for d in attack_docs}

    all_cves = sorted(set(nvd_by_cve) | set(kev_by_cve))
    correlated: list[CorrelatedVulnerability] = []

    for cve_id in all_cves:
        nvd_doc = nvd_by_cve.get(cve_id)
        kev_doc = kev_by_cve.get(cve_id)
        nvd_meta = (nvd_doc.meta if nvd_doc else {}) or {}
        kev_meta = (kev_doc.meta if kev_doc else {}) or {}

        cvss_score = nvd_meta.get("cvss_score")
        cvss_severity = nvd_meta.get("cvss_severity")
        in_kev = kev_doc is not None
        ransomware = kev_meta.get("known_ransomware_campaign_use")
        due_date = kev_meta.get("due_date")
        required_action = kev_meta.get("required_action")

        cwes = sorted(set((nvd_meta.get("cwes") or []) + (kev_meta.get("cwes") or [])))
        products = list(nvd_meta.get("products") or [])
        if not products and (kev_meta.get("vendor_project") or kev_meta.get("product")):
            vendor = str(kev_meta.get("vendor_project") or "").strip()
            prod = str(kev_meta.get("product") or "").strip()
            products = [f"{vendor}:{prod}".strip(":")]

        combined_text = "\n".join(part for part in (nvd_doc.text if nvd_doc else "", kev_doc.text if kev_doc else "") if part)
        mapped_attack = _find_mapped_attack(cwes, attack_by_id, attack_docs, combined_text)
        score, tier, breakdown = compute_risk_score(
            cvss_score=cvss_score,
            in_kev=in_kev,
            ransomware_use=ransomware,
            mapped_attack_count=len(mapped_attack),
        )

        title = (nvd_doc.title if nvd_doc else None) or (kev_doc.title if kev_doc else cve_id)
        correlated.append(
            CorrelatedVulnerability(
                cve_id=cve_id,
                title=title,
                risk_score=score,
                priority_tier=tier,
                cvss_score=float(cvss_score) if cvss_score is not None else None,
                cvss_severity=str(cvss_severity) if cvss_severity else None,
                in_kev=in_kev,
                ransomware_use=str(ransomware) if ransomware else None,
                due_date=str(due_date) if due_date else None,
                required_action=str(required_action) if required_action else None,
                cwes=cwes,
                products=products,
                mapped_attack=mapped_attack,
                score_breakdown=breakdown,
                nvd_url=nvd_doc.url if nvd_doc else None,
                kev_url=kev_doc.url if kev_doc else None,
            )
        )

    correlated.sort(key=lambda item: (item.risk_score, item.cvss_score or 0.0, item.cve_id), reverse=True)
    return correlated


def build_intelligence_overview(session: Session, *, top_limit: int = 20) -> dict[str, Any]:
    """Compute corpus-wide threat posture analytics and top prioritized vulnerabilities."""
    docs = list(session.scalars(select(Document)).all())
    source_counts = Counter(d.source for d in docs)
    correlated = build_correlated_vulnerabilities(session)

    severity_counts = Counter((c.cvss_severity or "UNKNOWN") for c in correlated)
    tier_counts = Counter(c.priority_tier for c in correlated)
    cwe_counts: Counter[str] = Counter()
    tactic_counts: Counter[str] = Counter()

    for c in correlated:
        for cwe in c.cwes:
            cwe_counts[cwe] += 1
    for d in docs:
        if d.source == "attack":
            for tactic in (d.meta or {}).get("tactics") or []:
                tactic_counts[str(tactic)] += 1

    kev_count = sum(1 for c in correlated if c.in_kev)
    ransomware_count = sum(1 for c in correlated if (c.ransomware_use or "").lower() == "known")

    return {
        "total_documents": len(docs),
        "total_unique_cves": len(correlated),
        "kev_exploited_cves": kev_count,
        "ransomware_linked_cves": ransomware_count,
        "source_counts": dict(source_counts),
        "severity_counts": dict(severity_counts),
        "priority_tier_counts": dict(tier_counts),
        "top_cwes": [{"cwe": k, "count": v} for k, v in cwe_counts.most_common(8)],
        "attack_tactics": [{"tactic": k, "count": v} for k, v in tactic_counts.most_common(10)],
        "prioritized_vulnerabilities": correlated[:top_limit],
    }
