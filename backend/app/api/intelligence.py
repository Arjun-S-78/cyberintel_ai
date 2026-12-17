"""API endpoints for cross-source threat correlation and risk posture overview."""
from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.auth import get_authorized_user
from app.db.models import User
from app.db.session import get_db
from app.intelligence import build_correlated_vulnerabilities, build_intelligence_overview, build_threat_graph

router = APIRouter(prefix="/api/intelligence", tags=["intelligence"])


class CorrelatedVulnOut(BaseModel):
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
    mapped_attack: list[dict[str, str]]
    score_breakdown: dict[str, int]
    nvd_url: str | None
    kev_url: str | None


class IntelligenceOverviewOut(BaseModel):
    total_documents: int
    total_unique_cves: int
    kev_exploited_cves: int
    ransomware_linked_cves: int
    source_counts: dict[str, int]
    severity_counts: dict[str, int]
    priority_tier_counts: dict[str, int]
    top_cwes: list[dict[str, object]]
    attack_tactics: list[dict[str, object]]
    prioritized_vulnerabilities: list[CorrelatedVulnOut]


@router.get("/overview", response_model=IntelligenceOverviewOut)
def get_intelligence_overview(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> IntelligenceOverviewOut:
    """Return cross-source threat posture analytics and prioritized CVE-KEV-ATT&CK queue."""
    overview = build_intelligence_overview(db, top_limit=limit)
    overview["prioritized_vulnerabilities"] = [
        CorrelatedVulnOut(**asdict(v)) for v in overview["prioritized_vulnerabilities"]
    ]
    return IntelligenceOverviewOut(**overview)


@router.get("/correlate/{cve_id}", response_model=CorrelatedVulnOut)
def correlate_cve(
    cve_id: str,
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> CorrelatedVulnOut:
    """Return the correlated NVD + CISA KEV + MITRE ATT&CK dossier for a specific CVE."""
    target = cve_id.strip().upper()
    items = build_correlated_vulnerabilities(db)
    match = next((item for item in items if item.cve_id == target), None)
    if match is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"{target} not found in corpus")
    return CorrelatedVulnOut(**asdict(match))


@router.get("/graph")
def get_threat_graph(
    cve_id: str | None = None,
    limit: int = Query(default=5, ge=1, le=20),
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> dict[str, object]:
    """Return interactive threat knowledge graph nodes and edges."""
    return build_threat_graph(db, cve_id=cve_id, limit=limit)
