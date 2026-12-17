"""API endpoints for passive SBOM / dependency exposure matching."""
from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth import get_authorized_user, record_audit_log
from app.db.models import User
from app.db.session import get_db
from app.exposure import analyze_exposure

router = APIRouter(prefix="/api/exposure", tags=["exposure"])


class AnalyzeExposureRequest(BaseModel):
    filename: str | None = Field(default="requirements.txt", max_length=128)
    content: str = Field(min_length=1, max_length=200000)


class ExposureFindingOut(BaseModel):
    package: str
    detected_version: str | None
    cve_id: str
    title: str
    risk_score: int
    priority_tier: str
    cvss_score: float | None
    in_kev: bool
    ransomware_use: str | None
    due_date: str | None
    required_action: str | None
    mapped_attack: list[dict[str, str]]
    nvd_url: str | None


class ExposureReportOut(BaseModel):
    format_detected: str
    packages_parsed: int
    matched_packages: list[str]
    unmatched_packages: list[str]
    overall_exposure_score: int
    findings: list[ExposureFindingOut]


@router.post("/analyze", response_model=ExposureReportOut)
def analyze_manifest_exposure(
    payload: AnalyzeExposureRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_authorized_user),
) -> ExposureReportOut:
    """Passively match uploaded dependencies/SBOM against ingested NVD/KEV/ATT&CK intel."""
    report = analyze_exposure(db, content=payload.content, filename=payload.filename)
    report["findings"] = [ExposureFindingOut(**asdict(f)) for f in report["findings"]]
    record_audit_log(
        db,
        action="exposure_scan",
        user=current_user,
        details={
            "filename": payload.filename,
            "packages_parsed": report["packages_parsed"],
            "findings": len(report["findings"]),
        },
        request=request,
    )
    return ExposureReportOut(**report)
