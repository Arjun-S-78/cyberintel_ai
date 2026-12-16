"""Cross-source threat intelligence correlation and risk scoring package."""
from app.intelligence.correlator import (
    CorrelatedVulnerability,
    build_correlated_vulnerabilities,
    build_intelligence_overview,
    compute_risk_score,
)

__all__ = [
    "CorrelatedVulnerability",
    "build_correlated_vulnerabilities",
    "build_intelligence_overview",
    "compute_risk_score",
]
