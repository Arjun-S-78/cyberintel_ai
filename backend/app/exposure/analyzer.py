"""Passive SBOM / dependency manifest parser and threat exposure matcher (no active scanning)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app.intelligence import CorrelatedVulnerability, build_correlated_vulnerabilities

_REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-\[\]]+)\s*(?:[=<>!~]=?\s*([^\s;#]+))?")


@dataclass(slots=True)
class ParsedPackage:
    name: str
    version: str | None = None


@dataclass(slots=True)
class ExposureFinding:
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
    mapped_attack: list[dict[str, str]] = field(default_factory=list)
    nvd_url: str | None = None


def parse_manifest(content: str, *, filename: str | None = None) -> tuple[str, list[ParsedPackage]]:
    """Parse ``requirements.txt``, ``package.json``, CycloneDX JSON, or plain package lists."""
    text = content.strip()
    if not text:
        return "empty", []

    lower_name = (filename or "").lower()
    if text.startswith("{") or lower_name.endswith(".json"):
        try:
            data = json.loads(text)
            if isinstance(data, dict) and isinstance(data.get("components"), list):
                pkgs: list[ParsedPackage] = []
                for comp in data["components"]:
                    name = str(comp.get("name") or "").strip()
                    ver = str(comp.get("version") or "").strip() or None
                    if name:
                        pkgs.append(ParsedPackage(name=name, version=ver))
                return "cyclonedx", pkgs
            if isinstance(data, dict) and (
                isinstance(data.get("dependencies"), dict) or isinstance(data.get("devDependencies"), dict)
            ):
                pkgs = []
                for section in ("dependencies", "devDependencies"):
                    deps = data.get(section)
                    if isinstance(deps, dict):
                        for name, ver in deps.items():
                            pkgs.append(ParsedPackage(name=str(name).strip(), version=str(ver).strip()))
                return "package.json", pkgs
        except json.JSONDecodeError:
            pass

    pkgs = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "-", "git+")):
            continue
        for token in (part.strip() for part in line.split(",") if part.strip()):
            m = _REQ_LINE_RE.match(token)
            if m:
                pkg_name = m.group(1).split("[", 1)[0].strip()
                ver = m.group(2).strip() if m.group(2) else None
                if pkg_name:
                    pkgs.append(ParsedPackage(name=pkg_name, version=ver))

    fmt = "requirements.txt" if ("requirements" in lower_name or "==" in text) else "package-list"
    return fmt, pkgs


def _normalize_pkg_terms(name: str) -> list[str]:
    lowered = name.lower().strip()
    base = lowered.split("/")[-1]
    parts = [p for p in re.split(r"[-_.:/]+", base) if len(p) >= 3 and p not in {"core", "api", "lib", "client", "server"}]
    terms = [base]
    for p in parts:
        if p not in terms:
            terms.append(p)
    return terms


def _matches_vulnerability(pkg: ParsedPackage, vuln: CorrelatedVulnerability) -> bool:
    terms = _normalize_pkg_terms(pkg.name)
    haystack = " ".join([vuln.title, " ".join(vuln.products)]).lower()
    return any(term in haystack for term in terms)


def analyze_exposure(
    session: Session,
    *,
    content: str,
    filename: str | None = None,
) -> dict[str, Any]:
    """Passively match manifest packages against ingested NVD/KEV/ATT&CK intelligence."""
    fmt, packages = parse_manifest(content, filename=filename)
    correlated = build_correlated_vulnerabilities(session)

    findings: list[ExposureFinding] = []
    matched_names: set[str] = set()
    seen_pairs: set[tuple[str, str]] = set()

    for pkg in packages:
        for vuln in correlated:
            if not _matches_vulnerability(pkg, vuln):
                continue
            pair = (pkg.name.lower(), vuln.cve_id)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            matched_names.add(pkg.name)
            findings.append(
                ExposureFinding(
                    package=pkg.name,
                    detected_version=pkg.version,
                    cve_id=vuln.cve_id,
                    title=vuln.title,
                    risk_score=vuln.risk_score,
                    priority_tier=vuln.priority_tier,
                    cvss_score=vuln.cvss_score,
                    in_kev=vuln.in_kev,
                    ransomware_use=vuln.ransomware_use,
                    due_date=vuln.due_date,
                    required_action=vuln.required_action,
                    mapped_attack=vuln.mapped_attack,
                    nvd_url=vuln.nvd_url,
                )
            )

    findings.sort(key=lambda f: (f.risk_score, f.cvss_score or 0.0, f.cve_id), reverse=True)
    overall_score = max((f.risk_score for f in findings), default=0)

    return {
        "format_detected": fmt,
        "packages_parsed": len(packages),
        "matched_packages": sorted(matched_names),
        "unmatched_packages": [p.name for p in packages if p.name not in matched_names],
        "overall_exposure_score": overall_score,
        "findings": findings,
    }
