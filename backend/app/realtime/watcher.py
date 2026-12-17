"""Real-time watchlist evaluator and live feed synchronization service."""
from __future__ import annotations

from dataclasses import asdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import Document, ThreatAlert, WatchlistRule
from app.ingestion.sample_data import load_sample_corpus
from app.ingestion.schemas import SourceName
from app.ingestion.service import run_ingestion
from app.intelligence import build_correlated_vulnerabilities
from app.processing import process_documents
from app.realtime.hub import AlertEventHub, alert_hub
from app.vector_store import QdrantStore, index_chunks

DEFAULT_WATCHLIST_SEEDS: list[dict[str, Any]] = [
    {"name": "Apache Stack", "keyword": "apache", "min_risk_score": 40, "kev_only": False},
    {"name": "Fortinet Perimeter", "keyword": "fortinet", "min_risk_score": 50, "kev_only": False},
    {"name": "Citrix Gateway", "keyword": "citrix", "min_risk_score": 50, "kev_only": False},
    {"name": "PowerShell Execution", "keyword": "powershell", "min_risk_score": 0, "kev_only": False},
]


def ensure_default_watchlists(session: Session) -> list[WatchlistRule]:
    """Seed starter watchlist rules if none exist yet."""
    existing = list(session.scalars(select(WatchlistRule)).all())
    if existing:
        return existing
    created: list[WatchlistRule] = []
    for item in DEFAULT_WATCHLIST_SEEDS:
        rule = WatchlistRule(**item)
        session.add(rule)
        created.append(rule)
    session.commit()
    for r in created:
        session.refresh(r)
    return created


def evaluate_watchlists(
    session: Session,
    *,
    hub: AlertEventHub | None = alert_hub,
) -> list[ThreatAlert]:
    """Match active watchlist rules against correlated CVEs and ATT&CK records."""
    rules = list(session.scalars(select(WatchlistRule).where(WatchlistRule.is_active.is_(True))).all())
    if not rules:
        return []

    existing_keys = {
        (a.rule_id, a.source, a.external_id)
        for a in session.scalars(select(ThreatAlert)).all()
    }

    correlated = build_correlated_vulnerabilities(session)
    attack_docs = list(session.scalars(select(Document).where(Document.source == "attack")).all())

    new_alerts: list[ThreatAlert] = []
    for rule in rules:
        kw = rule.keyword.strip().lower()
        if not kw:
            continue

        for vuln in correlated:
            if vuln.risk_score < rule.min_risk_score:
                continue
            if rule.kev_only and not vuln.in_kev:
                continue
            haystack = " ".join(
                [vuln.cve_id, vuln.title, " ".join(vuln.products), " ".join(vuln.cwes)]
            ).lower()
            if kw not in haystack:
                continue
            source = "kev" if vuln.in_kev else "nvd"
            key = (rule.id, source, vuln.cve_id)
            if key in existing_keys:
                continue
            existing_keys.add(key)

            summary = (
                f"Matched rule '{rule.name}' ({rule.keyword}). "
                f"Risk {vuln.risk_score}/100 ({vuln.priority_tier})"
                + (f", CISA KEV due {vuln.due_date}" if vuln.due_date else "")
                + "."
            )
            alert = ThreatAlert(
                rule_id=rule.id,
                source=source,
                external_id=vuln.cve_id,
                title=vuln.title,
                risk_score=vuln.risk_score,
                priority_tier=vuln.priority_tier,
                summary=summary,
            )
            session.add(alert)
            new_alerts.append(alert)

        if not rule.kev_only and rule.min_risk_score <= 50:
            for doc in attack_docs:
                haystack = f"{doc.external_id} {doc.title} {doc.text}".lower()
                if kw not in haystack:
                    continue
                key = (rule.id, "attack", doc.external_id)
                if key in existing_keys:
                    continue
                existing_keys.add(key)
                alert = ThreatAlert(
                    rule_id=rule.id,
                    source="attack",
                    external_id=doc.external_id,
                    title=doc.title,
                    risk_score=55,
                    priority_tier="P2-MEDIUM",
                    summary=f"ATT&CK entity matched watchlist '{rule.name}' ({rule.keyword}).",
                )
                session.add(alert)
                new_alerts.append(alert)

    if new_alerts:
        session.commit()
        for alert in new_alerts:
            session.refresh(alert)
            if hub is not None:
                hub.publish(
                    "alert",
                    {
                        "id": str(alert.id),
                        "rule_id": str(alert.rule_id),
                        "source": alert.source,
                        "external_id": alert.external_id,
                        "title": alert.title,
                        "risk_score": alert.risk_score,
                        "priority_tier": alert.priority_tier,
                        "summary": alert.summary,
                    },
                )

    return new_alerts


def run_realtime_sync_cycle(
    session: Session,
    *,
    mode: str = "evaluate",
    source: SourceName = "kev",
    max_records: int | None = 50,
    settings: Settings | None = None,
    hub: AlertEventHub | None = alert_hub,
) -> dict[str, Any]:
    """Optionally ingest live/sample updates, process & index chunks, and evaluate watchlists."""
    cfg = settings or get_settings()
    if hub is not None:
        hub.publish("sync_status", {"phase": "started", "mode": mode, "source": source})

    ingested_count = 0
    chunks_indexed = 0

    if mode == "sample":
        res = load_sample_corpus(session, settings=cfg, index_vectors=True)
        ingested_count = res["documents_scanned"]
        chunks_indexed = res["chunks_indexed"]
    elif mode == "live":
        run = run_ingestion(session, source, max_records=max_records, settings=cfg)
        ingested_count = run.inserted + run.updated
        proc = process_documents(session, source=source, settings=cfg)
        store = QdrantStore(cfg.qdrant_url, cfg.qdrant_collection)
        if proc.deleted_chunk_ids:
            store.delete_points(proc.deleted_chunk_ids)
        idx = index_chunks(session, store=store, settings=cfg)
        chunks_indexed = idx.chunks_indexed

    ensure_default_watchlists(session)
    alerts = evaluate_watchlists(session, hub=hub)

    summary = {
        "mode": mode,
        "source": source if mode == "live" else None,
        "documents_updated": ingested_count,
        "chunks_indexed": chunks_indexed,
        "new_alerts": len(alerts),
        "alerts": [
            {
                "id": str(a.id),
                "source": a.source,
                "external_id": a.external_id,
                "title": a.title,
                "risk_score": a.risk_score,
                "priority_tier": a.priority_tier,
                "summary": a.summary,
            }
            for a in alerts
        ],
    }
    if hub is not None:
        hub.publish("sync_status", {"phase": "completed", **summary})
    return summary
