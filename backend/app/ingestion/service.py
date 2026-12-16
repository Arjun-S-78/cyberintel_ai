"""Orchestration service for executing and tracking threat-intel ingestion runs."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import IngestionRun
from app.ingestion.attack import fetch_attack
from app.ingestion.kev import fetch_kev
from app.ingestion.nvd import fetch_nvd
from app.ingestion.schemas import IngestionBatch, SourceName
from app.ingestion.store import persist_batch

logger = logging.getLogger(__name__)


def fetch_source_batch(
    source: SourceName,
    *,
    settings: Settings | None = None,
    client: httpx.Client | None = None,
    from_file: Path | None = None,
    cve_id: str | None = None,
    since_days: int | None = None,
    max_records: int | None = None,
    request_interval_seconds: float | None = None,
) -> IngestionBatch:
    """Fetch and normalize a batch for the given source."""
    if source == "nvd":
        return fetch_nvd(
            settings=settings,
            client=client,
            from_file=from_file,
            cve_id=cve_id,
            since_days=since_days,
            max_records=max_records,
            request_interval_seconds=request_interval_seconds,
        )
    if source == "kev":
        return fetch_kev(
            settings=settings,
            client=client,
            from_file=from_file,
            max_records=max_records,
        )
    if source == "attack":
        return fetch_attack(
            settings=settings,
            client=client,
            from_file=from_file,
            max_records=max_records,
        )
    raise ValueError(f"Unsupported ingestion source: {source}")


def create_ingestion_run(
    session: Session,
    source: SourceName,
    *,
    triggered_by: uuid.UUID | None = None,
) -> IngestionRun:
    """Create and commit a new ``IngestionRun`` record in 'running' state."""
    run = IngestionRun(source=source, status="running", triggered_by=triggered_by)
    session.add(run)
    session.commit()
    session.refresh(run)
    return run


def run_ingestion(
    session: Session,
    source: SourceName,
    *,
    run_id: uuid.UUID | None = None,
    triggered_by: uuid.UUID | None = None,
    settings: Settings | None = None,
    client: httpx.Client | None = None,
    from_file: Path | None = None,
    cve_id: str | None = None,
    since_days: int | None = None,
    max_records: int | None = None,
    request_interval_seconds: float | None = None,
    raise_on_error: bool = True,
) -> IngestionRun:
    """Execute an end-to-end ingestion run and persist status, counts, and documents."""
    cfg = settings or get_settings()
    if run_id is not None:
        run = session.get(IngestionRun, run_id)
        if run is None:
            raise ValueError(f"IngestionRun {run_id} not found")
    else:
        run = create_ingestion_run(session, source, triggered_by=triggered_by)

    try:
        batch = fetch_source_batch(
            source,
            settings=cfg,
            client=client,
            from_file=from_file,
            cve_id=cve_id,
            since_days=since_days,
            max_records=max_records,
            request_interval_seconds=request_interval_seconds,
        )
        persist_batch(session, batch, run)
        run.status = "succeeded"
        run.finished_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(run)
        return run
    except Exception as exc:  # noqa: BLE001
        logger.exception("Ingestion run %s (%s) failed: %s", run.id, source, exc)
        session.rollback()
        failed_run = session.get(IngestionRun, run.id)
        if failed_run is not None:
            failed_run.status = "failed"
            failed_run.error = str(exc)
            failed_run.finished_at = datetime.now(timezone.utc)
            session.commit()
            session.refresh(failed_run)
            run = failed_run
        if raise_on_error:
            raise
        return run
