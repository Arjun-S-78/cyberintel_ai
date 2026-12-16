"""Idempotent PostgreSQL persistence for ingested documents and version history."""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Document, DocumentVersion, IngestionRun
from app.ingestion.schemas import IngestionBatch, NormalizedDocument

logger = logging.getLogger(__name__)

UpsertOutcome = Literal["inserted", "updated", "unchanged"]


def upsert_document(session: Session, doc: NormalizedDocument, run_id: uuid.UUID) -> UpsertOutcome:
    """Insert or update a document idempotently, archiving prior versions on change."""
    new_hash = doc.compute_content_hash()
    existing = session.scalar(
        select(Document).where(Document.source == doc.source, Document.external_id == doc.external_id)
    )

    if existing is None:
        session.add(
            Document(
                external_id=doc.external_id,
                source=doc.source,
                title=doc.title,
                text=doc.text,
                publication_date=doc.publication_date,
                url=doc.url,
                meta=doc.meta,
                content_hash=new_hash,
                version=1,
                source_last_modified=doc.source_last_modified,
                last_ingestion_run_id=run_id,
            )
        )
        session.flush()
        return "inserted"

    if existing.content_hash == new_hash:
        return "unchanged"

    session.add(
        DocumentVersion(
            document_id=existing.id,
            version=existing.version,
            title=existing.title,
            text=existing.text,
            meta=dict(existing.meta),
            content_hash=existing.content_hash,
            ingestion_run_id=existing.last_ingestion_run_id,
        )
    )
    existing.title = doc.title
    existing.text = doc.text
    existing.publication_date = doc.publication_date
    existing.url = doc.url
    existing.meta = doc.meta
    existing.content_hash = new_hash
    existing.source_last_modified = doc.source_last_modified
    existing.version += 1
    existing.last_ingested_at = datetime.now(timezone.utc)
    existing.last_ingestion_run_id = run_id
    session.flush()
    return "updated"


def persist_batch(session: Session, batch: IngestionBatch, run: IngestionRun) -> IngestionRun:
    """Upsert all documents in ``batch`` under savepoints and update ``run`` counters."""
    run.source_url = batch.source_url or run.source_url
    run.source_version = batch.source_version
    run.records_seen = len(batch.documents) + batch.parse_failures

    inserted = 0
    updated = 0
    unchanged = 0
    failed = batch.parse_failures

    for doc in batch.documents:
        try:
            with session.begin_nested():
                outcome = upsert_document(session, doc, run.id)
            if outcome == "inserted":
                inserted += 1
            elif outcome == "updated":
                updated += 1
            else:
                unchanged += 1
        except Exception as exc:  # noqa: BLE001
            failed += 1
            logger.warning("Failed to persist %s/%s: %s", doc.source, doc.external_id, exc)

    run.inserted = inserted
    run.updated = updated
    run.unchanged = unchanged
    run.failed = failed
    return run
