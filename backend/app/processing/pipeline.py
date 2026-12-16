"""Document chunking pipeline backed by PostgreSQL (source of truth)."""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models import Chunk, Document
from app.processing.chunker import chunk_text


@dataclass(slots=True)
class ProcessingSummary:
    documents_scanned: int = 0
    documents_rechunked: int = 0
    documents_unchanged: int = 0
    chunks_created: int = 0
    deleted_chunk_ids: list[uuid.UUID] | None = None

    def __post_init__(self) -> None:
        if self.deleted_chunk_ids is None:
            self.deleted_chunk_ids = []


def sync_document_chunks(
    session: Session,
    document: Document,
    *,
    chunk_size: int = 900,
    chunk_overlap: int = 150,
    force: bool = False,
) -> tuple[bool, int, list[uuid.UUID]]:
    """Ensure ``document`` has up-to-date chunks in PostgreSQL.

    Returns ``(changed, new_chunk_count, deleted_chunk_ids)``.
    """
    spans = chunk_text(document.text, chunk_size=chunk_size, chunk_overlap=chunk_overlap)
    existing = list(
        session.scalars(
            select(Chunk).where(Chunk.document_id == document.id).order_by(Chunk.chunk_index.asc())
        ).all()
    )

    if not force and len(existing) == len(spans) and all(
        c.chunk_index == s.chunk_index and c.content_hash == s.content_hash
        for c, s in zip(existing, spans, strict=True)
    ):
        return False, 0, []

    deleted_ids = [c.id for c in existing]
    if existing:
        session.execute(delete(Chunk).where(Chunk.document_id == document.id))
        session.flush()

    for span in spans:
        session.add(
            Chunk(
                document_id=document.id,
                chunk_index=span.chunk_index,
                text=span.text,
                char_start=span.char_start,
                char_end=span.char_end,
                token_count=span.token_count,
                content_hash=span.content_hash,
                embedded_at=None,
            )
        )
    session.flush()
    return True, len(spans), deleted_ids


def process_documents(
    session: Session,
    *,
    source: str | None = None,
    force: bool = False,
    settings: Settings | None = None,
) -> ProcessingSummary:
    """Chunk all documents (optionally filtered by source) into PostgreSQL ``chunks``."""
    cfg = settings or get_settings()
    stmt = select(Document).order_by(Document.last_ingested_at.desc())
    if source is not None:
        stmt = stmt.where(Document.source == source)

    docs = list(session.scalars(stmt).all())
    summary = ProcessingSummary()

    for doc in docs:
        summary.documents_scanned += 1
        changed, created, deleted_ids = sync_document_chunks(
            session,
            doc,
            chunk_size=cfg.chunk_size_chars,
            chunk_overlap=cfg.chunk_overlap_chars,
            force=force,
        )
        if changed:
            summary.documents_rechunked += 1
            summary.chunks_created += created
            summary.deleted_chunk_ids.extend(deleted_ids)
        else:
            summary.documents_unchanged += 1

    session.commit()
    return summary
