"""API endpoints for document chunking and Qdrant vector indexing."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import Chunk, Document
from app.db.session import get_db
from app.ingestion.schemas import SourceName
from app.processing import process_documents
from app.vector_store import QdrantStore, index_chunks

router = APIRouter(prefix="/api/processing", tags=["processing"])


class ProcessRequest(BaseModel):
    source: SourceName | None = None
    force_rechunk: bool = False
    index_vectors: bool = True
    rebuild_vectors: bool = False


class ProcessResponse(BaseModel):
    documents_scanned: int
    documents_rechunked: int
    documents_unchanged: int
    chunks_created: int
    chunks_indexed: int
    embedder_provider: str | None = None


class ProcessingStatusOut(BaseModel):
    total_documents: int
    total_chunks: int
    embedded_chunks: int
    unembedded_chunks: int


@router.post("/run", response_model=ProcessResponse)
def run_processing_and_indexing(
    payload: ProcessRequest,
    db: Session = Depends(get_db),
) -> ProcessResponse:
    """Chunk unchunked/updated documents and optionally embed & upsert into Qdrant."""
    cfg = get_settings()
    summary = process_documents(
        db,
        source=payload.source,
        force=payload.force_rechunk,
        settings=cfg,
    )

    chunks_indexed = 0
    embedder_provider: str | None = None

    if payload.index_vectors:
        store = QdrantStore(cfg.qdrant_url, cfg.qdrant_collection)
        try:
            if summary.deleted_chunk_ids:
                store.delete_points(summary.deleted_chunk_ids)
            idx_summary = index_chunks(
                db,
                store=store,
                rebuild=payload.rebuild_vectors,
                settings=cfg,
            )
            chunks_indexed = idx_summary.chunks_indexed
            embedder_provider = idx_summary.embedder_provider
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Chunking succeeded, but vector indexing failed: {exc}",
            ) from exc

    return ProcessResponse(
        documents_scanned=summary.documents_scanned,
        documents_rechunked=summary.documents_rechunked,
        documents_unchanged=summary.documents_unchanged,
        chunks_created=summary.chunks_created,
        chunks_indexed=chunks_indexed,
        embedder_provider=embedder_provider,
    )


@router.get("/status", response_model=ProcessingStatusOut)
def get_processing_status(db: Session = Depends(get_db)) -> ProcessingStatusOut:
    """Report document, chunk, and Qdrant embedding counts."""
    total_docs = int(db.scalar(select(func.count()).select_from(Document)) or 0)
    total_chunks = int(db.scalar(select(func.count()).select_from(Chunk)) or 0)
    embedded_chunks = int(
        db.scalar(select(func.count()).select_from(Chunk).where(Chunk.embedded_at.is_not(None))) or 0
    )
    return ProcessingStatusOut(
        total_documents=total_docs,
        total_chunks=total_chunks,
        embedded_chunks=embedded_chunks,
        unembedded_chunks=total_chunks - embedded_chunks,
    )
