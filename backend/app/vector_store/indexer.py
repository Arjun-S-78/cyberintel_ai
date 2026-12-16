"""Chunk embedding & Qdrant indexing orchestration + vector retrieval."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import Settings, get_settings
from app.core.types import RetrievedChunk, SearchFilters
from app.db.models import Chunk
from app.embeddings import Embedder, get_embedder
from app.vector_store.qdrant import QdrantStore


@dataclass(slots=True)
class IndexingSummary:
    chunks_indexed: int
    collection_name: str
    embedder_provider: str


def _chunk_to_point(chunk: Chunk, vector: list[float]) -> dict[str, Any]:
    doc = chunk.document
    meta = dict(doc.meta or {})
    pub_iso = doc.publication_date.astimezone(timezone.utc).isoformat() if doc.publication_date else None
    pub_ts = doc.publication_date.astimezone(timezone.utc).timestamp() if doc.publication_date else None
    return {
        "id": str(chunk.id),
        "vector": vector,
        "payload": {
            "chunk_id": str(chunk.id),
            "document_id": str(doc.id),
            "source": doc.source,
            "external_id": doc.external_id,
            "title": doc.title,
            "text": chunk.text,
            "url": doc.url,
            "chunk_index": chunk.chunk_index,
            "meta": meta,
            "kev": bool(meta.get("kev") or doc.source == "kev"),
            "cvss_score": meta.get("cvss_score"),
            "cvss_severity": meta.get("cvss_severity"),
            "publication_date": pub_iso,
            "publication_ts": pub_ts,
        },
    }


def index_chunks(
    session: Session,
    *,
    embedder: Embedder | None = None,
    store: QdrantStore | None = None,
    batch_size: int = 64,
    rebuild: bool = False,
    settings: Settings | None = None,
) -> IndexingSummary:
    """Embed pending PostgreSQL chunks (``embedded_at IS NULL``) and upsert into Qdrant."""
    cfg = settings or get_settings()
    active_embedder = embedder or get_embedder(cfg)
    active_store = store or QdrantStore(cfg.qdrant_url, cfg.qdrant_collection)

    stmt = select(Chunk).options(joinedload(Chunk.document)).order_by(Chunk.document_id, Chunk.chunk_index)
    if not rebuild:
        stmt = stmt.where(Chunk.embedded_at.is_(None))
    chunks = list(session.scalars(stmt).all())

    if not chunks:
        return IndexingSummary(
            chunks_indexed=0,
            collection_name=active_store.collection_name,
            embedder_provider=active_embedder.provider_name,
        )

    active_store.ensure_collection(active_embedder.dimension)
    total_indexed = 0

    for offset in range(0, len(chunks), batch_size):
        batch = chunks[offset : offset + batch_size]
        texts = [f"{c.document.title}\n{c.text}" for c in batch]
        vectors = active_embedder.embed_texts(texts)
        points = [_chunk_to_point(c, vec) for c, vec in zip(batch, vectors, strict=True)]
        active_store.upsert_points(points)
        now = datetime.now(timezone.utc)
        for chunk in batch:
            chunk.embedded_at = now
        session.commit()
        total_indexed += len(batch)

    return IndexingSummary(
        chunks_indexed=total_indexed,
        collection_name=active_store.collection_name,
        embedder_provider=active_embedder.provider_name,
    )


class VectorRetriever:
    """Dense vector retriever backed by ``Embedder`` + ``QdrantStore``."""

    def __init__(
        self,
        *,
        embedder: Embedder | None = None,
        store: QdrantStore | None = None,
        settings: Settings | None = None,
    ) -> None:
        cfg = settings or get_settings()
        self.embedder = embedder or get_embedder(cfg)
        self.store = store or QdrantStore(cfg.qdrant_url, cfg.qdrant_collection)

    def search(
        self,
        query: str,
        *,
        top_k: int = 20,
        filters: SearchFilters | None = None,
    ) -> list[RetrievedChunk]:
        if not query.strip() or top_k <= 0:
            return []
        vec = self.embedder.embed_query(query)
        return self.store.search(vec, top_k=top_k, filters=filters)
