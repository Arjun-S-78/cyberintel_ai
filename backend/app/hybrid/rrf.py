"""Hybrid retrieval via Reciprocal Rank Fusion (RRF) and staged orchestration."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Literal

from app.bm25 import BM25Index
from app.core.types import RetrievedChunk, SearchFilters
from app.reranker import Reranker
from app.vector_store import VectorRetriever

RetrievalSystem = Literal["bm25", "vector", "hybrid", "hybrid_rerank"]


@dataclass(slots=True)
class RetrievalOutcome:
    system: RetrievalSystem
    chunks: list[RetrievedChunk]
    stage_latency_ms: dict[str, float] = field(default_factory=dict)


def reciprocal_rank_fusion(
    ranked_lists: list[tuple[str, list[RetrievedChunk], float]],
    *,
    rrf_k: int = 60,
    top_k: int = 20,
) -> list[RetrievedChunk]:
    """Fuse multiple ranked chunk lists via weighted Reciprocal Rank Fusion."""
    if rrf_k <= 0:
        raise ValueError("rrf_k must be positive")

    fused_scores: dict[uuid.UUID, float] = {}
    merged_chunks: dict[uuid.UUID, RetrievedChunk] = {}

    for stage_name, hits, weight in ranked_lists:
        for rank_zero, hit in enumerate(hits):
            rank = rank_zero + 1
            contrib = weight / (rrf_k + rank)
            fused_scores[hit.chunk_id] = fused_scores.get(hit.chunk_id, 0.0) + contrib

            existing = merged_chunks.get(hit.chunk_id)
            if existing is None:
                merged_chunks[hit.chunk_id] = RetrievedChunk(
                    chunk_id=hit.chunk_id,
                    document_id=hit.document_id,
                    source=hit.source,
                    external_id=hit.external_id,
                    title=hit.title,
                    text=hit.text,
                    url=hit.url,
                    meta=hit.meta,
                    chunk_index=hit.chunk_index,
                    score=0.0,
                    publication_date=hit.publication_date,
                    stage_scores=dict(hit.stage_scores),
                )
            else:
                existing.stage_scores.update(hit.stage_scores)

    ranked: list[RetrievedChunk] = []
    for cid, chunk in merged_chunks.items():
        rrf_score = fused_scores[cid]
        chunk.stage_scores["rrf"] = rrf_score
        chunk.score = rrf_score
        ranked.append(chunk)

    ranked.sort(key=lambda item: item.score, reverse=True)
    return ranked[:top_k]


class HybridRetriever:
    """Executes ``bm25``, ``vector``, ``hybrid``, or ``hybrid_rerank`` retrieval."""

    def __init__(
        self,
        *,
        bm25_index: BM25Index | None = None,
        vector_retriever: VectorRetriever | None = None,
        reranker: Reranker | None = None,
        rrf_k: int = 60,
        bm25_weight: float = 1.0,
        vector_weight: float = 1.0,
    ) -> None:
        self.bm25_index = bm25_index
        self.vector_retriever = vector_retriever
        self.reranker = reranker
        self.rrf_k = rrf_k
        self.bm25_weight = bm25_weight
        self.vector_weight = vector_weight

    def retrieve(
        self,
        query: str,
        *,
        system: RetrievalSystem = "hybrid_rerank",
        top_k: int = 8,
        candidate_k: int = 25,
        rerank_pool_k: int = 20,
        filters: SearchFilters | None = None,
    ) -> RetrievalOutcome:
        total_start = time.perf_counter()
        latencies: dict[str, float] = {}

        if system == "bm25":
            if self.bm25_index is None:
                raise ValueError("bm25_index is required for 'bm25' retrieval")
            t0 = time.perf_counter()
            hits = self.bm25_index.search(query, top_k=top_k, filters=filters)
            latencies["bm25_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            latencies["total_ms"] = round((time.perf_counter() - total_start) * 1000.0, 2)
            return RetrievalOutcome(system=system, chunks=hits, stage_latency_ms=latencies)

        if system == "vector":
            if self.vector_retriever is None:
                raise ValueError("vector_retriever is required for 'vector' retrieval")
            t0 = time.perf_counter()
            hits = self.vector_retriever.search(query, top_k=top_k, filters=filters)
            latencies["vector_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            latencies["total_ms"] = round((time.perf_counter() - total_start) * 1000.0, 2)
            return RetrievalOutcome(system=system, chunks=hits, stage_latency_ms=latencies)

        ranked_lists: list[tuple[str, list[RetrievedChunk], float]] = []
        if self.bm25_index is not None:
            t0 = time.perf_counter()
            bm25_hits = self.bm25_index.search(query, top_k=candidate_k, filters=filters)
            latencies["bm25_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            ranked_lists.append(("bm25", bm25_hits, self.bm25_weight))

        if self.vector_retriever is not None:
            t0 = time.perf_counter()
            vec_hits = self.vector_retriever.search(query, top_k=candidate_k, filters=filters)
            latencies["vector_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            ranked_lists.append(("vector", vec_hits, self.vector_weight))

        if not ranked_lists:
            raise ValueError("At least one of bm25_index or vector_retriever must be configured")

        t0 = time.perf_counter()
        pool_size = rerank_pool_k if system == "hybrid_rerank" else top_k
        fused = reciprocal_rank_fusion(ranked_lists, rrf_k=self.rrf_k, top_k=max(pool_size, top_k))
        latencies["rrf_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)

        if system == "hybrid":
            latencies["total_ms"] = round((time.perf_counter() - total_start) * 1000.0, 2)
            return RetrievalOutcome(system=system, chunks=fused[:top_k], stage_latency_ms=latencies)

        if system == "hybrid_rerank":
            if self.reranker is None:
                raise ValueError("reranker is required for 'hybrid_rerank' retrieval")
            t0 = time.perf_counter()
            reranked = self.reranker.rerank(query, fused, top_k=top_k)
            latencies["rerank_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            latencies["total_ms"] = round((time.perf_counter() - total_start) * 1000.0, 2)
            return RetrievalOutcome(system=system, chunks=reranked, stage_latency_ms=latencies)

        raise ValueError(f"Unsupported retrieval system: {system}")
