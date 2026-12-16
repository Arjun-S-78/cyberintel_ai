"""Threat-intelligence investigation (Hybrid RAG + rerank + cited answer) API endpoints."""
from __future__ import annotations

import time
import uuid
from datetime import datetime
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import get_authorized_user, record_audit_log
from app.bm25 import build_bm25_index_from_db
from app.core.config import get_settings
from app.core.types import SearchFilters
from app.db.models import Investigation, User
from app.db.session import get_db
from app.evidence import verify_evidence
from app.generation import generate_cited_answer
from app.hybrid import HybridRetriever, RetrievalSystem
from app.ingestion.schemas import SourceName
from app.reranker import get_reranker
from app.vector_store import QdrantStore, VectorRetriever

router = APIRouter(prefix="/api", tags=["investigate"])


class InvestigateRequest(BaseModel):
    query: str = Field(min_length=2, max_length=2000)
    system: RetrievalSystem = "hybrid_rerank"
    top_k: int = Field(default=6, ge=1, le=20)
    sources: list[SourceName] | None = None
    kev_only: bool = False
    min_cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: str | None = None


class CitationOut(BaseModel):
    index: int
    chunk_id: str
    document_id: str
    source: str
    external_id: str
    title: str
    url: str | None
    quote: str
    score: float


class RetrievedChunkOut(BaseModel):
    chunk_id: str
    document_id: str
    source: str
    external_id: str
    title: str
    text: str
    url: str | None
    chunk_index: int
    score: float
    stage_scores: dict[str, float]
    metadata: dict[str, Any]


class EvidenceOut(BaseModel):
    citation_coverage: float
    faithfulness: float
    valid_citation_indices: list[int]
    invalid_citation_indices: list[int]
    unsupported_claims: list[str]


class InvestigateResponse(BaseModel):
    investigation_id: uuid.UUID
    query: str
    system: RetrievalSystem
    answer_markdown: str
    model_used: str
    generation_mode: str
    citations: list[CitationOut]
    evidence: EvidenceOut
    retrieved_chunks: list[RetrievedChunkOut]
    stage_latency_ms: dict[str, float]


class InvestigationHistoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    query: str
    filters: dict[str, Any]
    result: dict[str, Any]
    stage_latency_ms: dict[str, Any]
    created_at: datetime


@router.post("/investigate", response_model=InvestigateResponse)
def investigate(
    payload: InvestigateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_authorized_user),
) -> InvestigateResponse:
    """Run hybrid threat-intelligence retrieval, reranking, cited generation, and evidence verification."""
    cfg = get_settings()
    filters = SearchFilters(
        sources=list(payload.sources) if payload.sources else None,
        kev_only=payload.kev_only,
        min_cvss=payload.min_cvss,
        severity=payload.severity,
    )

    bm25_idx = build_bm25_index_from_db(db) if payload.system in {"bm25", "hybrid", "hybrid_rerank"} else None
    vec_ret = (
        VectorRetriever(store=QdrantStore(cfg.qdrant_url, cfg.qdrant_collection), settings=cfg)
        if payload.system in {"vector", "hybrid", "hybrid_rerank"}
        else None
    )
    reranker = get_reranker(cfg) if payload.system == "hybrid_rerank" else None

    retriever = HybridRetriever(bm25_index=bm25_idx, vector_retriever=vec_ret, reranker=reranker)
    try:
        outcome = retriever.retrieve(
            payload.query,
            system=payload.system,
            top_k=payload.top_k,
            filters=filters,
        )
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Vector store error while retrieving context: {exc}",
        ) from exc

    gen = generate_cited_answer(payload.query, outcome.chunks, settings=cfg)
    t_ev = time.perf_counter()
    ev = verify_evidence(gen.answer_markdown, outcome.chunks)
    ev_ms = round((time.perf_counter() - t_ev) * 1000.0, 2)

    latencies = {
        **outcome.stage_latency_ms,
        "generation_ms": gen.latency_ms,
        "evidence_ms": ev_ms,
    }
    latencies["end_to_end_ms"] = round(
        latencies.get("total_ms", 0.0) + gen.latency_ms + ev_ms,
        2,
    )

    citations_out = [
        CitationOut(
            index=c.index,
            chunk_id=c.chunk_id,
            document_id=c.document_id,
            source=c.source,
            external_id=c.external_id,
            title=c.title,
            url=c.url,
            quote=c.quote,
            score=round(c.score, 6),
        )
        for c in ev.citations
    ]
    evidence_out = EvidenceOut(
        citation_coverage=ev.citation_coverage,
        faithfulness=ev.faithfulness,
        valid_citation_indices=ev.valid_citation_indices,
        invalid_citation_indices=ev.invalid_citation_indices,
        unsupported_claims=ev.unsupported_claims,
    )
    chunks_out = [
        RetrievedChunkOut(
            chunk_id=str(c.chunk_id),
            document_id=str(c.document_id),
            source=c.source,
            external_id=c.external_id,
            title=c.title,
            text=c.text,
            url=c.url,
            chunk_index=c.chunk_index,
            score=round(c.score, 6),
            stage_scores={k: round(v, 6) for k, v in c.stage_scores.items()},
            metadata=c.meta,
        )
        for c in outcome.chunks
    ]

    result_blob = {
        "system": payload.system,
        "answer_markdown": gen.answer_markdown,
        "model_used": gen.model_used,
        "generation_mode": gen.mode,
        "citations": [c.model_dump() for c in citations_out],
        "evidence": evidence_out.model_dump(),
        "retrieved_chunks": [c.model_dump() for c in chunks_out],
    }

    inv = Investigation(
        user_id=current_user.id if current_user is not None else None,
        query=payload.query,
        filters=filters.to_dict(),
        result=result_blob,
        stage_latency_ms=latencies,
    )
    db.add(inv)
    db.commit()
    db.refresh(inv)

    record_audit_log(
        db,
        action="search",
        user=current_user,
        details={"investigation_id": str(inv.id), "system": payload.system, "hits": len(chunks_out)},
        request=request,
    )

    return InvestigateResponse(
        investigation_id=inv.id,
        query=payload.query,
        system=payload.system,
        answer_markdown=gen.answer_markdown,
        model_used=gen.model_used,
        generation_mode=gen.mode,
        citations=citations_out,
        evidence=evidence_out,
        retrieved_chunks=chunks_out,
        stage_latency_ms=latencies,
    )


@router.get("/investigations", response_model=list[InvestigationHistoryOut])
def list_investigations(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> list[Investigation]:
    stmt = select(Investigation).order_by(Investigation.created_at.desc()).offset(offset).limit(limit)
    return list(db.scalars(stmt).all())


@router.get("/investigations/{investigation_id}", response_model=InvestigationHistoryOut)
def get_investigation(
    investigation_id: uuid.UUID,
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> Investigation:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    return inv
