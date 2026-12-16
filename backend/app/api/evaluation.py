"""Evaluation Lab API endpoints for gold sets and multi-system retrieval benchmarks."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.auth import get_authorized_user, record_audit_log
from app.db.models import EvalGoldQuery, EvalGoldRelevance, EvalGoldSet, EvalRun, User
from app.db.session import get_db
from app.evaluation import run_evaluation, seed_gold_set_from_corpus
from app.hybrid import RetrievalSystem
from app.ingestion.schemas import SourceName

router = APIRouter(prefix="/api/eval", tags=["evaluation"])


class GoldRelevanceIn(BaseModel):
    source: SourceName
    external_id: str = Field(min_length=1, max_length=64)
    grade: int = Field(default=1, ge=0, le=3)


class GoldQueryIn(BaseModel):
    query: str = Field(min_length=2, max_length=2000)
    query_type: str = Field(default="custom", min_length=1, max_length=32)
    relevant: list[GoldRelevanceIn] = Field(min_length=1)


class CreateGoldSetRequest(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    build_method: str = Field(min_length=5, max_length=2000)
    seed: int = 42
    queries: list[GoldQueryIn] = Field(min_length=1)


class SeedGoldSetRequest(BaseModel):
    name: str = Field(default="cyberintel_seed_v1", min_length=2, max_length=128)
    seed: int = 42
    max_queries: int = Field(default=24, ge=1, le=100)


class GoldRelevanceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source: str
    external_id: str
    grade: int


class GoldQueryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    query: str
    query_type: str
    spot_check_status: str
    relevant: list[GoldRelevanceOut]


class GoldSetSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    build_method: str
    seed: int
    spot_checked: bool
    created_at: datetime


class GoldSetDetailOut(GoldSetSummaryOut):
    queries: list[GoldQueryOut]


class SpotCheckQueryRequest(BaseModel):
    spot_check_status: Literal["unchecked", "verified", "flagged"]


class TriggerEvalRunRequest(BaseModel):
    gold_set_id: uuid.UUID
    seed: int = 42
    top_k: int = Field(default=5, ge=1, le=20)
    candidate_k: int = Field(default=25, ge=5, le=100)
    rrf_k: int = Field(default=60, ge=1, le=200)
    systems: list[RetrievalSystem] | None = None
    evaluate_generation: bool = True


class EvalSystemResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    system: str
    metrics: dict[str, Any]
    latency_p50_ms: float | None
    latency_p95_ms: float | None
    per_query: list[dict[str, Any]]


class EvalRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    gold_set_id: uuid.UUID
    seed: int
    config: dict[str, Any]
    status: str
    started_at: datetime
    finished_at: datetime | None
    system_results: list[EvalSystemResultOut] = Field(default_factory=list)


@router.post("/gold-sets", response_model=GoldSetDetailOut, status_code=status.HTTP_201_CREATED)
def create_gold_set(
    payload: CreateGoldSetRequest,
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> EvalGoldSet:
    if db.scalar(select(EvalGoldSet).where(EvalGoldSet.name == payload.name)) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Gold set name already exists")

    gs = EvalGoldSet(name=payload.name, build_method=payload.build_method, seed=payload.seed)
    db.add(gs)
    db.flush()

    for q_in in payload.queries:
        gq = EvalGoldQuery(gold_set_id=gs.id, query=q_in.query, query_type=q_in.query_type)
        db.add(gq)
        db.flush()
        for rel in q_in.relevant:
            db.add(
                EvalGoldRelevance(
                    query_id=gq.id,
                    source=rel.source,
                    external_id=rel.external_id.strip(),
                    grade=rel.grade,
                )
            )
    db.commit()
    return db.scalar(
        select(EvalGoldSet)
        .options(joinedload(EvalGoldSet.queries).joinedload(EvalGoldQuery.relevant))
        .where(EvalGoldSet.id == gs.id)
    )


@router.post("/gold-sets/seed", response_model=GoldSetDetailOut)
def seed_gold_set(
    payload: SeedGoldSetRequest,
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> EvalGoldSet:
    try:
        gs = seed_gold_set_from_corpus(
            db,
            name=payload.name,
            seed=payload.seed,
            max_queries=payload.max_queries,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return db.scalar(
        select(EvalGoldSet)
        .options(joinedload(EvalGoldSet.queries).joinedload(EvalGoldQuery.relevant))
        .where(EvalGoldSet.id == gs.id)
    )


@router.get("/gold-sets", response_model=list[GoldSetSummaryOut])
def list_gold_sets(
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> list[EvalGoldSet]:
    return list(db.scalars(select(EvalGoldSet).order_by(EvalGoldSet.created_at.desc())).all())


@router.get("/gold-sets/{gold_set_id}", response_model=GoldSetDetailOut)
def get_gold_set(
    gold_set_id: uuid.UUID,
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> EvalGoldSet:
    gs = db.scalar(
        select(EvalGoldSet)
        .options(joinedload(EvalGoldSet.queries).joinedload(EvalGoldQuery.relevant))
        .where(EvalGoldSet.id == gold_set_id)
    )
    if gs is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Gold set not found")
    return gs


@router.patch("/gold-queries/{query_id}", response_model=GoldQueryOut)
def spot_check_gold_query(
    query_id: uuid.UUID,
    payload: SpotCheckQueryRequest,
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> EvalGoldQuery:
    gq = db.scalar(
        select(EvalGoldQuery).options(joinedload(EvalGoldQuery.relevant)).where(EvalGoldQuery.id == query_id)
    )
    if gq is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Gold query not found")
    gq.spot_check_status = payload.spot_check_status
    db.flush()

    gs = db.scalar(select(EvalGoldSet).options(joinedload(EvalGoldSet.queries)).where(EvalGoldSet.id == gq.gold_set_id))
    if gs is not None:
        gs.spot_checked = any(q.spot_check_status == "verified" for q in gs.queries)

    db.commit()
    db.refresh(gq)
    return gq


@router.post("/runs", response_model=EvalRunOut)
def trigger_eval_run(
    payload: TriggerEvalRunRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_authorized_user),
) -> EvalRun:
    try:
        run = run_evaluation(
            db,
            gold_set_id=payload.gold_set_id,
            user_id=current_user.id if current_user is not None else None,
            seed=payload.seed,
            top_k=payload.top_k,
            candidate_k=payload.candidate_k,
            rrf_k=payload.rrf_k,
            systems=payload.systems,
            evaluate_generation=payload.evaluate_generation,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Vector store error during evaluation run: {exc}",
        ) from exc

    record_audit_log(
        db,
        action="eval_run",
        user=current_user,
        details={"eval_run_id": str(run.id), "gold_set_id": str(payload.gold_set_id)},
        request=request,
    )
    return db.scalar(
        select(EvalRun).options(joinedload(EvalRun.system_results)).where(EvalRun.id == run.id)
    )


@router.get("/runs", response_model=list[EvalRunOut])
def list_eval_runs(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> list[EvalRun]:
    stmt = (
        select(EvalRun)
        .options(joinedload(EvalRun.system_results))
        .order_by(EvalRun.started_at.desc())
        .limit(limit)
    )
    return list(db.scalars(stmt).unique().all())


@router.get("/runs/{run_id}", response_model=EvalRunOut)
def get_eval_run(
    run_id: uuid.UUID,
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> EvalRun:
    run = db.scalar(
        select(EvalRun).options(joinedload(EvalRun.system_results)).where(EvalRun.id == run_id)
    )
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evaluation run not found")
    return run
