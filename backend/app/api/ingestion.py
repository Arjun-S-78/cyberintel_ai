"""API endpoints for triggering and inspecting ingestion runs and ingested documents."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

import httpx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.auth import get_authorized_user, record_audit_log
from app.core.config import get_settings
from app.db.models import Document, DocumentVersion, IngestionRun, User
from app.db.session import SessionLocal, get_db
from app.ingestion.sample_data import load_sample_corpus
from app.ingestion.schemas import SourceName
from app.ingestion.service import create_ingestion_run, run_ingestion
from app.realtime import alert_hub, ensure_default_watchlists, evaluate_watchlists

router = APIRouter(prefix="/api", tags=["ingestion"])


class TriggerIngestionRequest(BaseModel):
    source: SourceName
    cve_id: str | None = None
    since_days: int | None = Field(default=None, ge=1, le=120)
    max_records: int | None = Field(default=None, ge=1)
    background: bool = False


class IngestionRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    source: str
    status: str
    source_url: str | None
    source_version: str | None
    started_at: datetime
    finished_at: datetime | None
    records_seen: int
    inserted: int
    updated: int
    unchanged: int
    failed: int
    error: str | None


class DocumentVersionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: uuid.UUID
    version: int
    title: str
    text: str
    metadata: dict[str, Any] = Field(validation_alias="meta")
    content_hash: str
    ingestion_run_id: uuid.UUID | None
    superseded_at: datetime


class DocumentSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: uuid.UUID
    external_id: str
    source: str
    title: str
    publication_date: datetime | None
    url: str | None
    metadata: dict[str, Any] = Field(validation_alias="meta")
    version: int
    source_last_modified: datetime | None
    first_ingested_at: datetime
    last_ingested_at: datetime


class DocumentDetailOut(DocumentSummaryOut):
    text: str
    content_hash: str
    last_ingestion_run_id: uuid.UUID | None
    versions: list[DocumentVersionOut] = Field(default_factory=list)


class DocumentListOut(BaseModel):
    total: int
    items: list[DocumentSummaryOut]


class SampleCorpusOut(BaseModel):
    runs: list[IngestionRunOut]
    documents_scanned: int
    chunks_created: int
    chunks_indexed: int


def _run_ingestion_in_background(
    run_id: uuid.UUID,
    source: SourceName,
    cve_id: str | None,
    since_days: int | None,
    max_records: int | None,
) -> None:
    with SessionLocal() as bg_session:
        run_ingestion(
            bg_session,
            source,
            run_id=run_id,
            cve_id=cve_id,
            since_days=since_days,
            max_records=max_records,
            raise_on_error=False,
        )


@router.post("/ingestion/runs", response_model=IngestionRunOut)
def trigger_ingestion_run(
    payload: TriggerIngestionRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_authorized_user),
) -> IngestionRun:
    """Trigger an ingestion run for NVD, CISA KEV, or MITRE ATT&CK."""
    triggered_by = current_user.id if current_user is not None else None
    if payload.background:
        run = create_ingestion_run(db, payload.source, triggered_by=triggered_by)
        background_tasks.add_task(
            _run_ingestion_in_background,
            run.id,
            payload.source,
            payload.cve_id,
            payload.since_days,
            payload.max_records,
        )
        record_audit_log(
            db,
            action="ingest",
            user=current_user,
            details={"run_id": str(run.id), "source": payload.source, "background": True},
            request=request,
        )
        response.status_code = status.HTTP_202_ACCEPTED
        return run

    run = run_ingestion(
        db,
        payload.source,
        triggered_by=triggered_by,
        cve_id=payload.cve_id,
        since_days=payload.since_days,
        max_records=payload.max_records,
        raise_on_error=False,
    )
    record_audit_log(
        db,
        action="ingest",
        user=current_user,
        details={"run_id": str(run.id), "source": payload.source, "status": run.status},
        request=request,
    )
    if run.status == "failed":
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Ingestion run {run.id} failed: {run.error}",
        )
    ensure_default_watchlists(db)
    evaluate_watchlists(db, hub=alert_hub)
    return run


@router.post("/ingestion/sample", response_model=SampleCorpusOut)
def seed_sample_corpus(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_authorized_user),
) -> SampleCorpusOut:
    """Load a curated NVD + CISA KEV + MITRE ATT&CK sample corpus, chunk it, and index vectors."""
    cfg = get_settings()
    try:
        res = load_sample_corpus(db, settings=cfg, index_vectors=True)
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Sample corpus loaded, but vector indexing failed: {exc}",
        ) from exc

    ensure_default_watchlists(db)
    evaluate_watchlists(db, hub=alert_hub)
    record_audit_log(
        db,
        action="ingest",
        user=current_user,
        details={"sample": True, "documents_scanned": res["documents_scanned"]},
        request=request,
    )
    return SampleCorpusOut(
        runs=[IngestionRunOut.model_validate(r) for r in res["runs"]],
        documents_scanned=res["documents_scanned"],
        chunks_created=res["chunks_created"],
        chunks_indexed=res["chunks_indexed"],
    )


@router.get("/ingestion/runs", response_model=list[IngestionRunOut])
def list_ingestion_runs(
    source: SourceName | None = None,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[IngestionRun]:
    """List recent ingestion runs, optionally filtered by source."""
    stmt = select(IngestionRun).order_by(IngestionRun.started_at.desc())
    if source is not None:
        stmt = stmt.where(IngestionRun.source == source)
    stmt = stmt.offset(offset).limit(limit)
    return list(db.scalars(stmt).all())


@router.get("/ingestion/runs/{run_id}", response_model=IngestionRunOut)
def get_ingestion_run(run_id: uuid.UUID, db: Session = Depends(get_db)) -> IngestionRun:
    """Get a single ingestion run by ID."""
    run = db.get(IngestionRun, run_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ingestion run not found")
    return run


@router.get("/documents", response_model=DocumentListOut)
def list_documents(
    source: SourceName | None = None,
    q: str | None = Query(default=None, min_length=1, max_length=128),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> DocumentListOut:
    """List ingested documents with optional source and text/ID filtering."""
    filters = []
    if source is not None:
        filters.append(Document.source == source)
    if q:
        pattern = f"%{q.strip()}%"
        filters.append(or_(Document.external_id.ilike(pattern), Document.title.ilike(pattern)))

    count_stmt = select(func.count()).select_from(Document)
    items_stmt = select(Document).order_by(Document.last_ingested_at.desc())
    if filters:
        count_stmt = count_stmt.where(*filters)
        items_stmt = items_stmt.where(*filters)

    total = int(db.scalar(count_stmt) or 0)
    items = list(db.scalars(items_stmt.offset(offset).limit(limit)).all())
    return DocumentListOut(total=total, items=[DocumentSummaryOut.model_validate(item) for item in items])


@router.get("/documents/{source}/{external_id}", response_model=DocumentDetailOut)
def get_document(source: SourceName, external_id: str, db: Session = Depends(get_db)) -> DocumentDetailOut:
    """Retrieve a document and its archived version history."""
    doc = db.scalar(
        select(Document).where(Document.source == source, Document.external_id == external_id.strip())
    )
    if doc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")

    versions = list(
        db.scalars(
            select(DocumentVersion)
            .where(DocumentVersion.document_id == doc.id)
            .order_by(DocumentVersion.version.desc())
        ).all()
    )
    detail = DocumentDetailOut.model_validate(doc)
    detail.versions = [DocumentVersionOut.model_validate(v) for v in versions]
    return detail
