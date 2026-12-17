"""Real-time watchlist, alert management, and Server-Sent Events (SSE) API."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.auth import get_authorized_user
from app.core.config import get_settings
from app.db.models import ThreatAlert, User, WatchlistRule
from app.db.session import get_db
from app.ingestion.schemas import SourceName
from app.realtime import alert_hub, ensure_default_watchlists, evaluate_watchlists, run_realtime_sync_cycle

router = APIRouter(prefix="/api/realtime", tags=["realtime"])


class WatchlistCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    keyword: str = Field(min_length=2, max_length=128)
    min_risk_score: int = Field(default=40, ge=0, le=100)
    kev_only: bool = False


class WatchlistOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    keyword: str
    min_risk_score: int
    kev_only: bool
    is_active: bool
    created_at: datetime


class ThreatAlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    rule_id: uuid.UUID
    source: str
    external_id: str
    title: str
    risk_score: int
    priority_tier: str
    summary: str
    is_read: bool
    created_at: datetime


class SyncNowRequest(BaseModel):
    mode: Literal["evaluate", "sample", "live"] = "evaluate"
    source: SourceName = "kev"
    max_records: int | None = Field(default=50, ge=1, le=500)


@router.get("/watchlists", response_model=list[WatchlistOut])
def list_watchlists(
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> list[WatchlistRule]:
    return list(db.scalars(select(WatchlistRule).order_by(WatchlistRule.created_at.desc())).all())


@router.post("/watchlists", response_model=WatchlistOut, status_code=status.HTTP_201_CREATED)
def create_watchlist(
    payload: WatchlistCreateRequest,
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> WatchlistRule:
    rule = WatchlistRule(
        name=payload.name.strip(),
        keyword=payload.keyword.strip().lower(),
        min_risk_score=payload.min_risk_score,
        kev_only=payload.kev_only,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    evaluate_watchlists(db, hub=alert_hub)
    return rule


@router.delete("/watchlists/{rule_id}", status_code=status.HTTP_204_NO_CONTENT, response_class=Response)
def delete_watchlist(
    rule_id: uuid.UUID,
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> Response:
    rule = db.get(WatchlistRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Watchlist rule not found")
    db.delete(rule)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/alerts", response_model=list[ThreatAlertOut])
def list_alerts(
    unread_only: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> list[ThreatAlert]:
    stmt = select(ThreatAlert).order_by(ThreatAlert.created_at.desc())
    if unread_only:
        stmt = stmt.where(ThreatAlert.is_read.is_(False))
    return list(db.scalars(stmt.limit(limit)).all())


@router.patch("/alerts/{alert_id}/read", response_model=ThreatAlertOut)
def mark_alert_read(
    alert_id: uuid.UUID,
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> ThreatAlert:
    alert = db.get(ThreatAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    alert.is_read = True
    db.commit()
    db.refresh(alert)
    return alert


@router.post("/alerts/read-all")
def mark_all_alerts_read(
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> dict[str, int]:
    res = db.execute(update(ThreatAlert).where(ThreatAlert.is_read.is_(False)).values(is_read=True))
    db.commit()
    return {"marked_read": int(res.rowcount or 0)}


@router.post("/sync-now")
def trigger_sync_now(
    payload: SyncNowRequest,
    db: Session = Depends(get_db),
    _: User | None = Depends(get_authorized_user),
) -> dict[str, object]:
    cfg = get_settings()
    try:
        ensure_default_watchlists(db)
        return run_realtime_sync_cycle(
            db,
            mode=payload.mode,
            source=payload.source,
            max_records=payload.max_records,
            settings=cfg,
            hub=alert_hub,
        )
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Real-time feed sync failed: {exc}",
        ) from exc


@router.get("/stream")
async def stream_realtime_events(once: bool = False) -> StreamingResponse:
    """Server-Sent Events (SSE) endpoint pushing live threat alerts and sync updates."""
    return StreamingResponse(
        alert_hub.subscribe(once=once),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
