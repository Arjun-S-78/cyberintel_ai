from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.api import (
    auth_router,
    evaluation_router,
    exposure_router,
    ingestion_router,
    intelligence_router,
    investigate_router,
    processing_router,
    realtime_router,
)
from app.core.config import get_settings
from app.db.session import SessionLocal, engine
from app.realtime import alert_hub, ensure_default_watchlists, run_realtime_sync_cycle

logger = logging.getLogger(__name__)


async def _realtime_poller(interval_seconds: int) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            with SessionLocal() as session:
                ensure_default_watchlists(session)
                run_realtime_sync_cycle(session, mode="live", source="kev", max_records=50, hub=alert_hub)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Background real-time sync cycle failed: %s", exc)


@contextlib.asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    poll_sec = get_settings().realtime_poll_seconds
    task: asyncio.Task[None] | None = None
    if poll_sec > 0:
        task = asyncio.create_task(_realtime_poller(poll_sec))
    try:
        yield
    finally:
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task


app = FastAPI(title="CyberIntel AI", version="0.3.0", lifespan=lifespan)

origins = [origin.strip() for origin in get_settings().cors_origins.split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(ingestion_router)
app.include_router(intelligence_router)
app.include_router(processing_router)
app.include_router(investigate_router)
app.include_router(evaluation_router)
app.include_router(exposure_router)
app.include_router(realtime_router)


@app.get("/api/health/live")
def live() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/health/ready")
def ready() -> dict[str, object]:
    """Readiness: verifies PostgreSQL and Qdrant are reachable."""
    cfg = get_settings()
    checks: dict[str, str] = {}
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        checks["postgres"] = "ok"
    except Exception as exc:  # noqa: BLE001 - report, don't crash
        checks["postgres"] = f"error: {type(exc).__name__}"

    q_url = cfg.qdrant_url.strip().lower()
    if q_url.startswith(("memory://", "local://")):
        checks["qdrant"] = "ok"
    else:
        try:
            r = httpx.get(f"{cfg.qdrant_url}/readyz", timeout=2.0)
            checks["qdrant"] = "ok" if r.status_code == 200 else f"error: HTTP {r.status_code}"
        except Exception as exc:  # noqa: BLE001
            checks["qdrant"] = f"error: {type(exc).__name__}"
    return {"status": "ok" if all(v == "ok" for v in checks.values()) else "degraded", "checks": checks}
