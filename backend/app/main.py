import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.api import (
    auth_router,
    evaluation_router,
    ingestion_router,
    intelligence_router,
    investigate_router,
    processing_router,
)
from app.core.config import get_settings
from app.db.session import engine

app = FastAPI(title="CyberIntel AI", version="0.2.0")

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
