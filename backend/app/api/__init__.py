"""API routers."""
from app.api.auth import router as auth_router
from app.api.evaluation import router as evaluation_router
from app.api.ingestion import router as ingestion_router
from app.api.intelligence import router as intelligence_router
from app.api.investigate import router as investigate_router
from app.api.processing import router as processing_router

__all__ = [
    "auth_router",
    "evaluation_router",
    "ingestion_router",
    "intelligence_router",
    "investigate_router",
    "processing_router",
]
