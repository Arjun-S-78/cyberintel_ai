"""End-to-end PostgreSQL integration test across all 9 steps (requires TEST_DATABASE_URL)."""
from __future__ import annotations

import os
from collections.abc import Iterator

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.db.models import (
    AuditLog,
    Chunk,
    Document,
    DocumentVersion,
    EvalGoldSet,
    EvalRun,
    IngestionRun,
    Investigation,
    User,
)
from app.db.session import get_db
from app.ingestion.service import run_ingestion
from app.main import app
from app.processing import process_documents
from app.vector_store import QdrantStore, index_chunks
from tests.test_ingestion_parsers import _sample_attack_bundle, _sample_kev_payload, _sample_nvd_payload

URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_DATABASE_URL not set")


@pytest.fixture(scope="module")
def db_engine():
    os.environ["DATABASE_URL"] = URL
    from app.core.config import get_settings

    get_settings.cache_clear()
    eng = create_engine(URL)
    cfg = Config("alembic.ini")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    yield eng
    command.downgrade(cfg, "base")


@pytest.fixture()
def session(db_engine) -> Iterator[Session]:
    SessionFactory = sessionmaker(bind=db_engine, expire_on_commit=False)
    with SessionFactory() as s:
        for model in (
            EvalRun,
            EvalGoldSet,
            Investigation,
            Chunk,
            DocumentVersion,
            Document,
            IngestionRun,
            AuditLog,
            User,
        ):
            s.query(model).delete()
        s.commit()
        yield s


def test_full_pipeline_ingest_process_investigate_eval_auth(session: Session, monkeypatch, tmp_path) -> None:
    cfg = Settings(
        data_dir=str(tmp_path),
        qdrant_url="memory://",
        embedding_provider="local_hash",
        reranker_provider="heuristic",
        jwt_secret="integration-test-jwt-secret",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "kev" in url:
            return httpx.Response(200, json=_sample_kev_payload())
        if "attack" in url:
            return httpx.Response(200, json=_sample_attack_bundle())
        return httpx.Response(200, json=_sample_nvd_payload())

    with httpx.Client(transport=httpx.MockTransport(handler)) as http_client:
        run_ingestion(session, "nvd", settings=cfg, client=http_client, request_interval_seconds=0.0)
        run_ingestion(session, "kev", settings=cfg, client=http_client)
        run_ingestion(session, "attack", settings=cfg, client=http_client)

    proc = process_documents(session, settings=cfg)
    assert proc.documents_scanned == 4
    assert proc.chunks_created >= 4

    mem_store = QdrantStore("memory://", "e2e_chunks")
    idx = index_chunks(session, store=mem_store, settings=cfg)
    assert idx.chunks_indexed == proc.chunks_created

    def override_get_db():
        yield session

    monkeypatch.setattr("app.api.investigate.get_settings", lambda: cfg)
    monkeypatch.setattr("app.api.investigate.QdrantStore", lambda url, col: mem_store)
    monkeypatch.setattr("app.evaluation.runner.QdrantStore", lambda url, col: mem_store)
    app.dependency_overrides[get_db] = override_get_db

    try:
        client = TestClient(app)

        reg = client.post("/api/auth/register", json={"username": "admin1", "password": "Password123!"})
        assert reg.status_code == 201
        assert reg.json()["role"] == "admin"

        login = client.post("/api/auth/login", json={"username": "admin1", "password": "Password123!"})
        assert login.status_code == 200
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        inv = client.post(
            "/api/investigate",
            headers=headers,
            json={"query": "CVE-2025-0001 remote code execution", "system": "hybrid_rerank", "top_k": 4},
        )
        assert inv.status_code == 200
        inv_body = inv.json()
        assert inv_body["evidence"]["citation_coverage"] == 1.0
        assert len(inv_body["citations"]) >= 1

        seed_res = client.post("/api/eval/gold-sets/seed", headers=headers, json={"name": "e2e_seed", "seed": 42, "max_queries": 10})
        assert seed_res.status_code == 200
        gs_id = seed_res.json()["id"]

        eval_res = client.post("/api/eval/runs", headers=headers, json={"gold_set_id": gs_id, "top_k": 4, "seed": 42})
        assert eval_res.status_code == 200
        eval_body = eval_res.json()
        assert eval_body["status"] == "succeeded"
        assert {sr["system"] for sr in eval_body["system_results"]} == {"bm25", "vector", "hybrid", "hybrid_rerank"}

        audit_res = client.get("/api/audit-logs", headers=headers)
        assert audit_res.status_code == 200
        assert len(audit_res.json()) >= 3
    finally:
        app.dependency_overrides.clear()
