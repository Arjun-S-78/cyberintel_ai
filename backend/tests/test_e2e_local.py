"""Full end-to-end FastAPI tests exercising all 9 steps against local SQLite + memory:// Qdrant."""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.vector_store import QdrantStore


@pytest.fixture()
def e2e_client(tmp_path: Path, monkeypatch) -> Iterator[TestClient]:
    db_file = tmp_path / "e2e_test.db"
    eng = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})

    @event.listens_for(eng, "connect")
    def _fk_on(dbapi_conn, _rec) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(eng)
    TestSession = sessionmaker(bind=eng, expire_on_commit=False)

    QdrantStore._memory_collections.pop("e2e_local_chunks", None)
    cfg = Settings(
        database_url=f"sqlite:///{db_file}",
        qdrant_url="memory://",
        qdrant_collection="e2e_local_chunks",
        embedding_provider="local_hash",
        reranker_provider="heuristic",
        jwt_secret="e2e-test-jwt-secret-key-32-bytes",
        data_dir=str(tmp_path),
    )

    def override_get_db() -> Iterator[Session]:
        with TestSession() as s:
            yield s

    for mod in (
        "app.api.ingestion",
        "app.api.processing",
        "app.api.investigate",
        "app.api.realtime",
        "app.evaluation.runner",
        "app.auth.dependencies",
        "app.auth.security",
        "app.main",
    ):
        monkeypatch.setattr(f"{mod}.get_settings", lambda: cfg, raising=False)

    monkeypatch.setattr("app.db.session.SessionLocal", TestSession)
    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()
        QdrantStore._memory_collections.pop("e2e_local_chunks", None)
        eng.dispose()


def test_full_e2e_workflow(e2e_client: TestClient) -> None:
    # 1. Auth bootstrap (first user = admin) + RBAC + failed login audit
    reg_admin = e2e_client.post("/api/auth/register", json={"username": "secadmin", "password": "Password123!"})
    assert reg_admin.status_code == 201
    assert reg_admin.json()["role"] == "admin"

    reg_analyst = e2e_client.post("/api/auth/register", json={"username": "analyst1", "password": "Password123!"})
    assert reg_analyst.status_code == 201
    assert reg_analyst.json()["role"] == "analyst"

    bad_login = e2e_client.post("/api/auth/login", json={"username": "secadmin", "password": "WrongPassword!"})
    assert bad_login.status_code == 401

    login_analyst = e2e_client.post("/api/auth/login", json={"username": "analyst1", "password": "Password123!"})
    assert login_analyst.status_code == 200
    analyst_headers = {"Authorization": f"Bearer {login_analyst.json()['access_token']}"}
    assert e2e_client.get("/api/audit-logs", headers=analyst_headers).status_code == 403

    login_admin = e2e_client.post("/api/auth/login", json={"username": "secadmin", "password": "Password123!"})
    assert login_admin.status_code == 200
    admin_headers = {"Authorization": f"Bearer {login_admin.json()['access_token']}"}

    # 2. Sample ingestion + chunking + Qdrant indexing
    sample_res = e2e_client.post("/api/ingestion/sample", headers=admin_headers)
    assert sample_res.status_code == 200
    sample_body = sample_res.json()
    assert sample_body["documents_scanned"] == 12
    assert sample_body["chunks_created"] >= 12
    assert sample_body["chunks_indexed"] == sample_body["chunks_created"]

    # Idempotent re-run produces 0 new insertions and 0 new chunks
    sample_again = e2e_client.post("/api/ingestion/sample", headers=admin_headers)
    assert sample_again.status_code == 200
    assert all(r["inserted"] == 0 and r["updated"] == 0 for r in sample_again.json()["runs"])

    proc_status = e2e_client.get("/api/processing/status").json()
    assert proc_status["total_documents"] == 12
    assert proc_status["unembedded_chunks"] == 0

    doc_detail = e2e_client.get("/api/documents/nvd/CVE-2021-44228")
    assert doc_detail.status_code == 200
    assert doc_detail.json()["metadata"]["cvss_score"] == 10.0

    # 3. Investigate across systems
    inv_res = e2e_client.post(
        "/api/investigate",
        headers=admin_headers,
        json={
            "query": "Apache Log4j2 JNDI remote code execution CVE-2021-44228",
            "system": "hybrid_rerank",
            "top_k": 4,
            "kev_only": False,
        },
    )
    assert inv_res.status_code == 200
    inv_body = inv_res.json()
    assert inv_body["evidence"]["citation_coverage"] == 1.0
    assert inv_body["citations"][0]["external_id"] == "CVE-2021-44228"
    assert len(e2e_client.get("/api/investigations").json()) == 1

    # 4. Evaluation Lab: seed gold set -> spot-check -> 4-system benchmark
    gs_res = e2e_client.post(
        "/api/eval/gold-sets/seed",
        headers=admin_headers,
        json={"name": "e2e_seed_v1", "seed": 42, "max_queries": 12},
    )
    assert gs_res.status_code == 200
    gs_body = gs_res.json()
    assert len(gs_body["queries"]) == 12

    q_id = gs_body["queries"][0]["id"]
    spot_res = e2e_client.patch(f"/api/eval/gold-queries/{q_id}", json={"spot_check_status": "verified"})
    assert spot_res.status_code == 200
    assert spot_res.json()["spot_check_status"] == "verified"

    eval_res = e2e_client.post(
        "/api/eval/runs",
        headers=admin_headers,
        json={"gold_set_id": gs_body["id"], "top_k": 5, "seed": 42, "evaluate_generation": True},
    )
    assert eval_res.status_code == 200
    eval_body = eval_res.json()
    assert eval_body["status"] == "succeeded"
    assert {sr["system"] for sr in eval_body["system_results"]} == {
        "bm25",
        "vector",
        "hybrid",
        "hybrid_rerank",
    }
    for sr in eval_body["system_results"]:
        assert sr["metrics"]["mrr"] > 0.5
        assert len(sr["per_query"]) == 12

    # 5. Cross-source Threat Posture & CVE Correlation
    overview_res = e2e_client.get("/api/intelligence/overview", headers=admin_headers)
    assert overview_res.status_code == 200
    overview = overview_res.json()
    assert overview["total_unique_cves"] == 4
    assert overview["kev_exploited_cves"] == 4
    assert overview["ransomware_linked_cves"] == 3
    assert overview["prioritized_vulnerabilities"][0]["cve_id"] == "CVE-2021-44228"

    corr_res = e2e_client.get("/api/intelligence/correlate/CVE-2021-44228", headers=admin_headers)
    assert corr_res.status_code == 200
    assert corr_res.json()["priority_tier"] == "P0-CRITICAL"
    assert len(corr_res.json()["mapped_attack"]) >= 1

    # 5b. Threat Knowledge Graph
    graph_res = e2e_client.get("/api/intelligence/graph", params={"cve_id": "CVE-2021-44228"}, headers=admin_headers)
    assert graph_res.status_code == 200
    graph_body = graph_res.json()
    assert any(n["kind"] == "cve" for n in graph_body["nodes"])
    assert len(graph_body["edges"]) >= 1

    # 5c. Passive SBOM Exposure Analysis
    exp_res = e2e_client.post(
        "/api/exposure/analyze",
        headers=admin_headers,
        json={"filename": "requirements.txt", "content": "log4j-core==2.14.1\nfastapi==0.115.6"},
    )
    assert exp_res.status_code == 200
    exp_body = exp_res.json()
    assert exp_body["packages_parsed"] == 2
    assert "log4j-core" in exp_body["matched_packages"]
    assert exp_body["findings"][0]["cve_id"] == "CVE-2021-44228"

    # 5d. Real-Time Watchlists, Alerts & SSE Stream
    wl_res = e2e_client.post(
        "/api/realtime/watchlists",
        headers=admin_headers,
        json={"name": "Fortinet Watch", "keyword": "fortinet", "min_risk_score": 50, "kev_only": True},
    )
    assert wl_res.status_code == 201
    sync_res = e2e_client.post("/api/realtime/sync-now", headers=admin_headers, json={"mode": "evaluate"})
    assert sync_res.status_code == 200

    alerts_res = e2e_client.get("/api/realtime/alerts", headers=admin_headers)
    assert alerts_res.status_code == 200
    alerts = alerts_res.json()
    assert len(alerts) >= 1
    read_res = e2e_client.patch(f"/api/realtime/alerts/{alerts[0]['id']}/read", headers=admin_headers)
    assert read_res.status_code == 200 and read_res.json()["is_read"] is True

    sse_res = e2e_client.get("/api/realtime/stream", params={"once": "true"})
    assert sse_res.status_code == 200
    assert "event: connected" in sse_res.text

    # 5e. Streaming RAG Investigation
    stream_res = e2e_client.post(
        "/api/investigate/stream",
        headers=admin_headers,
        json={"query": "CVE-2021-44228 Log4j2", "system": "hybrid_rerank", "top_k": 4},
    )
    assert stream_res.status_code == 200
    assert "event: stage" in stream_res.text
    assert "event: token" in stream_res.text
    assert "event: complete" in stream_res.text

    # 6. Audit log contains login, login_failed, ingest, search, eval_run, exposure_scan
    logs = e2e_client.get("/api/audit-logs", headers=admin_headers).json()
    actions = {entry["action"] for entry in logs}
    assert {"login", "login_failed", "ingest", "search", "eval_run", "exposure_scan"} <= actions
