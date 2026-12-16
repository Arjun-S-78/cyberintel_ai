from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_liveness() -> None:
    assert client.get("/api/health/live").json() == {"status": "ok"}


def test_readiness_reports_each_dependency() -> None:
    body = client.get("/api/health/ready").json()
    assert set(body["checks"]) == {"postgres", "qdrant"}
    assert body["status"] in {"ok", "degraded"}
