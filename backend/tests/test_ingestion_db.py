"""PostgreSQL integration tests for idempotent ingestion, versioning, and API routes."""
from __future__ import annotations

import os
from collections.abc import Iterator

import httpx
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.db.models import Document, DocumentVersion, IngestionRun
from app.db.session import get_db
from app.ingestion.service import run_ingestion
from app.main import app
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
        s.query(DocumentVersion).delete()
        s.query(Document).delete()
        s.query(IngestionRun).delete()
        s.commit()
        yield s


def test_idempotent_reingestion_and_version_history(session: Session, tmp_path) -> None:
    current_desc = "Initial description."

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_sample_nvd_payload(description=current_desc))

    settings = Settings(data_dir=str(tmp_path), nvd_results_per_page=10)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        run1 = run_ingestion(session, "nvd", settings=settings, client=client, request_interval_seconds=0.0)
        assert run1.status == "succeeded"
        assert run1.inserted == 1
        assert run1.updated == 0
        assert run1.unchanged == 0

        # Re-ingest unchanged -> no-op
        run2 = run_ingestion(session, "nvd", settings=settings, client=client, request_interval_seconds=0.0)
        assert run2.status == "succeeded"
        assert run2.inserted == 0
        assert run2.updated == 0
        assert run2.unchanged == 1

        # Re-ingest modified -> previous state archived in document_versions, version bumped
        current_desc = "Updated advisory details."
        run3 = run_ingestion(session, "nvd", settings=settings, client=client, request_interval_seconds=0.0)
        assert run3.status == "succeeded"
        assert run3.inserted == 0
        assert run3.updated == 1
        assert run3.unchanged == 0

    doc = session.scalar(select(Document).where(Document.source == "nvd", Document.external_id == "CVE-2025-0001"))
    assert doc is not None
    assert doc.version == 2
    assert "Updated advisory details." in doc.text

    versions = list(session.scalars(select(DocumentVersion).where(DocumentVersion.document_id == doc.id)).all())
    assert len(versions) == 1
    assert versions[0].version == 1
    assert "Initial description." in versions[0].text
    assert versions[0].ingestion_run_id == run1.id


def test_kev_and_attack_coexist_with_nvd_and_record_failures(session: Session, tmp_path) -> None:
    kev_payload = _sample_kev_payload()
    kev_payload["vulnerabilities"].append({"vendorProject": "BrokenWithoutCVE"})
    attack_bundle = _sample_attack_bundle()

    def handler(request: httpx.Request) -> httpx.Response:
        if "kev" in str(request.url):
            return httpx.Response(200, json=kev_payload)
        return httpx.Response(200, json=attack_bundle)

    settings = Settings(
        data_dir=str(tmp_path),
        kev_feed_url="https://example.test/kev.json",
        attack_stix_url="https://example.test/attack.json",
    )
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        kev_run = run_ingestion(session, "kev", settings=settings, client=client)
        attack_run = run_ingestion(session, "attack", settings=settings, client=client)

    assert kev_run.inserted == 1
    assert kev_run.failed == 1
    assert kev_run.source_version == "2025.01.15"

    assert attack_run.inserted == 2
    assert attack_run.failed == 0
    assert attack_run.source_version == "16.1"


def test_failed_ingestion_marks_run_failed(session: Session, tmp_path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    settings = Settings(
        data_dir=str(tmp_path),
        kev_feed_url="https://example.test/kev.json",
        ingestion_retry_backoff_seconds=0.0,
    )
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        run = run_ingestion(session, "kev", settings=settings, client=client, raise_on_error=False)

    assert run.status == "failed"
    assert run.error is not None
    assert run.finished_at is not None


def test_ingestion_and_document_api_endpoints(session: Session, monkeypatch, tmp_path) -> None:
    kev_payload = _sample_kev_payload()

    def override_get_db():
        yield session

    def fake_fetch(source, **kwargs):
        from app.ingestion.kev import parse_kev_payload

        return parse_kev_payload(kev_payload, source_url="https://example.test/kev.json")

    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr("app.ingestion.service.fetch_source_batch", fake_fetch)

    try:
        client = TestClient(app)
        trigger_res = client.post("/api/ingestion/runs", json={"source": "kev"})
        assert trigger_res.status_code == 200
        run_data = trigger_res.json()
        assert run_data["inserted"] == 1
        assert run_data["source_version"] == "2025.01.15"

        runs_res = client.get("/api/ingestion/runs", params={"source": "kev"})
        assert runs_res.status_code == 200
        assert len(runs_res.json()) == 1

        docs_res = client.get("/api/documents", params={"source": "kev", "q": "CVE-2025-0001"})
        assert docs_res.status_code == 200
        assert docs_res.json()["total"] == 1

        detail_res = client.get("/api/documents/kev/CVE-2025-0001")
        assert detail_res.status_code == 200
        assert detail_res.json()["metadata"]["kev"] is True
        assert detail_res.json()["versions"] == []
    finally:
        app.dependency_overrides.clear()
