"""Integration tests: run real migrations against PostgreSQL (TEST_DATABASE_URL)."""
import os

import pytest
from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.autogenerate import compare_metadata
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.base import Base
from app.db.models import Document

URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_DATABASE_URL not set")


@pytest.fixture(scope="module")
def engine(monkeypatch_module=None):
    os.environ["DATABASE_URL"] = URL
    from app.core.config import get_settings
    get_settings.cache_clear()
    eng = create_engine(URL)
    cfg = Config("alembic.ini")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    yield eng
    command.downgrade(cfg, "base")


def test_all_tables_created(engine) -> None:
    assert set(Base.metadata.tables) <= set(inspect(engine).get_table_names())


def test_models_match_migrations(engine) -> None:
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []


def test_document_identity_is_unique_per_source(engine) -> None:
    """Idempotent re-ingestion relies on (source, external_id) being unique."""
    def doc() -> Document:
        return Document(external_id="CVE-2024-1234", source="nvd", title="t", text="x", content_hash="h")

    with Session(engine) as s:
        s.add(doc()); s.commit()
        s.add(doc())
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()
        s.query(Document).delete(); s.commit()


def test_invalid_source_rejected(engine) -> None:
    with Session(engine) as s:
        s.add(Document(external_id="X", source="bogus", title="t", text="x", content_hash="h"))
        with pytest.raises(IntegrityError):
            s.commit()
