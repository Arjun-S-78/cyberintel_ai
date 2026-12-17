"""Relational schema. Qdrant holds vectors; PostgreSQL is the source of truth."""
import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger, Boolean, CheckConstraint, DateTime, Float, ForeignKey, Index,
    Integer, String, Text, UniqueConstraint, func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

SOURCES = ("nvd", "kev", "attack")
SYSTEMS = ("bm25", "vector", "hybrid", "hybrid_rerank")


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


def _now() -> Mapped[datetime]:
    return mapped_column(DateTime(timezone=True), server_default=func.now())


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint("role IN ('analyst','admin')", name="role"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="analyst")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = _now()


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_created_at", "created_at"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    username: Mapped[str | None] = mapped_column(String(64))  # kept even for failed logins
    action: Mapped[str] = mapped_column(String(32))  # login | login_failed | search | eval_run | ingest
    details: Mapped[dict] = mapped_column(JSONB, default=dict)
    ip_address: Mapped[str | None] = mapped_column(String(45))
    created_at: Mapped[datetime] = _now()


class IngestionRun(Base):
    __tablename__ = "ingestion_runs"
    __table_args__ = (
        CheckConstraint("source IN ('nvd','kev','attack')", name="source"),
        CheckConstraint("status IN ('running','succeeded','failed')", name="status"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    source: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16), default="running")
    source_url: Mapped[str | None] = mapped_column(Text)
    source_version: Mapped[str | None] = mapped_column(String(128))  # e.g. KEV catalogVersion
    started_at: Mapped[datetime] = _now()
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    records_seen: Mapped[int] = mapped_column(Integer, default=0)
    inserted: Mapped[int] = mapped_column(Integer, default=0)
    updated: Mapped[int] = mapped_column(Integer, default=0)
    unchanged: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)
    triggered_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class Document(Base):
    __tablename__ = "documents"
    __table_args__ = (
        UniqueConstraint("source", "external_id", name="source_external_id"),
        CheckConstraint("source IN ('nvd','kev','attack')", name="source"),
        Index("ix_documents_publication_date", "publication_date"),
        Index("ix_documents_metadata", "metadata", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    external_id: Mapped[str] = mapped_column(String(64))  # CVE-2024-1234 / T1059.001
    source: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(Text)
    text: Mapped[str] = mapped_column(Text)
    publication_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    url: Mapped[str | None] = mapped_column(Text)
    # CVSS, CWE, tactic, technique id, KEV flag. Python attr differs: "metadata" is reserved by SQLAlchemy.
    meta: Mapped[dict] = mapped_column("metadata", JSONB, default=dict)
    content_hash: Mapped[str] = mapped_column(String(64))  # sha256 of normalized content -> idempotency
    version: Mapped[int] = mapped_column(Integer, default=1)
    source_last_modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_ingested_at: Mapped[datetime] = _now()
    last_ingested_at: Mapped[datetime] = _now()
    last_ingestion_run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("ingestion_runs.id", ondelete="SET NULL")
    )

    chunks: Mapped[list["Chunk"]] = relationship(back_populates="document", cascade="all, delete-orphan")
    history: Mapped[list["DocumentVersion"]] = relationship(back_populates="document", cascade="all, delete-orphan")


class DocumentVersion(Base):
    """Snapshot of a document's PREVIOUS state, written when re-ingestion changes it."""
    __tablename__ = "document_versions"
    __table_args__ = (UniqueConstraint("document_id", "version", name="document_id_version"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    document_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(Text)
    text: Mapped[str] = mapped_column(Text)
    meta: Mapped[dict] = mapped_column("metadata", JSONB, default=dict)
    content_hash: Mapped[str] = mapped_column(String(64))
    ingestion_run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("ingestion_runs.id", ondelete="SET NULL"))
    superseded_at: Mapped[datetime] = _now()

    document: Mapped[Document] = relationship(back_populates="history")


class Chunk(Base):
    __tablename__ = "chunks"
    __table_args__ = (UniqueConstraint("document_id", "chunk_index", name="document_id_chunk_index"),)

    id: Mapped[uuid.UUID] = _uuid_pk()  # also used as the Qdrant point id
    document_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("documents.id", ondelete="CASCADE"), index=True)
    chunk_index: Mapped[int] = mapped_column(Integer)
    text: Mapped[str] = mapped_column(Text)
    char_start: Mapped[int] = mapped_column(Integer)
    char_end: Mapped[int] = mapped_column(Integer)
    token_count: Mapped[int | None] = mapped_column(Integer)
    content_hash: Mapped[str] = mapped_column(String(64))
    embedded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # NULL = not yet in Qdrant

    document: Mapped[Document] = relationship(back_populates="chunks")


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[uuid.UUID] = _uuid_pk()
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), index=True)
    query: Mapped[str] = mapped_column(Text)
    filters: Mapped[dict] = mapped_column(JSONB, default=dict)
    result: Mapped[dict] = mapped_column(JSONB, default=dict)   # structured cited answer
    stage_latency_ms: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = _now()


class EvalGoldSet(Base):
    __tablename__ = "eval_gold_sets"

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(128), unique=True)
    build_method: Mapped[str] = mapped_column(Text)  # documents HOW it was built (spec requirement)
    seed: Mapped[int] = mapped_column(Integer)
    spot_checked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = _now()

    queries: Mapped[list["EvalGoldQuery"]] = relationship(back_populates="gold_set", cascade="all, delete-orphan")


class EvalGoldQuery(Base):
    __tablename__ = "eval_gold_queries"

    id: Mapped[uuid.UUID] = _uuid_pk()
    gold_set_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eval_gold_sets.id", ondelete="CASCADE"), index=True)
    query: Mapped[str] = mapped_column(Text)
    query_type: Mapped[str] = mapped_column(String(32))  # e.g. kev_vendor, cve_to_cwe, technique_desc
    spot_check_status: Mapped[str] = mapped_column(String(16), default="unchecked")

    gold_set: Mapped[EvalGoldSet] = relationship(back_populates="queries")
    relevant: Mapped[list["EvalGoldRelevance"]] = relationship(back_populates="query", cascade="all, delete-orphan")


class EvalGoldRelevance(Base):
    __tablename__ = "eval_gold_relevance"
    __table_args__ = (UniqueConstraint("query_id", "source", "external_id", name="query_doc"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    query_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eval_gold_queries.id", ondelete="CASCADE"), index=True)
    # Reference by (source, external_id), not documents.id, so gold sets survive re-ingestion.
    source: Mapped[str] = mapped_column(String(16))
    external_id: Mapped[str] = mapped_column(String(64))
    grade: Mapped[int] = mapped_column(Integer, default=1)  # graded relevance for nDCG

    query: Mapped[EvalGoldQuery] = relationship(back_populates="relevant")


class EvalRun(Base):
    __tablename__ = "eval_runs"
    __table_args__ = (CheckConstraint("status IN ('running','succeeded','failed')", name="status"),)

    id: Mapped[uuid.UUID] = _uuid_pk()
    gold_set_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eval_gold_sets.id", ondelete="RESTRICT"))
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    seed: Mapped[int] = mapped_column(Integer)
    config: Mapped[dict] = mapped_column(JSONB, default=dict)  # k, RRF weights, models, thresholds
    status: Mapped[str] = mapped_column(String(16), default="running")
    started_at: Mapped[datetime] = _now()
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    system_results: Mapped[list["EvalSystemResult"]] = relationship(back_populates="run", cascade="all, delete-orphan")


class EvalSystemResult(Base):
    __tablename__ = "eval_system_results"
    __table_args__ = (
        UniqueConstraint("run_id", "system", name="run_system"),
        CheckConstraint("system IN ('bm25','vector','hybrid','hybrid_rerank')", name="system"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eval_runs.id", ondelete="CASCADE"), index=True)
    system: Mapped[str] = mapped_column(String(16))
    metrics: Mapped[dict] = mapped_column(JSONB, default=dict)      # P@K, R@K, MRR, nDCG@K, faithfulness, coverage
    latency_p50_ms: Mapped[float | None] = mapped_column(Float)
    latency_p95_ms: Mapped[float | None] = mapped_column(Float)
    per_query: Mapped[list] = mapped_column(JSONB, default=list)

    run: Mapped[EvalRun] = relationship(back_populates="system_results")


class WatchlistRule(Base):
    """Monitored vendor, product, CVE, or technique keyword rule for real-time alerts."""

    __tablename__ = "watchlist_rules"

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(128))
    keyword: Mapped[str] = mapped_column(String(128), index=True)
    min_risk_score: Mapped[int] = mapped_column(Integer, default=40)
    kev_only: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = _now()

    alerts: Mapped[list["ThreatAlert"]] = relationship(back_populates="rule", cascade="all, delete-orphan")


class ThreatAlert(Base):
    """Deduplicated real-time threat alert generated when ingested intel matches a WatchlistRule."""

    __tablename__ = "threat_alerts"
    __table_args__ = (
        UniqueConstraint("rule_id", "source", "external_id", name="rule_doc"),
        CheckConstraint("source IN ('nvd','kev','attack')", name="source"),
        Index("ix_threat_alerts_created_at", "created_at"),
    )

    id: Mapped[uuid.UUID] = _uuid_pk()
    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("watchlist_rules.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(16))
    external_id: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(Text)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    priority_tier: Mapped[str] = mapped_column(String(24), default="P2-MEDIUM")
    summary: Mapped[str] = mapped_column(Text)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = _now()

    rule: Mapped[WatchlistRule] = relationship(back_populates="alerts")
