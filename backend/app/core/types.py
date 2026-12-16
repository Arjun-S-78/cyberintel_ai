"""Shared retrieval and filtering types used across RAG pipeline modules."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class SearchFilters:
    """Metadata and temporal filters applied uniformly across retrieval stages."""

    sources: list[str] | None = None
    kev_only: bool = False
    min_cvss: float | None = None
    severity: str | None = None
    date_from: datetime | None = None
    date_to: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sources": self.sources,
            "kev_only": self.kev_only,
            "min_cvss": self.min_cvss,
            "severity": self.severity,
            "date_from": self.date_from.isoformat() if self.date_from else None,
            "date_to": self.date_to.isoformat() if self.date_to else None,
        }


@dataclass(slots=True)
class RetrievedChunk:
    """Single retrieved chunk flowing through BM25, Vector, RRF, Reranker, and Generation."""

    chunk_id: uuid.UUID
    document_id: uuid.UUID
    source: str
    external_id: str
    title: str
    text: str
    url: str | None
    meta: dict[str, Any]
    chunk_index: int
    score: float
    publication_date: datetime | None = None
    stage_scores: dict[str, float] = field(default_factory=dict)


def matches_filters(
    *,
    source: str,
    meta: dict[str, Any],
    publication_date: datetime | None,
    filters: SearchFilters | None,
) -> bool:
    """Return True if a document/chunk satisfies ``filters``."""
    if filters is None:
        return True
    if filters.sources and source not in filters.sources:
        return False
    if filters.kev_only and not bool(meta.get("kev") or source == "kev"):
        return False
    if filters.min_cvss is not None:
        raw_score = meta.get("cvss_score")
        if raw_score is None or float(raw_score) < filters.min_cvss:
            return False
    if filters.severity:
        sev = str(meta.get("cvss_severity") or "").upper()
        if sev != filters.severity.strip().upper():
            return False
    if filters.date_from is not None:
        if publication_date is None or publication_date < filters.date_from:
            return False
    if filters.date_to is not None:
        if publication_date is None or publication_date > filters.date_to:
            return False
    return True
