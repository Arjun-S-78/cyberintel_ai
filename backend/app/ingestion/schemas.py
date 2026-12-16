"""Normalized ingestion data models and deterministic hashing helpers."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

SourceName = Literal["nvd", "kev", "attack"]


def parse_datetime(value: str | None) -> datetime | None:
    """Parse an ISO-8601 date or datetime string into a timezone-aware UTC datetime."""
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_dt_for_hash(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


@dataclass(slots=True)
class NormalizedDocument:
    """Canonical representation of an ingested threat-intelligence document."""

    source: SourceName
    external_id: str
    title: str
    text: str
    publication_date: datetime | None = None
    source_last_modified: datetime | None = None
    url: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.external_id = self.external_id.strip()
        self.title = self.title.strip()
        self.text = self.text.strip()
        if not self.external_id:
            raise ValueError("external_id must not be empty")
        if len(self.external_id) > 64:
            raise ValueError(f"external_id exceeds 64 chars: {self.external_id}")
        if not self.title:
            raise ValueError(f"title must not be empty for {self.external_id}")
        if not self.text:
            raise ValueError(f"text must not be empty for {self.external_id}")

    def compute_content_hash(self) -> str:
        """Return a deterministic SHA-256 hex digest of all normalized content."""
        payload = {
            "source": self.source,
            "external_id": self.external_id,
            "title": self.title,
            "text": self.text,
            "publication_date": _format_dt_for_hash(self.publication_date),
            "source_last_modified": _format_dt_for_hash(self.source_last_modified),
            "url": self.url,
            "meta": self.meta,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class IngestionBatch:
    """Parsed output from a single source fetch."""

    source: SourceName
    source_url: str
    source_version: str | None
    documents: list[NormalizedDocument] = field(default_factory=list)
    parse_failures: int = 0
