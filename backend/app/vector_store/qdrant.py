"""Qdrant REST API vector store client (with memory:// mode for unit tests)."""
from __future__ import annotations

import json
import math
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from app.core.types import RetrievedChunk, SearchFilters, matches_filters
from app.ingestion.schemas import parse_datetime


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def build_qdrant_filter(filters: SearchFilters | None) -> dict[str, Any] | None:
    """Translate ``SearchFilters`` into a Qdrant ``filter`` payload."""
    if filters is None:
        return None
    must: list[dict[str, Any]] = []
    if filters.sources:
        if len(filters.sources) == 1:
            must.append({"key": "source", "match": {"value": filters.sources[0]}})
        else:
            must.append({"key": "source", "match": {"any": filters.sources}})
    if filters.kev_only:
        must.append({"key": "kev", "match": {"value": True}})
    if filters.min_cvss is not None:
        must.append({"key": "cvss_score", "range": {"gte": filters.min_cvss}})
    if filters.severity:
        must.append({"key": "cvss_severity", "match": {"value": filters.severity.strip().upper()}})
    if filters.date_from is not None or filters.date_to is not None:
        dt_range: dict[str, float] = {}
        if filters.date_from is not None:
            dt = filters.date_from if filters.date_from.tzinfo else filters.date_from.replace(tzinfo=timezone.utc)
            dt_range["gte"] = dt.timestamp()
        if filters.date_to is not None:
            dt = filters.date_to if filters.date_to.tzinfo else filters.date_to.replace(tzinfo=timezone.utc)
            dt_range["lte"] = dt.timestamp()
        must.append({"key": "publication_ts", "range": dt_range})
    return {"must": must} if must else None


class QdrantStore:
    """Thin Qdrant REST client using ``chunks.id`` as the point ID (ADR-002).

    Supports ``http(s)://`` (real Qdrant server), ``memory://`` (shared in-process
    store per collection), and ``local://<dir>`` (JSON-persisted local store).
    """

    _lock = threading.Lock()
    _memory_collections: dict[str, dict[str, tuple[list[float], dict[str, Any]]]] = {}

    def __init__(
        self,
        url: str,
        collection_name: str = "cyberintel_chunks",
        *,
        client: httpx.Client | None = None,
        timeout: float = 15.0,
    ) -> None:
        raw_url = url.strip()
        lower_url = raw_url.lower()
        self._is_memory = lower_url.startswith("memory://")
        self._local_dir: Path | None = Path(raw_url[len("local://") :]) if lower_url.startswith("local://") else None
        self.url = raw_url.rstrip("/")
        self.collection_name = collection_name
        self._client = client
        self._timeout = timeout
        if self._is_memory or self._local_dir is not None:
            self._load_local_if_needed()

    @property
    def _is_embedded(self) -> bool:
        return self._is_memory or self._local_dir is not None

    def _local_file(self) -> Path | None:
        if self._local_dir is None:
            return None
        return self._local_dir / f"{self.collection_name}.json"

    def _get_embedded_map(self) -> dict[str, tuple[list[float], dict[str, Any]]]:
        with self._lock:
            return self._memory_collections.setdefault(self.collection_name, {})

    def _load_local_if_needed(self) -> None:
        path = self._local_file()
        if path is None:
            return
        with self._lock:
            if self.collection_name in self._memory_collections:
                return
            if path.exists():
                raw = json.loads(path.read_text(encoding="utf-8"))
                self._memory_collections[self.collection_name] = {
                    pid: (list(entry["vector"]), dict(entry["payload"]))
                    for pid, entry in raw.items()
                }
            else:
                self._memory_collections[self.collection_name] = {}

    def _flush_local(self) -> None:
        path = self._local_file()
        if path is None:
            return
        with self._lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            data = self._memory_collections.get(self.collection_name, {})
            serialized = {pid: {"vector": vec, "payload": payload} for pid, (vec, payload) in data.items()}
            path.write_text(json.dumps(serialized), encoding="utf-8")

    def _with_client(self) -> tuple[httpx.Client, bool]:
        if self._client is not None:
            return self._client, False
        return httpx.Client(base_url=self.url, timeout=self._timeout), True

    def ensure_collection(self, vector_size: int) -> None:
        if self._is_embedded:
            self._get_embedded_map()
            return
        client, owns = self._with_client()
        try:
            url_prefix = "" if client.base_url else self.url
            resp = client.get(f"{url_prefix}/collections/{self.collection_name}")
            if resp.status_code == 200:
                return
            if resp.status_code != 404:
                resp.raise_for_status()
            create_resp = client.put(
                f"{url_prefix}/collections/{self.collection_name}",
                json={"vectors": {"size": vector_size, "distance": "Cosine"}},
            )
            create_resp.raise_for_status()
        finally:
            if owns:
                client.close()

    def upsert_points(self, points: list[dict[str, Any]]) -> None:
        if not points:
            return
        if self._is_embedded:
            store = self._get_embedded_map()
            with self._lock:
                for pt in points:
                    store[str(pt["id"])] = (list(pt["vector"]), dict(pt["payload"]))
            self._flush_local()
            return
        client, owns = self._with_client()
        try:
            url_prefix = "" if client.base_url else self.url
            resp = client.put(
                f"{url_prefix}/collections/{self.collection_name}/points",
                params={"wait": "true"},
                json={"points": points},
            )
            resp.raise_for_status()
        finally:
            if owns:
                client.close()

    def delete_points(self, chunk_ids: list[uuid.UUID]) -> None:
        if not chunk_ids:
            return
        str_ids = [str(cid) for cid in chunk_ids]
        if self._is_embedded:
            store = self._get_embedded_map()
            with self._lock:
                for sid in str_ids:
                    store.pop(sid, None)
            self._flush_local()
            return
        client, owns = self._with_client()
        try:
            url_prefix = "" if client.base_url else self.url
            resp = client.post(
                f"{url_prefix}/collections/{self.collection_name}/points/delete",
                params={"wait": "true"},
                json={"points": str_ids},
            )
            if resp.status_code == 404:
                return
            resp.raise_for_status()
        finally:
            if owns:
                client.close()

    def search(
        self,
        vector: list[float],
        *,
        top_k: int = 20,
        filters: SearchFilters | None = None,
    ) -> list[RetrievedChunk]:
        if top_k <= 0:
            return []
        if self._is_embedded:
            return self._search_memory(vector, top_k=top_k, filters=filters)

        client, owns = self._with_client()
        try:
            url_prefix = "" if client.base_url else self.url
            body: dict[str, Any] = {
                "vector": vector,
                "limit": top_k,
                "with_payload": True,
            }
            q_filter = build_qdrant_filter(filters)
            if q_filter is not None:
                body["filter"] = q_filter
            resp = client.post(
                f"{url_prefix}/collections/{self.collection_name}/points/search",
                json=body,
            )
            if resp.status_code == 404:
                return []
            resp.raise_for_status()
            raw_hits = resp.json().get("result") or []
            return [self._payload_to_hit(str(item["id"]), float(item["score"]), item.get("payload") or {}) for item in raw_hits]
        finally:
            if owns:
                client.close()

    def _search_memory(
        self,
        vector: list[float],
        *,
        top_k: int,
        filters: SearchFilters | None,
    ) -> list[RetrievedChunk]:
        store = self._get_embedded_map()
        with self._lock:
            snapshot = list(store.items())
        scored: list[RetrievedChunk] = []
        for pid, (vec, payload) in snapshot:
            pub_dt = parse_datetime(payload.get("publication_date"))
            if not matches_filters(
                source=str(payload.get("source") or ""),
                meta=dict(payload.get("meta") or {}),
                publication_date=pub_dt,
                filters=filters,
            ):
                continue
            sim = _cosine_similarity(vector, vec)
            scored.append(self._payload_to_hit(pid, sim, payload))
        scored.sort(key=lambda item: item.score, reverse=True)
        return scored[:top_k]

    @staticmethod
    def _payload_to_hit(point_id: str, score: float, payload: dict[str, Any]) -> RetrievedChunk:
        pub_dt = parse_datetime(payload.get("publication_date"))
        return RetrievedChunk(
            chunk_id=uuid.UUID(str(payload.get("chunk_id") or point_id)),
            document_id=uuid.UUID(str(payload["document_id"])),
            source=str(payload["source"]),
            external_id=str(payload["external_id"]),
            title=str(payload["title"]),
            text=str(payload["text"]),
            url=payload.get("url"),
            meta=dict(payload.get("meta") or {}),
            chunk_index=int(payload.get("chunk_index", 0)),
            score=score,
            publication_date=pub_dt,
            stage_scores={"vector": score},
        )
