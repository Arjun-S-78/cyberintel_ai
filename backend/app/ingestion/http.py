"""Shared HTTP fetch, retry, and raw payload caching helpers for ingestion."""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger(__name__)
RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}


def fetch_json(
    url: str,
    *,
    client: httpx.Client | None = None,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 60.0,
    max_retries: int = 3,
    backoff_seconds: float = 2.0,
) -> dict[str, Any]:
    """GET JSON from ``url`` with bounded retries on transient errors."""
    owns_client = client is None
    active_client = client or httpx.Client(timeout=timeout, follow_redirects=True)
    try:
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                response = active_client.get(url, params=params, headers=headers)
                if response.status_code in RETRYABLE_STATUS_CODES and attempt < max_retries:
                    retry_after = response.headers.get("Retry-After")
                    delay = float(retry_after) if retry_after and retry_after.isdigit() else backoff_seconds * (2**attempt)
                    time.sleep(min(delay, 30.0))
                    continue
                response.raise_for_status()
                data = response.json()
                if not isinstance(data, dict):
                    raise ValueError(f"Expected JSON object from {url}, got {type(data).__name__}")
                return data
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt >= max_retries:
                    raise
                time.sleep(min(backoff_seconds * (2**attempt), 30.0))
        assert last_exc is not None  # pragma: no cover
        raise last_exc
    finally:
        if owns_client:
            active_client.close()


def load_json_file(path: Path) -> dict[str, Any]:
    """Load a JSON object from a local file."""
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}, got {type(data).__name__}")
    return data


def save_raw_json(data_dir: str | Path | None, source: str, filename: str, payload: dict[str, Any]) -> Path | None:
    """Persist a raw source payload under ``<data_dir>/raw/<source>/`` if writable."""
    if not data_dir:
        return None
    try:
        target_dir = Path(data_dir) / "raw" / source
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / filename
        with target.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
        return target
    except OSError as exc:
        logger.warning("Could not cache raw %s payload to %s: %s", source, data_dir, exc)
        return None
