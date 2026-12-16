"""Deterministic character-offset text chunker for cybersecurity documents."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

_TOKEN_RE = re.compile(r"\S+")


@dataclass(frozen=True, slots=True)
class ChunkSpan:
    """Single text chunk anchored by exact offsets in the source document text."""

    chunk_index: int
    text: str
    char_start: int
    char_end: int
    token_count: int
    content_hash: str


def compute_chunk_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def count_tokens(text: str) -> int:
    return len(_TOKEN_RE.findall(text))


def _find_split_end(text: str, start: int, hard_end: int, min_end: int) -> int:
    """Choose a clean boundary near ``hard_end`` without dropping below ``min_end``."""
    window = text[start:hard_end]
    for sep in ("\n\n", "\n", ". ", "; ", " "):
        idx = window.rfind(sep)
        if idx != -1:
            candidate = start + idx + (len(sep) if sep != " " else 0)
            if candidate >= min_end:
                return candidate
    return hard_end


def chunk_text(
    text: str,
    *,
    chunk_size: int = 900,
    chunk_overlap: int = 150,
) -> list[ChunkSpan]:
    """Split ``text`` into overlapping chunks while preserving exact character offsets."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if chunk_overlap < 0 or chunk_overlap >= chunk_size:
        raise ValueError("chunk_overlap must be >= 0 and < chunk_size")

    if not text or not text.strip():
        return []

    n = len(text)
    if n <= chunk_size:
        stripped = text.strip()
        start_offset = text.find(stripped)
        end_offset = start_offset + len(stripped)
        return [
            ChunkSpan(
                chunk_index=0,
                text=stripped,
                char_start=start_offset,
                char_end=end_offset,
                token_count=count_tokens(stripped),
                content_hash=compute_chunk_hash(stripped),
            )
        ]

    spans: list[ChunkSpan] = []
    pos = 0
    chunk_idx = 0
    min_advance = max(1, chunk_size // 3)

    while pos < n:
        while pos < n and text[pos].isspace():
            pos += 1
        if pos >= n:
            break

        hard_end = min(pos + chunk_size, n)
        if hard_end < n:
            end = _find_split_end(text, pos, hard_end, min_end=pos + min_advance)
        else:
            end = n

        raw_slice = text[pos:end]
        trimmed = raw_slice.rstrip()
        actual_end = pos + len(trimmed)

        if trimmed:
            spans.append(
                ChunkSpan(
                    chunk_index=chunk_idx,
                    text=trimmed,
                    char_start=pos,
                    char_end=actual_end,
                    token_count=count_tokens(trimmed),
                    content_hash=compute_chunk_hash(trimmed),
                )
            )
            chunk_idx += 1

        if end >= n:
            break

        next_pos = max(pos + 1, actual_end - chunk_overlap)
        if next_pos <= pos:
            next_pos = end
        pos = next_pos

    return spans
