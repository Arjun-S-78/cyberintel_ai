"""Okapi BM25 lexical index built over PostgreSQL chunks."""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.types import RetrievedChunk, SearchFilters, matches_filters
from app.db.models import Chunk

_COMPOUND_ID_RE = re.compile(r"[a-z0-9]+(?:[-_.][a-z0-9]+)+", re.IGNORECASE)
_WORD_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)


def tokenize_cyber(text: str) -> list[str]:
    """Tokenize text while preserving cybersecurity identifiers (CVE/CWE/ATT&CK) and subtokens."""
    lowered = text.lower()
    tokens = _WORD_RE.findall(lowered)
    for match in _COMPOUND_ID_RE.findall(lowered):
        tokens.append(match)
    return tokens


@dataclass(slots=True)
class IndexedBM25Doc:
    chunk: RetrievedChunk
    term_freqs: Counter[str]
    length: int


class BM25Index:
    """In-memory Okapi BM25 retriever over PostgreSQL chunks."""

    def __init__(self, records: list[RetrievedChunk], *, k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = k1
        self.b = b
        self._docs: list[IndexedBM25Doc] = []
        self._df: Counter[str] = Counter()

        total_len = 0
        for rec in records:
            searchable = f"{rec.title}\n{rec.external_id}\n{rec.text}"
            tokens = tokenize_cyber(searchable)
            tf = Counter(tokens)
            length = len(tokens)
            total_len += length
            self._docs.append(IndexedBM25Doc(chunk=rec, term_freqs=tf, length=length))
            for term in tf:
                self._df[term] += 1

        self.num_docs = len(self._docs)
        self.avg_doc_len = (total_len / self.num_docs) if self.num_docs > 0 else 0.0

    def _idf(self, term: str) -> float:
        df = self._df.get(term, 0)
        if df == 0 or self.num_docs == 0:
            return 0.0
        return math.log(1.0 + (self.num_docs - df + 0.5) / (df + 0.5))

    def search(
        self,
        query: str,
        *,
        top_k: int = 20,
        filters: SearchFilters | None = None,
    ) -> list[RetrievedChunk]:
        if self.num_docs == 0 or top_k <= 0:
            return []
        q_tokens = tokenize_cyber(query)
        if not q_tokens:
            return []

        unique_q = list(dict.fromkeys(q_tokens))
        idfs = {term: self._idf(term) for term in unique_q}
        scored: list[tuple[float, RetrievedChunk]] = []

        for entry in self._docs:
            c = entry.chunk
            if not matches_filters(
                source=c.source,
                meta=c.meta,
                publication_date=c.publication_date,
                filters=filters,
            ):
                continue

            score = 0.0
            dl = entry.length
            norm = self.k1 * (1.0 - self.b + self.b * (dl / self.avg_doc_len)) if self.avg_doc_len > 0 else self.k1
            for term in unique_q:
                tf = entry.term_freqs.get(term, 0)
                if tf <= 0:
                    continue
                idf = idfs[term]
                score += idf * (tf * (self.k1 + 1.0)) / (tf + norm)

            if score > 0.0:
                hit = RetrievedChunk(
                    chunk_id=c.chunk_id,
                    document_id=c.document_id,
                    source=c.source,
                    external_id=c.external_id,
                    title=c.title,
                    text=c.text,
                    url=c.url,
                    meta=c.meta,
                    chunk_index=c.chunk_index,
                    score=score,
                    publication_date=c.publication_date,
                    stage_scores={"bm25": score},
                )
                scored.append((score, hit))

        scored.sort(key=lambda item: item[0], reverse=True)
        return [hit for _, hit in scored[:top_k]]


def build_bm25_index_from_db(session: Session) -> BM25Index:
    """Build a BM25Index directly from PostgreSQL ``chunks`` joined with ``documents``."""
    rows = session.scalars(select(Chunk).options(joinedload(Chunk.document))).all()
    records = [
        RetrievedChunk(
            chunk_id=chunk.id,
            document_id=chunk.document_id,
            source=chunk.document.source,
            external_id=chunk.document.external_id,
            title=chunk.document.title,
            text=chunk.text,
            url=chunk.document.url,
            meta=dict(chunk.document.meta or {}),
            chunk_index=chunk.chunk_index,
            score=0.0,
            publication_date=chunk.document.publication_date,
        )
        for chunk in rows
    ]
    return BM25Index(records)
