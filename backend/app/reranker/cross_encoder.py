"""Cross-Encoder reranking with deterministic heuristic fallback."""
from __future__ import annotations

import logging
import re
from functools import lru_cache
from typing import Protocol

from app.bm25.index import tokenize_cyber
from app.core.config import Settings, get_settings
from app.core.types import RetrievedChunk

logger = logging.getLogger(__name__)
_ID_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|CWE-\d+|T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)


class Reranker(Protocol):
    provider_name: str

    def rerank(
        self,
        query: str,
        candidates: list[RetrievedChunk],
        *,
        top_k: int | None = None,
    ) -> list[RetrievedChunk]: ...


class CrossEncoderReranker:
    """Reranker powered by ``sentence_transformers.CrossEncoder``."""

    def __init__(self, model_name: str) -> None:
        from sentence_transformers import CrossEncoder  # type: ignore[import-not-found]

        self._model = CrossEncoder(model_name)
        self.provider_name = f"cross_encoder:{model_name}"

    def rerank(
        self,
        query: str,
        candidates: list[RetrievedChunk],
        *,
        top_k: int | None = None,
    ) -> list[RetrievedChunk]:
        if not candidates:
            return []
        pairs = [(query, f"{c.title}\n{c.text}") for c in candidates]
        scores = self._model.predict(pairs)
        reranked: list[RetrievedChunk] = []
        for cand, raw_score in zip(candidates, scores, strict=True):
            score = float(raw_score)
            stage_scores = dict(cand.stage_scores)
            stage_scores["rerank"] = score
            reranked.append(
                RetrievedChunk(
                    chunk_id=cand.chunk_id,
                    document_id=cand.document_id,
                    source=cand.source,
                    external_id=cand.external_id,
                    title=cand.title,
                    text=cand.text,
                    url=cand.url,
                    meta=cand.meta,
                    chunk_index=cand.chunk_index,
                    score=score,
                    publication_date=cand.publication_date,
                    stage_scores=stage_scores,
                )
            )
        reranked.sort(key=lambda item: item.score, reverse=True)
        return reranked[:top_k] if top_k is not None else reranked


class HeuristicCrossEncoderReranker:
    """Deterministic query-passage interaction scorer for offline/lightweight mode."""

    def __init__(self) -> None:
        self.provider_name = "heuristic_cross_encoder"

    def rerank(
        self,
        query: str,
        candidates: list[RetrievedChunk],
        *,
        top_k: int | None = None,
    ) -> list[RetrievedChunk]:
        if not candidates:
            return []

        q_tokens = list(dict.fromkeys(tokenize_cyber(query)))
        q_ids = {m.upper() for m in _ID_RE.findall(query)}
        q_lower = query.lower().strip()

        reranked: list[RetrievedChunk] = []
        for cand in candidates:
            haystack = f"{cand.title}\n{cand.external_id}\n{cand.text}"
            h_lower = haystack.lower()
            h_tokens = set(tokenize_cyber(haystack))

            coverage = (sum(1 for t in q_tokens if t in h_tokens) / len(q_tokens)) if q_tokens else 0.0
            exact_phrase = 0.25 if q_lower and q_lower in h_lower else 0.0
            id_matches = sum(1 for cid in q_ids if cid in haystack.upper())
            id_bonus = 0.45 * (id_matches / len(q_ids)) if q_ids else 0.0
            title_tokens = set(tokenize_cyber(cand.title))
            title_cov = (sum(1 for t in q_tokens if t in title_tokens) / len(q_tokens)) if q_tokens else 0.0
            prior = cand.stage_scores.get("rrf", cand.score) * 5.0

            score = 0.55 * coverage + 0.20 * title_cov + exact_phrase + id_bonus + 0.15 * min(prior, 1.0)
            stage_scores = dict(cand.stage_scores)
            stage_scores["rerank"] = score
            reranked.append(
                RetrievedChunk(
                    chunk_id=cand.chunk_id,
                    document_id=cand.document_id,
                    source=cand.source,
                    external_id=cand.external_id,
                    title=cand.title,
                    text=cand.text,
                    url=cand.url,
                    meta=cand.meta,
                    chunk_index=cand.chunk_index,
                    score=score,
                    publication_date=cand.publication_date,
                    stage_scores=stage_scores,
                )
            )

        reranked.sort(key=lambda item: item.score, reverse=True)
        return reranked[:top_k] if top_k is not None else reranked


@lru_cache(maxsize=4)
def _cached_reranker(provider: str, model_name: str) -> Reranker:
    if provider == "heuristic":
        return HeuristicCrossEncoderReranker()
    if provider == "cross_encoder":
        return CrossEncoderReranker(model_name)
    if provider == "auto":
        try:
            return CrossEncoderReranker(model_name)
        except ImportError:
            logger.info("sentence-transformers not installed; using HeuristicCrossEncoderReranker")
            return HeuristicCrossEncoderReranker()
    raise ValueError(f"Unsupported reranker_provider: {provider}")


def get_reranker(settings: Settings | None = None) -> Reranker:
    cfg = settings or get_settings()
    return _cached_reranker(cfg.reranker_provider, cfg.reranker_model)
