"""Dense embedding providers (SentenceTransformer with deterministic local-hash fallback)."""
from __future__ import annotations

import hashlib
import logging
import math
import re
from functools import lru_cache
from typing import Protocol

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)
_WORD_RE = re.compile(r"[a-z0-9]+(?:[-_.][a-z0-9]+)*", re.IGNORECASE)


class Embedder(Protocol):
    """Interface implemented by all embedding providers."""

    dimension: int
    provider_name: str

    def embed_texts(self, texts: list[str]) -> list[list[float]]: ...

    def embed_query(self, query: str) -> list[float]: ...


class LocalHashEmbedder:
    """Deterministic L2-normalized feature-hashing embedder (384-dim default).

    Used automatically when ``sentence-transformers`` is not installed or when
    ``embedding_provider='local_hash'`` is configured.
    """

    def __init__(self, dimension: int = 384) -> None:
        self.dimension = dimension
        self.provider_name = "local_hash"

    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self.dimension
        lowered = text.lower().strip()
        if not lowered:
            return vec

        words = _WORD_RE.findall(lowered)
        features: list[tuple[str, float]] = []
        for w in words:
            features.append((f"w:{w}", 2.0))
        for a, b in zip(words, words[1:]):
            features.append((f"bg:{a}_{b}", 1.5))

        compact = re.sub(r"\s+", " ", lowered)
        for i in range(max(0, len(compact) - 3)):
            features.append((f"c4:{compact[i:i+4]}", 0.5))

        for feat, weight in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            raw = int.from_bytes(digest, "little", signed=False)
            idx = raw % self.dimension
            sign = 1.0 if ((raw >> 63) & 1) == 0 else -1.0
            vec[idx] += sign * weight

        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 0.0:
            vec = [v / norm for v in vec]
        return vec

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        return [self._embed_one(t) for t in texts]

    def embed_query(self, query: str) -> list[float]:
        return self._embed_one(query)


class SentenceTransformerEmbedder:
    """Sentence-Transformers dense embedder."""

    def __init__(self, model_name: str) -> None:
        from sentence_transformers import SentenceTransformer  # type: ignore[import-not-found]

        self._model = SentenceTransformer(model_name)
        self.dimension = int(self._model.get_sentence_embedding_dimension())
        self.provider_name = f"sentence_transformers:{model_name}"

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        embeddings = self._model.encode(texts, normalize_embeddings=True, convert_to_numpy=True)
        return [row.tolist() for row in embeddings]

    def embed_query(self, query: str) -> list[float]:
        return self.embed_texts([query])[0]


@lru_cache(maxsize=4)
def _cached_embedder(provider: str, model_name: str, dim: int) -> Embedder:
    if provider == "local_hash":
        return LocalHashEmbedder(dimension=dim)
    if provider == "sentence_transformers":
        return SentenceTransformerEmbedder(model_name)
    if provider == "auto":
        try:
            return SentenceTransformerEmbedder(model_name)
        except ImportError:
            logger.info("sentence-transformers not installed; using deterministic LocalHashEmbedder (%dd)", dim)
            return LocalHashEmbedder(dimension=dim)
    raise ValueError(f"Unsupported embedding_provider: {provider}")


def get_embedder(settings: Settings | None = None) -> Embedder:
    cfg = settings or get_settings()
    return _cached_embedder(cfg.embedding_provider, cfg.embedding_model, cfg.embedding_dim)
