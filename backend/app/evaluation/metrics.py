"""Information-retrieval and RAG quality metrics for the Evaluation Lab."""
from __future__ import annotations

import math

DocKey = tuple[str, str]


def deduplicate_doc_keys(doc_keys: list[DocKey]) -> list[DocKey]:
    """Keep the highest-ranked occurrence of each ``(source, external_id)``."""
    seen: set[DocKey] = set()
    ordered: list[DocKey] = []
    for key in doc_keys:
        if key not in seen:
            seen.add(key)
            ordered.append(key)
    return ordered


def precision_at_k(retrieved: list[DocKey], relevant: dict[DocKey, int], k: int) -> float:
    if k <= 0:
        return 0.0
    top = deduplicate_doc_keys(retrieved)[:k]
    if not top:
        return 0.0
    hits = sum(1 for key in top if relevant.get(key, 0) > 0)
    return hits / k


def recall_at_k(retrieved: list[DocKey], relevant: dict[DocKey, int], k: int) -> float:
    positive = {key for key, grade in relevant.items() if grade > 0}
    if not positive or k <= 0:
        return 0.0
    top = set(deduplicate_doc_keys(retrieved)[:k])
    return len(top & positive) / len(positive)


def mean_reciprocal_rank(retrieved: list[DocKey], relevant: dict[DocKey, int]) -> float:
    for rank, key in enumerate(deduplicate_doc_keys(retrieved), start=1):
        if relevant.get(key, 0) > 0:
            return 1.0 / rank
    return 0.0


def ndcg_at_k(retrieved: list[DocKey], relevant: dict[DocKey, int], k: int) -> float:
    if k <= 0 or not relevant:
        return 0.0
    top = deduplicate_doc_keys(retrieved)[:k]
    dcg = 0.0
    for idx, key in enumerate(top, start=1):
        rel = max(0, int(relevant.get(key, 0)))
        if rel > 0:
            dcg += (2**rel - 1) / math.log2(idx + 1)

    ideal_grades = sorted((max(0, int(g)) for g in relevant.values() if g > 0), reverse=True)[:k]
    idcg = sum((2**g - 1) / math.log2(idx + 1) for idx, g in enumerate(ideal_grades, start=1))
    if idcg == 0.0:
        return 0.0
    return dcg / idcg


def percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 2)
    pos = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return round(ordered[lo], 2)
    frac = pos - lo
    return round(ordered[lo] * (1.0 - frac) + ordered[hi] * frac, 2)
