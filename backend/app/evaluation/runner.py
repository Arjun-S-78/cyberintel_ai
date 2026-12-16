"""Evaluation Lab runner comparing BM25, Vector, Hybrid RRF, and Hybrid+Rerank."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.bm25 import BM25Index, build_bm25_index_from_db
from app.core.config import Settings, get_settings
from app.db.models import EvalGoldQuery, EvalGoldSet, EvalRun, EvalSystemResult
from app.evaluation.metrics import (
    mean_reciprocal_rank,
    ndcg_at_k,
    percentile,
    precision_at_k,
    recall_at_k,
)
from app.evidence import verify_evidence
from app.generation import generate_cited_answer
from app.hybrid import HybridRetriever, RetrievalSystem
from app.reranker import Reranker, get_reranker
from app.vector_store import QdrantStore, VectorRetriever

DEFAULT_SYSTEMS: tuple[RetrievalSystem, ...] = ("bm25", "vector", "hybrid", "hybrid_rerank")


def run_evaluation(
    session: Session,
    *,
    gold_set_id: uuid.UUID,
    user_id: uuid.UUID | None = None,
    seed: int = 42,
    top_k: int = 5,
    candidate_k: int = 25,
    rrf_k: int = 60,
    systems: list[RetrievalSystem] | None = None,
    evaluate_generation: bool = True,
    bm25_index: BM25Index | None = None,
    vector_retriever: VectorRetriever | None = None,
    reranker: Reranker | None = None,
    settings: Settings | None = None,
) -> EvalRun:
    """Execute an Evaluation Lab run across retrieval systems on identical PostgreSQL chunks."""
    cfg = settings or get_settings()
    gold_set = session.scalar(
        select(EvalGoldSet)
        .options(joinedload(EvalGoldSet.queries).joinedload(EvalGoldQuery.relevant))
        .where(EvalGoldSet.id == gold_set_id)
    )
    if gold_set is None:
        raise ValueError(f"Gold set {gold_set_id} not found")
    if not gold_set.queries:
        raise ValueError(f"Gold set {gold_set.name} has no queries")

    active_systems: list[RetrievalSystem] = list(systems or DEFAULT_SYSTEMS)
    eval_run = EvalRun(
        gold_set_id=gold_set.id,
        user_id=user_id,
        seed=seed,
        status="running",
        config={
            "top_k": top_k,
            "candidate_k": candidate_k,
            "rrf_k": rrf_k,
            "systems": active_systems,
            "evaluate_generation": evaluate_generation,
            "embedding_model": cfg.embedding_model,
            "reranker_model": cfg.reranker_model,
        },
    )
    session.add(eval_run)
    session.commit()
    session.refresh(eval_run)

    try:
        bm25 = bm25_index or build_bm25_index_from_db(session)
        vec = vector_retriever or VectorRetriever(
            store=QdrantStore(cfg.qdrant_url, cfg.qdrant_collection),
            settings=cfg,
        )
        rr = reranker or get_reranker(cfg)
        retriever = HybridRetriever(
            bm25_index=bm25,
            vector_retriever=vec,
            reranker=rr,
            rrf_k=rrf_k,
        )

        for sys_name in active_systems:
            latencies: list[float] = []
            p_scores: list[float] = []
            r_scores: list[float] = []
            mrr_scores: list[float] = []
            ndcg_scores: list[float] = []
            faith_scores: list[float] = []
            cov_scores: list[float] = []
            per_query_rows: list[dict] = []

            for gq in gold_set.queries:
                rel_map = {(rel.source, rel.external_id): rel.grade for rel in gq.relevant}
                outcome = retriever.retrieve(
                    gq.query,
                    system=sys_name,
                    top_k=top_k,
                    candidate_k=candidate_k,
                    rerank_pool_k=max(top_k * 3, 15),
                )
                doc_keys = [(c.source, c.external_id) for c in outcome.chunks]
                p_k = precision_at_k(doc_keys, rel_map, top_k)
                r_k = recall_at_k(doc_keys, rel_map, top_k)
                mrr = mean_reciprocal_rank(doc_keys, rel_map)
                ndcg = ndcg_at_k(doc_keys, rel_map, top_k)

                lat = float(outcome.stage_latency_ms.get("total_ms", 0.0))
                latencies.append(lat)
                p_scores.append(p_k)
                r_scores.append(r_k)
                mrr_scores.append(mrr)
                ndcg_scores.append(ndcg)

                row: dict = {
                    "query_id": str(gq.id),
                    "query": gq.query,
                    "query_type": gq.query_type,
                    "precision_at_k": round(p_k, 4),
                    "recall_at_k": round(r_k, 4),
                    "mrr": round(mrr, 4),
                    "ndcg_at_k": round(ndcg, 4),
                    "latency_ms": lat,
                    "retrieved": [f"{src}:{ext}" for src, ext in doc_keys],
                }

                if evaluate_generation:
                    gen = generate_cited_answer(gq.query, outcome.chunks, settings=cfg)
                    ev = verify_evidence(gen.answer_markdown, outcome.chunks)
                    faith_scores.append(ev.faithfulness)
                    cov_scores.append(ev.citation_coverage)
                    row["faithfulness"] = ev.faithfulness
                    row["citation_coverage"] = ev.citation_coverage

                per_query_rows.append(row)

            n_q = len(gold_set.queries)
            metrics_summary: dict[str, float] = {
                f"precision@{top_k}": round(sum(p_scores) / n_q, 4),
                f"recall@{top_k}": round(sum(r_scores) / n_q, 4),
                "mrr": round(sum(mrr_scores) / n_q, 4),
                f"ndcg@{top_k}": round(sum(ndcg_scores) / n_q, 4),
            }
            if evaluate_generation and faith_scores:
                metrics_summary["faithfulness"] = round(sum(faith_scores) / len(faith_scores), 4)
                metrics_summary["citation_coverage"] = round(sum(cov_scores) / len(cov_scores), 4)

            session.add(
                EvalSystemResult(
                    run_id=eval_run.id,
                    system=sys_name,
                    metrics=metrics_summary,
                    latency_p50_ms=percentile(latencies, 50.0),
                    latency_p95_ms=percentile(latencies, 95.0),
                    per_query=per_query_rows,
                )
            )

        eval_run.status = "succeeded"
        eval_run.finished_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(eval_run)
        return eval_run
    except Exception:
        session.rollback()
        failed = session.get(EvalRun, eval_run.id)
        if failed is not None:
            failed.status = "failed"
            failed.finished_at = datetime.now(timezone.utc)
            session.commit()
        raise
