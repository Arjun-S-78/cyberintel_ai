"""Unit tests for chunking, BM25, embeddings, Qdrant, RRF, reranking, generation, evidence, eval metrics, and auth."""
from __future__ import annotations

import math
import uuid
from datetime import datetime, timezone

import httpx
import pytest

from app.auth.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.core.config import Settings
from app.core.types import RetrievedChunk, SearchFilters
from app.bm25 import BM25Index
from app.embeddings import LocalHashEmbedder
from app.evaluation.metrics import (
    deduplicate_doc_keys,
    mean_reciprocal_rank,
    ndcg_at_k,
    percentile,
    precision_at_k,
    recall_at_k,
)
from app.evidence import verify_evidence
from app.exposure import parse_manifest
from app.generation import generate_cited_answer
from app.hybrid import HybridRetriever, reciprocal_rank_fusion
from app.intelligence import compute_risk_score
from app.processing import chunk_text
from app.reranker import HeuristicCrossEncoderReranker
from app.vector_store import QdrantStore, VectorRetriever, build_qdrant_filter


def _make_chunk(
    *,
    source: str = "nvd",
    external_id: str = "CVE-2024-1000",
    title: str = "Test Vulnerability",
    text: str = "Remote code execution in Example Server via crafted HTTP header.",
    meta: dict | None = None,
    score: float = 1.0,
) -> RetrievedChunk:
    return RetrievedChunk(
        chunk_id=uuid.uuid4(),
        document_id=uuid.uuid4(),
        source=source,
        external_id=external_id,
        title=title,
        text=text,
        url=f"https://example.test/{external_id}",
        meta=meta or {},
        chunk_index=0,
        score=score,
        publication_date=datetime(2024, 6, 1, tzinfo=timezone.utc),
    )


def test_chunk_text_preserves_exact_offsets_and_overlap() -> None:
    text = ("Paragraph one about CVE-2024-1234.\n\n" * 20).strip()
    spans = chunk_text(text, chunk_size=180, chunk_overlap=40)
    assert len(spans) > 1
    for idx, span in enumerate(spans):
        assert span.chunk_index == idx
        assert text[span.char_start : span.char_end] == span.text
        assert span.token_count > 0
        assert len(span.content_hash) == 64
    assert chunk_text("   ") == []


def test_bm25_ranks_exact_cve_and_respects_filters() -> None:
    c1 = _make_chunk(
        source="nvd",
        external_id="CVE-2024-44228",
        title="CVE-2024-44228: Apache Log4j RCE",
        text="Critical JNDI injection vulnerability CVE-2024-44228 in Apache Log4j.",
        meta={"cvss_score": 10.0, "cvss_severity": "CRITICAL", "kev": True},
    )
    c2 = _make_chunk(
        source="attack",
        external_id="T1059.001",
        title="T1059.001: PowerShell",
        text="Adversaries may abuse PowerShell commands and scripts for execution.",
        meta={"tactics": ["execution"]},
    )
    index = BM25Index([c1, c2])

    hits = index.search("CVE-2024-44228 Log4j", top_k=5)
    assert len(hits) >= 1
    assert hits[0].external_id == "CVE-2024-44228"

    attack_only = index.search("PowerShell execution", filters=SearchFilters(sources=["attack"]))
    assert [h.external_id for h in attack_only] == ["T1059.001"]

    kev_high = index.search("Log4j", filters=SearchFilters(kev_only=True, min_cvss=9.0))
    assert len(kev_high) == 1


def test_local_hash_embedder_and_qdrant_memory_store() -> None:
    embedder = LocalHashEmbedder(dimension=128)
    vecs = embedder.embed_texts(["Apache Log4j remote code execution", "PowerShell execution technique"])
    assert len(vecs) == 2
    assert len(vecs[0]) == 128
    norm = math.sqrt(sum(v * v for v in vecs[0]))
    assert pytest.approx(norm, rel=1e-5) == 1.0

    store = QdrantStore("memory://", "test_col")
    c1 = _make_chunk(external_id="CVE-2024-1", text="Apache Log4j remote code execution", meta={"kev": True, "cvss_score": 9.8})
    c2 = _make_chunk(source="attack", external_id="T1059.001", text="PowerShell command execution")

    store.upsert_points(
        [
            {
                "id": str(c1.chunk_id),
                "vector": vecs[0],
                "payload": {
                    "chunk_id": str(c1.chunk_id),
                    "document_id": str(c1.document_id),
                    "source": c1.source,
                    "external_id": c1.external_id,
                    "title": c1.title,
                    "text": c1.text,
                    "url": c1.url,
                    "chunk_index": 0,
                    "meta": c1.meta,
                    "publication_date": c1.publication_date.isoformat(),
                },
            },
            {
                "id": str(c2.chunk_id),
                "vector": vecs[1],
                "payload": {
                    "chunk_id": str(c2.chunk_id),
                    "document_id": str(c2.document_id),
                    "source": c2.source,
                    "external_id": c2.external_id,
                    "title": c2.title,
                    "text": c2.text,
                    "url": c2.url,
                    "chunk_index": 0,
                    "meta": c2.meta,
                    "publication_date": c2.publication_date.isoformat(),
                },
            },
        ]
    )

    vr = VectorRetriever(embedder=embedder, store=store)
    hits = vr.search("Log4j remote code execution", top_k=2)
    assert hits[0].external_id == "CVE-2024-1"

    q_filter = build_qdrant_filter(SearchFilters(sources=["nvd"], kev_only=True, min_cvss=9.0))
    assert q_filter is not None and len(q_filter["must"]) == 3


def test_qdrant_http_client_calls_rest_api() -> None:
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.method == "GET":
            return httpx.Response(404)
        if request.method == "PUT" and request.url.path.endswith("/collections/c1"):
            return httpx.Response(200, json={"result": True})
        if request.method == "PUT" and request.url.path.endswith("/points"):
            return httpx.Response(200, json={"status": "ok"})
        if request.method == "POST" and request.url.path.endswith("/search"):
            cid = str(uuid.uuid4())
            return httpx.Response(
                200,
                json={
                    "result": [
                        {
                            "id": cid,
                            "score": 0.91,
                            "payload": {
                                "chunk_id": cid,
                                "document_id": str(uuid.uuid4()),
                                "source": "kev",
                                "external_id": "CVE-2024-9999",
                                "title": "KEV Vuln",
                                "text": "Exploited in the wild.",
                                "meta": {"kev": True},
                            },
                        }
                    ]
                },
            )
        return httpx.Response(400)

    with httpx.Client(base_url="http://qdrant.test", transport=httpx.MockTransport(handler)) as client:
        store = QdrantStore("http://qdrant.test", "c1", client=client)
        store.ensure_collection(4)
        store.upsert_points([{"id": str(uuid.uuid4()), "vector": [1.0, 0.0, 0.0, 0.0], "payload": {}}])
        hits = store.search([1.0, 0.0, 0.0, 0.0], top_k=3)

    assert len(hits) == 1
    assert hits[0].external_id == "CVE-2024-9999"
    assert ("PUT", "/collections/c1") in calls


def test_hybrid_rrf_and_reranker_pipeline() -> None:
    c1 = _make_chunk(external_id="CVE-2024-1111", title="CVE-2024-1111: SQL Injection", text="SQL injection in login endpoint.")
    c2 = _make_chunk(external_id="CVE-2024-2222", title="CVE-2024-2222: Buffer Overflow", text="Heap buffer overflow in TLS parser.")

    fused = reciprocal_rank_fusion([("bm25", [c1, c2], 1.0), ("vector", [c2, c1], 1.0)], rrf_k=60, top_k=2)
    assert len(fused) == 2
    assert "rrf" in fused[0].stage_scores

    embedder = LocalHashEmbedder(dimension=64)
    store = QdrantStore("memory://", "rr_test")
    vecs = embedder.embed_texts([f"{c1.title}\n{c1.text}", f"{c2.title}\n{c2.text}"])
    for chunk, vec in zip((c1, c2), vecs):
        store.upsert_points(
            [
                {
                    "id": str(chunk.chunk_id),
                    "vector": vec,
                    "payload": {
                        "chunk_id": str(chunk.chunk_id),
                        "document_id": str(chunk.document_id),
                        "source": chunk.source,
                        "external_id": chunk.external_id,
                        "title": chunk.title,
                        "text": chunk.text,
                        "url": chunk.url,
                        "chunk_index": 0,
                        "meta": chunk.meta,
                    },
                }
            ]
        )

    retriever = HybridRetriever(
        bm25_index=BM25Index([c1, c2]),
        vector_retriever=VectorRetriever(embedder=embedder, store=store),
        reranker=HeuristicCrossEncoderReranker(),
    )
    outcome = retriever.retrieve("CVE-2024-2222 TLS parser", system="hybrid_rerank", top_k=2)
    assert outcome.chunks[0].external_id == "CVE-2024-2222"
    assert "rerank_ms" in outcome.stage_latency_ms


def test_generation_and_evidence_verification() -> None:
    c1 = _make_chunk(
        source="nvd",
        external_id="CVE-2024-3000",
        title="CVE-2024-3000: Auth Bypass",
        text="Authentication bypass in Gateway allows admin access.",
        meta={"cvss_score": 9.1, "cvss_severity": "CRITICAL", "cwes": ["CWE-287"]},
    )
    gen = generate_cited_answer("CVE-2024-3000", [c1], settings=Settings(llm_api_key=None))
    assert gen.mode == "extractive"
    assert "[1]" in gen.answer_markdown

    report = verify_evidence(gen.answer_markdown, [c1])
    assert report.citation_coverage == 1.0
    assert report.faithfulness > 0.3
    assert report.valid_citation_indices == [1]
    assert report.invalid_citation_indices == []

    bad = verify_evidence("Unrelated claim without citation. Fake ref [9].", [c1])
    assert bad.invalid_citation_indices == [9]
    assert bad.citation_coverage == 0.0
    assert len(bad.unsupported_claims) >= 1


def test_generation_llm_mode_via_mock_http() -> None:
    c1 = _make_chunk(external_id="CVE-2024-5000", text="Buffer overflow in DNS daemon.")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer test-llm-key"
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "CVE-2024-5000 is a buffer overflow in the DNS daemon [1]."}}]},
        )

    cfg = Settings(llm_api_key="test-llm-key", llm_model="gpt-test", llm_api_base_url="https://llm.test/v1")
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        gen = generate_cited_answer("What is CVE-2024-5000?", [c1], settings=cfg, client=client)

    assert gen.mode == "llm"
    assert gen.model_used == "gpt-test"
    assert "[1]" in gen.answer_markdown


def test_evaluation_metrics_and_auth_tokens() -> None:
    retrieved = [("nvd", "CVE-1"), ("nvd", "CVE-1"), ("kev", "CVE-2"), ("attack", "T1059")]
    assert deduplicate_doc_keys(retrieved) == [("nvd", "CVE-1"), ("kev", "CVE-2"), ("attack", "T1059")]
    rel = {("nvd", "CVE-1"): 3, ("attack", "T1059"): 1}
    assert precision_at_k(retrieved, rel, 3) == pytest.approx(2 / 3)
    assert recall_at_k(retrieved, rel, 3) == pytest.approx(1.0)
    assert mean_reciprocal_rank(retrieved, rel) == pytest.approx(1.0)
    assert 0.0 < ndcg_at_k(retrieved, rel, 3) <= 1.0
    assert percentile([10.0, 20.0, 30.0, 40.0], 50.0) == 25.0

    cfg = Settings(jwt_secret="unit-test-secret-32-bytes-minimum")
    pw_hash = hash_password("StrongPass123!")
    assert verify_password("StrongPass123!", pw_hash)
    assert not verify_password("WrongPass!", pw_hash)

    token = create_access_token(subject=str(uuid.uuid4()), username="alice", role="admin", settings=cfg)
    claims = decode_access_token(token, settings=cfg)
    assert claims["username"] == "alice"
    assert claims["role"] == "admin"

    with pytest.raises(ValueError):
        decode_access_token(token + "tamper", settings=cfg)


def test_risk_score_prioritizes_kev_and_ransomware() -> None:
    high_score, high_tier, breakdown = compute_risk_score(
        cvss_score=10.0,
        in_kev=True,
        ransomware_use="Known",
        mapped_attack_count=2,
    )
    assert high_score == 95
    assert high_tier == "P0-CRITICAL"
    assert breakdown == {"cvss": 40, "kev_active_exploit": 30, "ransomware": 15, "attack_exposure": 10}

    low_score, low_tier, _ = compute_risk_score(
        cvss_score=4.0,
        in_kev=False,
        ransomware_use=None,
        mapped_attack_count=0,
    )
    assert low_score == 16
    assert low_tier == "P3-LOW"


def test_parse_manifest_supports_requirements_package_json_and_cyclonedx() -> None:
    fmt1, pkgs1 = parse_manifest("log4j-core==2.14.1\n# comment\nfastapi>=0.115.0", filename="requirements.txt")
    assert fmt1 == "requirements.txt"
    assert [(p.name, p.version) for p in pkgs1] == [("log4j-core", "2.14.1"), ("fastapi", "0.115.0")]

    fmt2, pkgs2 = parse_manifest('{"dependencies": {"express": "^4.18.0"}}', filename="package.json")
    assert fmt2 == "package.json"
    assert pkgs2[0].name == "express"

    fmt3, pkgs3 = parse_manifest('{"bomFormat": "CycloneDX", "components": [{"name": "fortios", "version": "7.4.2"}]}', filename="sbom.json")
    assert fmt3 == "cyclonedx"
    assert pkgs3[0].name == "fortios"
