"""Cited threat-intelligence answer generation (LLM API with extractive fallback)."""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Literal

import httpx

from app.core.config import Settings, get_settings
from app.core.types import RetrievedChunk

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = (
    "You are CyberIntel AI, a defensive cybersecurity threat-intelligence analyst. "
    "Answer the user's question strictly using the numbered context sources below. "
    "Every factual claim MUST carry inline numeric citations like [1] or [1][2] matching "
    "the source numbers. Do not invent CVEs, scores, dates, or mitigations not present in "
    "the context. If the context does not contain enough evidence, state that explicitly. "
    "Do not provide exploitation steps or offensive payloads."
)


@dataclass(slots=True)
class GeneratedAnswer:
    answer_markdown: str
    model_used: str
    mode: Literal["llm", "extractive"]
    latency_ms: float


def _format_context(chunks: list[RetrievedChunk]) -> str:
    blocks: list[str] = []
    for idx, chunk in enumerate(chunks, start=1):
        blocks.append(
            f"[{idx}] Source: {chunk.source.upper()} | ID: {chunk.external_id} | Title: {chunk.title}\n"
            f"URL: {chunk.url or 'N/A'}\n"
            f"{chunk.text}"
        )
    return "\n\n---\n\n".join(blocks)


def _extractive_synthesize(query: str, chunks: list[RetrievedChunk]) -> str:
    if not chunks:
        return (
            "No sufficient evidence was found in the indexed cybersecurity corpus "
            f"for query: \"{query}\"."
        )

    lines: list[str] = [f"### Threat Intelligence Findings for: {query}", ""]
    seen_docs: set[tuple[str, str]] = set()

    for idx, chunk in enumerate(chunks, start=1):
        doc_key = (chunk.source, chunk.external_id)
        meta = chunk.meta or {}
        highlights: list[str] = []

        if chunk.source == "nvd":
            score = meta.get("cvss_score")
            sev = meta.get("cvss_severity")
            cwes = meta.get("cwes") or []
            if score is not None:
                highlights.append(f"CVSS {score} ({sev or 'N/A'})")
            if cwes:
                highlights.append(f"CWE: {', '.join(cwes[:3])}")
        elif chunk.source == "kev":
            vendor = meta.get("vendor_project")
            product = meta.get("product")
            due = meta.get("due_date")
            ransomware = meta.get("known_ransomware_campaign_use")
            if vendor or product:
                highlights.append(f"Affected: {' '.join(p for p in (vendor, product) if p)}")
            if due:
                highlights.append(f"CISA KEV due date: {due}")
            if ransomware:
                highlights.append(f"Ransomware use: {ransomware}")
        elif chunk.source == "attack":
            tactics = meta.get("tactics") or []
            platforms = meta.get("platforms") or []
            if tactics:
                highlights.append(f"Tactics: {', '.join(tactics)}")
            if platforms:
                highlights.append(f"Platforms: {', '.join(platforms[:4])}")

        snippet_lines = [
            ln.strip()
            for ln in chunk.text.splitlines()
            if ln.strip()
            and not ln.strip().startswith(("CVE ID:", "ATT&CK ID:", "Description:", "References:", "Affected CPEs:"))
        ]
        excerpt = snippet_lines[0] if snippet_lines else chunk.title
        if len(excerpt) > 220:
            excerpt = excerpt[:217].rstrip() + "..."

        prefix = f"**[{chunk.source.upper()}] {chunk.external_id}**"
        if doc_key in seen_docs:
            prefix = f"**[{chunk.source.upper()}] {chunk.external_id} (chunk {chunk.chunk_index + 1})**"
        seen_docs.add(doc_key)

        detail = f"{'; '.join(highlights)} — " if highlights else ""
        clean_excerpt = excerpt.rstrip(".")
        lines.append(f"- {prefix}: {detail}{clean_excerpt} [{idx}].")

    return "\n".join(lines)


def generate_cited_answer(
    query: str,
    chunks: list[RetrievedChunk],
    *,
    settings: Settings | None = None,
    client: httpx.Client | None = None,
) -> GeneratedAnswer:
    """Generate a cited answer using an OpenAI-compatible LLM or extractive fallback."""
    t0 = time.perf_counter()
    cfg = settings or get_settings()

    if not chunks:
        answer = _extractive_synthesize(query, [])
        return GeneratedAnswer(
            answer_markdown=answer,
            model_used="extractive-grounded",
            mode="extractive",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    api_key = cfg.llm_api_key.get_secret_value() if cfg.llm_api_key else None
    model = (cfg.llm_model or "").strip()

    if api_key and model:
        url = f"{cfg.llm_api_base_url.rstrip('/')}/chat/completions"
        payload: dict[str, Any] = {
            "model": model,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": f"Question: {query}\n\nContext Sources:\n{_format_context(chunks)}",
                },
            ],
        }
        owns_client = client is None
        active_client = client or httpx.Client(timeout=45.0)
        try:
            resp = active_client.post(
                url,
                headers={"Authorization": f"Bearer {api_key}"},
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
            content = str(data["choices"][0]["message"]["content"]).strip()
            if content:
                return GeneratedAnswer(
                    answer_markdown=content,
                    model_used=model,
                    mode="llm",
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("LLM generation failed (%s); falling back to extractive synthesis", type(exc).__name__)
        finally:
            if owns_client:
                active_client.close()

    answer = _extractive_synthesize(query, chunks)
    return GeneratedAnswer(
        answer_markdown=answer,
        model_used="extractive-grounded",
        mode="extractive",
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
    )
