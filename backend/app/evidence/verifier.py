"""Citation extraction and evidence faithfulness verification."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.bm25.index import tokenize_cyber
from app.core.types import RetrievedChunk

_CITATION_BRACKET_RE = re.compile(r"\[([0-9,\s]+)\]")
_SENTENCE_SPLIT_RE = re.compile(r"\n+|(?<=[.!?])\s+(?!\[)|(?<=\])\s+(?=[A-Z0-9\-\*])")


@dataclass(slots=True)
class Citation:
    index: int
    chunk_id: str
    document_id: str
    source: str
    external_id: str
    title: str
    url: str | None
    quote: str
    score: float


@dataclass(slots=True)
class EvidenceReport:
    citations: list[Citation] = field(default_factory=list)
    citation_coverage: float = 0.0
    faithfulness: float = 0.0
    valid_citation_indices: list[int] = field(default_factory=list)
    invalid_citation_indices: list[int] = field(default_factory=list)
    unsupported_claims: list[str] = field(default_factory=list)


def _extract_citation_indices(text: str) -> list[int]:
    indices: list[int] = []
    for group in _CITATION_BRACKET_RE.findall(text):
        for part in group.split(","):
            part = part.strip()
            if part.isdigit():
                indices.append(int(part))
    return indices


def _best_quote(chunk_text: str, claim: str, max_len: int = 240) -> str:
    lines = [line.strip() for line in chunk_text.splitlines() if line.strip()]
    if not lines:
        return chunk_text[:max_len]
    claim_tokens = set(tokenize_cyber(claim))
    if not claim_tokens:
        return lines[0][:max_len]

    best_line = lines[0]
    best_overlap = -1
    for line in lines:
        overlap = len(claim_tokens & set(tokenize_cyber(line)))
        if overlap > best_overlap:
            best_overlap = overlap
            best_line = line
    if len(best_line) > max_len:
        return best_line[: max_len - 3].rstrip() + "..."
    return best_line


def _is_substantive_sentence(sentence: str) -> bool:
    s = sentence.strip()
    if not s or s.startswith("#") or len(s) < 15:
        return False
    if s.lower().startswith(("no sufficient evidence", "sources:", "references:")):
        return False
    return True


def verify_evidence(answer: str, chunks: list[RetrievedChunk]) -> EvidenceReport:
    """Verify inline ``[n]`` citations against ``chunks`` and compute coverage/faithfulness."""
    if not answer.strip() or not chunks:
        return EvidenceReport(
            citations=[],
            citation_coverage=0.0,
            faithfulness=0.0,
            valid_citation_indices=[],
            invalid_citation_indices=[],
            unsupported_claims=[],
        )

    all_indices = _extract_citation_indices(answer)
    valid_set = sorted({i for i in all_indices if 1 <= i <= len(chunks)})
    invalid_set = sorted({i for i in all_indices if i < 1 or i > len(chunks)})

    sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(answer) if _is_substantive_sentence(s)]
    if not sentences:
        sentences = [answer.strip()]

    cited_sentences = 0
    support_scores: list[float] = []
    unsupported: list[str] = []
    claim_for_index: dict[int, str] = {}

    for sentence in sentences:
        sent_indices = [i for i in _extract_citation_indices(sentence) if 1 <= i <= len(chunks)]
        if not sent_indices:
            unsupported.append(sentence)
            support_scores.append(0.0)
            continue

        cited_sentences += 1
        sent_without_cites = _CITATION_BRACKET_RE.sub("", sentence)
        sent_tokens = [t for t in tokenize_cyber(sent_without_cites) if len(t) > 2]

        combined_chunk_tokens: set[str] = set()
        for idx in sent_indices:
            claim_for_index.setdefault(idx, sentence)
            chunk = chunks[idx - 1]
            combined_chunk_tokens.update(tokenize_cyber(f"{chunk.title}\n{chunk.external_id}\n{chunk.text}"))

        if not sent_tokens:
            overlap = 1.0
        else:
            overlap = sum(1 for t in sent_tokens if t in combined_chunk_tokens) / len(sent_tokens)
        if overlap < 0.15:
            unsupported.append(sentence)
        support_scores.append(overlap)

    coverage = cited_sentences / len(sentences) if sentences else 0.0
    raw_faithfulness = (sum(support_scores) / len(support_scores)) if support_scores else 0.0
    invalid_penalty = min(0.5, 0.15 * len(invalid_set))
    faithfulness = max(0.0, min(1.0, raw_faithfulness - invalid_penalty))

    citations: list[Citation] = []
    for idx in valid_set:
        chunk = chunks[idx - 1]
        quote = _best_quote(chunk.text, claim_for_index.get(idx, answer))
        citations.append(
            Citation(
                index=idx,
                chunk_id=str(chunk.chunk_id),
                document_id=str(chunk.document_id),
                source=chunk.source,
                external_id=chunk.external_id,
                title=chunk.title,
                url=chunk.url,
                quote=quote,
                score=chunk.score,
            )
        )

    return EvidenceReport(
        citations=citations,
        citation_coverage=round(coverage, 4),
        faithfulness=round(faithfulness, 4),
        valid_citation_indices=valid_set,
        invalid_citation_indices=invalid_set,
        unsupported_claims=unsupported,
    )
