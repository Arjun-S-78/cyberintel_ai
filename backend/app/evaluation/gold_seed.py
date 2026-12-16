"""Deterministic corpus-derived gold set builder for Evaluation Lab (ADR-004)."""
from __future__ import annotations

import random

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Document, EvalGoldQuery, EvalGoldRelevance, EvalGoldSet


def seed_gold_set_from_corpus(
    session: Session,
    *,
    name: str = "cyberintel_seed_v1",
    seed: int = 42,
    max_queries: int = 24,
) -> EvalGoldSet:
    """Create a reproducible gold set referencing ingested documents by ``(source, external_id)``."""
    existing = session.scalar(select(EvalGoldSet).where(EvalGoldSet.name == name))
    if existing is not None:
        return existing

    docs = list(session.scalars(select(Document).order_by(Document.source, Document.external_id)).all())
    if not docs:
        raise ValueError("Cannot seed gold set: no ingested documents found in PostgreSQL")

    rng = random.Random(seed)
    nvd_docs = [d for d in docs if d.source == "nvd"]
    kev_docs = [d for d in docs if d.source == "kev"]
    attack_docs = [d for d in docs if d.source == "attack"]

    rng.shuffle(nvd_docs)
    rng.shuffle(kev_docs)
    rng.shuffle(attack_docs)

    kev_by_cve = {d.external_id: d for d in kev_docs}
    nvd_by_cve = {d.external_id: d for d in nvd_docs}

    candidates: list[tuple[str, str, list[tuple[str, str, int]]]] = []

    for doc in nvd_docs[: max_queries // 2]:
        cwes = (doc.meta or {}).get("cwes") or []
        products = (doc.meta or {}).get("products") or []
        if cwes:
            query = f"Which vulnerability involves {cwes[0]} in {' '.join(products[:1]) or doc.external_id} ({doc.external_id})?"
            q_type = "cve_to_cwe"
        else:
            query = f"Details and severity for {doc.external_id}"
            q_type = "cve_lookup"
        rels: list[tuple[str, str, int]] = [(doc.source, doc.external_id, 3)]
        if doc.external_id in kev_by_cve:
            rels.append(("kev", doc.external_id, 2))
        candidates.append((query, q_type, rels))

    for doc in kev_docs[: max_queries // 3]:
        meta = doc.meta or {}
        vendor = meta.get("vendor_project") or ""
        product = meta.get("product") or ""
        vuln_name = meta.get("vulnerability_name") or doc.title
        query = f"CISA KEV exploited vulnerability {vendor} {product} {vuln_name}".strip()
        rels = [("kev", doc.external_id, 3)]
        if doc.external_id in nvd_by_cve:
            rels.append(("nvd", doc.external_id, 2))
        candidates.append((query, "kev_vendor", rels))

    for doc in attack_docs[: max_queries // 3]:
        meta = doc.meta or {}
        tactics = meta.get("tactics") or []
        tactic_str = f" under {', '.join(tactics)}" if tactics else ""
        query = f"MITRE ATT&CK {meta.get('name') or doc.external_id}{tactic_str} ({doc.external_id})"
        candidates.append((query, "technique_desc", [(doc.source, doc.external_id, 3)]))

    selected = candidates[:max_queries]
    gold_set = EvalGoldSet(
        name=name,
        build_method=(
            "Deterministic seeded sampling across NVD CVE, CISA KEV, and MITRE ATT&CK documents; "
            "primary source matches graded 3, cross-source CVE/KEV matches graded 2."
        ),
        seed=seed,
        spot_checked=False,
    )
    session.add(gold_set)
    session.flush()

    for query_text, q_type, rels in selected:
        gq = EvalGoldQuery(
            gold_set_id=gold_set.id,
            query=query_text,
            query_type=q_type,
            spot_check_status="unchecked",
        )
        session.add(gq)
        session.flush()
        for src, ext_id, grade in rels:
            session.add(
                EvalGoldRelevance(
                    query_id=gq.id,
                    source=src,
                    external_id=ext_id,
                    grade=grade,
                )
            )

    session.commit()
    session.refresh(gold_set)
    return gold_set
