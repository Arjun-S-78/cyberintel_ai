"""Interactive threat knowledge graph builder (CVE <-> CWE <-> Product <-> ATT&CK <-> Mitigation)."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Document
from app.intelligence.correlator import build_correlated_vulnerabilities


def build_threat_graph(session: Session, *, cve_id: str | None = None, limit: int = 5) -> dict[str, Any]:
    """Return graph ``nodes`` and ``edges`` connecting CVEs, CWEs, Products, TTPs, and Mitigations."""
    correlated = build_correlated_vulnerabilities(session)
    if cve_id:
        target = cve_id.strip().upper()
        selected = [v for v in correlated if v.cve_id == target]
    else:
        selected = correlated[:limit]

    attack_docs = {
        d.external_id: d
        for d in session.scalars(select(Document).where(Document.source == "attack")).all()
    }

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(node_id: str, kind: str, label: str, **extra: Any) -> None:
        if node_id not in nodes:
            nodes[node_id] = {"id": node_id, "kind": kind, "label": label, **extra}

    def add_edge(src: str, tgt: str, relation: str) -> None:
        key = (src, tgt, relation)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({"source": src, "target": tgt, "relation": relation})

    for vuln in selected:
        cve_node = f"cve:{vuln.cve_id}"
        add_node(
            cve_node,
            "cve",
            vuln.cve_id,
            risk_score=vuln.risk_score,
            priority_tier=vuln.priority_tier,
            in_kev=vuln.in_kev,
            title=vuln.title,
        )

        for cwe in vuln.cwes[:3]:
            cwe_node = f"cwe:{cwe}"
            add_node(cwe_node, "cwe", cwe)
            add_edge(cve_node, cwe_node, "HAS_WEAKNESS")

        for prod in vuln.products[:3]:
            prod_node = f"product:{prod}"
            add_node(prod_node, "product", prod)
            add_edge(cve_node, prod_node, "AFFECTS")

        for att in vuln.mapped_attack[:4]:
            att_id = att["external_id"]
            att_node = f"attack:{att_id}"
            add_node(att_node, "attack", f"{att_id}: {att['name']}", tactics=att.get("tactics", ""))
            add_edge(cve_node, att_node, "MAPS_TO_TTP")

            att_doc = attack_docs.get(att_id)
            if att_doc:
                for mit_label in ((att_doc.meta or {}).get("mitigations") or [])[:2]:
                    mit_id = mit_label.split(" ", 1)[0]
                    mit_node = f"mitigation:{mit_id}"
                    add_node(mit_node, "mitigation", mit_label)
                    add_edge(att_node, mit_node, "MITIGATED_BY")

    return {"nodes": list(nodes.values()), "edges": edges}
