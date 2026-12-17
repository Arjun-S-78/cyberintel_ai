import { useMemo, useState } from "react";
import { ThreatGraphData, ThreatGraphNode } from "../api/client";

const KIND_STYLE: Record<ThreatGraphNode["kind"], { color: string; bg: string; col: number; label: string }> = {
  cve: { color: "#f87171", bg: "rgba(239, 68, 68, 0.16)", col: 0, label: "CVE" },
  cwe: { color: "#38bdf8", bg: "rgba(56, 189, 248, 0.15)", col: 1, label: "Weakness (CWE)" },
  product: { color: "#94a3b8", bg: "rgba(148, 163, 184, 0.15)", col: 1, label: "Affected Product" },
  attack: { color: "#c084fc", bg: "rgba(168, 85, 247, 0.16)", col: 2, label: "ATT&CK TTP" },
  mitigation: { color: "#4ade80", bg: "rgba(34, 197, 94, 0.15)", col: 3, label: "Mitigation" },
};

export function ThreatGraph({ data }: { data: ThreatGraphData }) {
  const [selectedNode, setSelectedNode] = useState<ThreatGraphNode | null>(null);

  const layout = useMemo(() => {
    const columns: ThreatGraphNode[][] = [[], [], [], []];
    for (const node of data.nodes) {
      const colIdx = KIND_STYLE[node.kind]?.col ?? 1;
      columns[colIdx].push(node);
    }

    const colX = [115, 345, 585, 825];
    const maxRows = Math.max(1, ...columns.map((c) => c.length));
    const height = Math.max(260, maxRows * 74 + 40);
    const positions = new Map<string, { x: number; y: number; node: ThreatGraphNode }>();

    columns.forEach((colNodes, cIdx) => {
      const step = height / (colNodes.length + 1);
      colNodes.forEach((node, rIdx) => {
        positions.set(node.id, { x: colX[cIdx], y: step * (rIdx + 1), node });
      });
    });

    return { positions, height, width: 950 };
  }, [data]);

  if (data.nodes.length === 0) {
    return <p className="muted">No graph connections available for this selection yet.</p>;
  }

  return (
    <div>
      <div className="row-gap" style={{ marginBottom: 10 }}>
        {Object.entries(KIND_STYLE).map(([kind, meta]) => (
          <span key={kind} className="pill" style={{ borderColor: meta.color, color: meta.color }}>
            ● {meta.label}
          </span>
        ))}
      </div>

      <div style={{ overflowX: "auto", background: "rgba(5, 9, 18, 0.7)", borderRadius: 12, border: "1px solid var(--border)" }}>
        <svg viewBox={`0 0 ${layout.width} ${layout.height}`} style={{ width: "100%", minWidth: 680, height: "auto", display: "block" }}>
          <defs>
            <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
            </marker>
          </defs>

          {data.edges.map((edge, idx) => {
            const src = layout.positions.get(edge.source);
            const tgt = layout.positions.get(edge.target);
            if (!src || !tgt) return null;
            const midX = (src.x + tgt.x) / 2;
            const midY = (src.y + tgt.y) / 2;
            return (
              <g key={`${edge.source}-${edge.target}-${idx}`}>
                <line
                  x1={src.x + 76}
                  y1={src.y}
                  x2={tgt.x - 76}
                  y2={tgt.y}
                  stroke="#334155"
                  strokeWidth={1.6}
                  markerEnd="url(#arrow)"
                />
                <text x={midX} y={midY - 5} fill="#64748b" fontSize="9" textAnchor="middle">
                  {edge.relation}
                </text>
              </g>
            );
          })}

          {Array.from(layout.positions.values()).map(({ x, y, node }) => {
            const st = KIND_STYLE[node.kind];
            const isSel = selectedNode?.id === node.id;
            const shortLabel = node.label.length > 22 ? node.label.slice(0, 20) + "…" : node.label;
            return (
              <g
                key={node.id}
                transform={`translate(${x - 76}, ${y - 20})`}
                style={{ cursor: "pointer" }}
                onClick={() => setSelectedNode(node)}
              >
                <rect
                  width={152}
                  height={40}
                  rx={9}
                  fill={st.bg}
                  stroke={isSel ? "#ffffff" : st.color}
                  strokeWidth={isSel ? 2 : 1.2}
                />
                <text x={76} y={17} fill={st.color} fontSize="10" fontWeight="700" textAnchor="middle">
                  {node.kind.toUpperCase()}
                </text>
                <text x={76} y={31} fill="#e2e8f0" fontSize="10.5" textAnchor="middle">
                  {shortLabel}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {selectedNode && (
        <div className="chunk-card" style={{ marginTop: 10, marginBottom: 0 }}>
          <strong className="mono">{selectedNode.label}</strong> ({selectedNode.kind.toUpperCase()})
          {selectedNode.title && <div className="muted" style={{ marginTop: 4 }}>{selectedNode.title}</div>}
          {selectedNode.tactics && <div className="muted" style={{ marginTop: 4 }}>Tactics: {selectedNode.tactics}</div>}
        </div>
      )}
    </div>
  );
}
