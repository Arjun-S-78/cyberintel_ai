import { useEffect, useState } from "react";
import { CheckCircle2, Clock, Download, ExternalLink, Search, ShieldAlert } from "lucide-react";
import {
  api,
  InvestigateResponse,
  InvestigationHistory,
  RetrievalSystem,
  SourceName,
} from "../api/client";

const SYSTEM_OPTIONS: Array<{ value: RetrievalSystem; label: string }> = [
  { value: "hybrid_rerank", label: "Hybrid RRF + Reranker" },
  { value: "hybrid", label: "Hybrid RRF (BM25 + Vector)" },
  { value: "vector", label: "Dense Vector (Qdrant)" },
  { value: "bm25", label: "BM25 Lexical" },
];

export function InvestigateView({ initialQuery }: { initialQuery?: string }) {
  const [query, setQuery] = useState(initialQuery ?? "");
  const [system, setSystem] = useState<RetrievalSystem>("hybrid_rerank");
  const [sources, setSources] = useState<SourceName[]>([]);
  const [kevOnly, setKevOnly] = useState(false);
  const [minCvss, setMinCvss] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<InvestigateResponse | null>(null);
  const [history, setHistory] = useState<InvestigationHistory[]>([]);

  useEffect(() => {
    api.listInvestigations(10).then(setHistory).catch(() => undefined);
  }, []);

  useEffect(() => {
    if (initialQuery) {
      setQuery(initialQuery);
    }
  }, [initialQuery]);

  const exportMarkdownBrief = () => {
    if (!result) return;
    const refs = result.citations
      .map((c) => `[${c.index}] ${c.source.toUpperCase()} ${c.external_id} — ${c.title} (${c.url ?? "N/A"})`)
      .join("\n");
    const md = [
      `# CyberIntel AI Incident Investigation Brief`,
      ``,
      `- **Investigation ID:** ${result.investigation_id}`,
      `- **Query:** ${result.query}`,
      `- **Retrieval System:** ${result.system}`,
      `- **Faithfulness:** ${(result.evidence.faithfulness * 100).toFixed(1)}%`,
      `- **Citation Coverage:** ${(result.evidence.citation_coverage * 100).toFixed(1)}%`,
      ``,
      result.answer_markdown,
      ``,
      `## Verified Sources`,
      refs || "None",
    ].join("\n");
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cyberintel-brief-${result.investigation_id.slice(0, 8)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const toggleSource = (src: SourceName) => {
    setSources((prev) => (prev.includes(src) ? prev.filter((s) => s !== src) : [...prev, src]));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!query.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.investigate({
        query: query.trim(),
        system,
        top_k: 6,
        sources: sources.length > 0 ? sources : undefined,
        kev_only: kevOnly,
        min_cvss: minCvss ? Number(minCvss) : undefined,
      });
      setResult(res);
      api.listInvestigations(10).then(setHistory).catch(() => undefined);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Investigation failed");
    } finally {
      setLoading(false);
    }
  };

  const openHistoryItem = (item: InvestigationHistory) => {
    const r = item.result as Partial<InvestigateResponse>;
    setQuery(item.query);
    setResult({
      investigation_id: item.id,
      query: item.query,
      system: (r.system as RetrievalSystem) ?? "hybrid_rerank",
      answer_markdown: String(r.answer_markdown ?? ""),
      model_used: String(r.model_used ?? "extractive-grounded"),
      generation_mode: String(r.generation_mode ?? "extractive"),
      citations: (r.citations as InvestigateResponse["citations"]) ?? [],
      evidence: (r.evidence as InvestigateResponse["evidence"]) ?? {
        citation_coverage: 0,
        faithfulness: 0,
        valid_citation_indices: [],
        invalid_citation_indices: [],
        unsupported_claims: [],
      },
      retrieved_chunks: (r.retrieved_chunks as InvestigateResponse["retrieved_chunks"]) ?? [],
      stage_latency_ms: item.stage_latency_ms ?? {},
    });
  };

  return (
    <div>
      <div className="card">
        <h2 className="card-title">
          <Search size={18} /> Threat Intelligence Investigation
        </h2>
        <form onSubmit={handleSubmit}>
          <div className="row-gap" style={{ marginBottom: 12 }}>
            <input
              className="input"
              style={{ flex: "1 1 420px" }}
              placeholder="Ask about CVEs, CISA KEV vulnerabilities, CWEs, or MITRE ATT&CK techniques..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <select
              className="select"
              value={system}
              onChange={(e) => setSystem(e.target.value as RetrievalSystem)}
            >
              {SYSTEM_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <button className="btn primary" type="submit" disabled={loading || query.trim().length < 2}>
              {loading ? "Investigating..." : "Investigate"}
            </button>
          </div>

          <div className="row-gap">
            {(["nvd", "kev", "attack"] as SourceName[]).map((src) => (
              <button
                key={src}
                type="button"
                className={`btn`}
                style={{
                  padding: "5px 11px",
                  borderColor: sources.includes(src) ? "var(--accent)" : undefined,
                  background: sources.includes(src) ? "rgba(56, 189, 248, 0.14)" : undefined,
                }}
                onClick={() => toggleSource(src)}
              >
                {src.toUpperCase()}
              </button>
            ))}
            <label className="row-gap" style={{ fontSize: "0.86rem", cursor: "pointer" }}>
              <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />
              CISA KEV only
            </label>
            <input
              className="input"
              type="number"
              min={0}
              max={10}
              step={0.1}
              placeholder="Min CVSS"
              style={{ width: 110, padding: "6px 10px" }}
              value={minCvss}
              onChange={(e) => setMinCvss(e.target.value)}
            />
          </div>
        </form>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {result && (
        <>
          <div className="grid-4" style={{ marginBottom: 18 }}>
            <div className="stat-box">
              <div className="stat-label">Faithfulness</div>
              <div className="stat-value">{(result.evidence.faithfulness * 100).toFixed(1)}%</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Citation Coverage</div>
              <div className="stat-value">{(result.evidence.citation_coverage * 100).toFixed(1)}%</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Citations Verified</div>
              <div className="stat-value">{result.citations.length}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">End-to-End Latency</div>
              <div className="stat-value">{result.stage_latency_ms.end_to_end_ms ?? 0} ms</div>
            </div>
          </div>

          <div className="grid-2">
            <div className="card">
              <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 10 }}>
                <h3 className="card-title" style={{ margin: 0 }}>
                  <CheckCircle2 size={17} color="var(--green)" />
                  Cited Answer ({result.generation_mode}: {result.model_used})
                </h3>
                <button className="btn" onClick={exportMarkdownBrief}>
                  <Download size={14} /> Export Brief (.md)
                </button>
              </div>
              <div className="answer-box">{result.answer_markdown}</div>

              <div className="row-gap" style={{ marginTop: 12 }}>
                {Object.entries(result.stage_latency_ms).map(([stage, ms]) => (
                  <span key={stage} className="pill mono">
                    <Clock size={12} /> {stage}: {ms}ms
                  </span>
                ))}
              </div>
            </div>

            <div className="card">
              <h3 className="card-title">
                <ShieldAlert size={17} color="var(--accent)" />
                Verified Citations ({result.citations.length})
              </h3>
              {result.citations.length === 0 ? (
                <p className="muted">No citations were referenced.</p>
              ) : (
                result.citations.map((c) => (
                  <div key={c.index} className="chunk-card">
                    <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                      <div className="row-gap">
                        <span className="pill mono">[{c.index}]</span>
                        <span className={`pill ${c.source}`}>{c.source.toUpperCase()}</span>
                        <strong className="mono">{c.external_id}</strong>
                      </div>
                      {c.url && (
                        <a href={c.url} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>
                          <ExternalLink size={14} />
                        </a>
                      )}
                    </div>
                    <div style={{ fontSize: "0.88rem", marginBottom: 4 }}>{c.title}</div>
                    <div className="muted" style={{ fontSize: "0.82rem" }}>
                      “{c.quote}”
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="card">
            <h3 className="card-title">Retrieved Evidence Chunks ({result.retrieved_chunks.length})</h3>
            {result.retrieved_chunks.map((chunk, i) => (
              <div key={chunk.chunk_id} className="chunk-card">
                <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                  <div className="row-gap">
                    <span className="pill mono">[{i + 1}]</span>
                    <span className={`pill ${chunk.source}`}>{chunk.source.toUpperCase()}</span>
                    <strong className="mono">{chunk.external_id}</strong>
                    <span className="muted">{chunk.title}</span>
                  </div>
                  <div className="row-gap">
                    {Object.entries(chunk.stage_scores).map(([k, v]) => (
                      <span key={k} className="pill mono">
                        {k}: {v.toFixed(4)}
                      </span>
                    ))}
                  </div>
                </div>
                <pre style={{ margin: 0, whiteSpace: "pre-wrap", fontSize: "0.82rem", color: "#cbd5e1" }}>
                  {chunk.text}
                </pre>
              </div>
            ))}
          </div>
        </>
      )}

      {history.length > 0 && (
        <div className="card">
          <h3 className="card-title">Recent Investigations</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Query</th>
                  <th>System</th>
                  <th>Latency</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => (
                  <tr key={item.id} style={{ cursor: "pointer" }} onClick={() => openHistoryItem(item)}>
                    <td>{item.query}</td>
                    <td className="mono">{String(item.result?.system ?? "-")}</td>
                    <td className="mono">{item.stage_latency_ms?.end_to_end_ms ?? "-"} ms</td>
                    <td className="muted">{new Date(item.created_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
