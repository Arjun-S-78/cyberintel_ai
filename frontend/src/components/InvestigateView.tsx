import { useEffect, useState } from "react";
import { CheckCircle2, Clock, Download, ExternalLink, Search, ShieldAlert, Sparkles, Zap } from "lucide-react";
import {
  api,
  investigateStream,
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

const QUICK_PROMPTS = [
  "Apache Log4j2 JNDI remote code execution CVE-2021-44228",
  "Ransomware-linked CISA KEV vulnerabilities and required actions",
  "PowerShell T1059.001 execution and detection guidance",
  "Fortinet FortiOS SSL VPN CVE-2024-21762 mitigation",
];

interface StageProgress {
  bm25?: number;
  vector?: number;
  rrf?: number;
  rerank?: number;
  evidence?: number;
}

export function InvestigateView({
  initialQuery,
  corpusDocCount,
  onCorpusBootstrapped,
}: {
  initialQuery?: string;
  corpusDocCount: number | null;
  onCorpusBootstrapped: () => void;
}) {
  const [query, setQuery] = useState(initialQuery ?? "");
  const [system, setSystem] = useState<RetrievalSystem>("hybrid_rerank");
  const [sources, setSources] = useState<SourceName[]>([]);
  const [kevOnly, setKevOnly] = useState(false);
  const [minCvss, setMinCvss] = useState("");
  const [loading, setLoading] = useState(false);
  const [streamingText, setStreamingText] = useState("");
  const [stages, setStages] = useState<StageProgress>({});
  const [highlightedChunkIdx, setHighlightedChunkIdx] = useState<number | null>(null);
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

  const toggleSource = (src: SourceName) => {
    setSources((prev) => (prev.includes(src) ? prev.filter((s) => s !== src) : [...prev, src]));
  };

  const runSearch = async (textToRun: string) => {
    if (textToRun.trim().length < 2) return;
    setLoading(true);
    setError(null);
    setResult(null);
    setStreamingText("");
    setStages({});
    setHighlightedChunkIdx(null);

    try {
      await investigateStream(
        {
          query: textToRun.trim(),
          system,
          top_k: 6,
          sources: sources.length > 0 ? sources : undefined,
          kev_only: kevOnly,
          min_cvss: minCvss ? Number(minCvss) : undefined,
        },
        {
          onStage: (evt) => {
            setStages((prev) => ({ ...prev, [evt.stage]: evt.latency_ms }));
          },
          onToken: (tok) => {
            setStreamingText((prev) => prev + tok);
          },
          onComplete: (finalRes) => {
            setResult(finalRes);
            setStreamingText(finalRes.answer_markdown);
            api.listInvestigations(10).then(setHistory).catch(() => undefined);
          },
          onError: (msg) => setError(msg),
        },
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Investigation failed");
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await runSearch(query);
  };

  const handleQuickSetup = async () => {
    setLoading(true);
    setError(null);
    try {
      await api.syncRealtimeNow({ mode: "sample" });
      onCorpusBootstrapped();
      const starter = QUICK_PROMPTS[0];
      setQuery(starter);
      await runSearch(starter);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Quick setup failed");
      setLoading(false);
    }
  };

  const openHistoryItem = (item: InvestigationHistory) => {
    const r = item.result as Partial<InvestigateResponse>;
    setQuery(item.query);
    setStreamingText(String(r.answer_markdown ?? ""));
    setStages({
      bm25: item.stage_latency_ms?.bm25_ms,
      vector: item.stage_latency_ms?.vector_ms,
      rrf: item.stage_latency_ms?.rrf_ms,
      rerank: item.stage_latency_ms?.rerank_ms,
      evidence: item.stage_latency_ms?.evidence_ms,
    });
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

  const activeStageList: Array<{ key: keyof StageProgress; label: string; enabled: boolean }> = [
    { key: "bm25", label: "1. BM25 Lexical", enabled: system !== "vector" },
    { key: "vector", label: "2. Qdrant Vector", enabled: system !== "bm25" },
    { key: "rrf", label: "3. RRF Fusion", enabled: system === "hybrid" || system === "hybrid_rerank" },
    { key: "rerank", label: "4. Cross-Encoder", enabled: system === "hybrid_rerank" },
    { key: "evidence", label: "5. Evidence Verifier", enabled: true },
  ];

  return (
    <div>
      {corpusDocCount === 0 && (
        <div className="card hero-card">
          <div className="row-gap" style={{ justifyContent: "space-between" }}>
            <div>
              <h2 className="card-title" style={{ marginBottom: 6 }}>
                <Sparkles size={18} color="var(--accent)" /> Welcome to CyberIntel AI Command Center
              </h2>
              <p className="muted" style={{ margin: 0, fontSize: "0.88rem" }}>
                Your corpus is currently empty. Launch a 1-click setup to ingest NVD CVEs, CISA KEVs, and MITRE ATT&amp;CK
                records, seed real-time watchlists, and run your first Hybrid RAG investigation.
              </p>
            </div>
            <button className="btn primary" disabled={loading} onClick={handleQuickSetup}>
              <Zap size={15} /> {loading ? "Initializing..." : "One-Click Demo Setup & Run"}
            </button>
          </div>
        </div>
      )}

      <div className="card">
        <h2 className="card-title">
          <Search size={18} color="var(--accent)" /> Live Streaming Threat Investigation
        </h2>
        <form onSubmit={handleSubmit}>
          <div className="row-gap" style={{ marginBottom: 12 }}>
            <input
              className="input"
              style={{ flex: "1 1 420px" }}
              placeholder="Ask about CVEs, CISA KEV exploits, CWEs, or MITRE ATT&CK techniques..."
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
              {loading ? "Streaming..." : "Investigate"}
            </button>
          </div>

          <div className="row-gap" style={{ marginBottom: 10 }}>
            {(["nvd", "kev", "attack"] as SourceName[]).map((src) => (
              <button
                key={src}
                type="button"
                className="btn"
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
            <label className="row-gap" style={{ fontSize: "0.85rem", cursor: "pointer" }}>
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

          <div className="row-gap">
            <span className="muted" style={{ fontSize: "0.78rem" }}>
              Try:
            </span>
            {QUICK_PROMPTS.map((p) => (
              <button
                key={p}
                type="button"
                className="pill cite-chip"
                onClick={() => {
                  setQuery(p);
                  runSearch(p);
                }}
              >
                {p}
              </button>
            ))}
          </div>
        </form>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {(loading || streamingText || result) && (
        <div className="pipeline-stepper">
          {activeStageList
            .filter((s) => s.enabled)
            .map((s) => {
              const ms = stages[s.key];
              const isDone = ms !== undefined;
              return (
                <div key={s.key} className={`stage-step ${isDone ? "done" : loading ? "running" : ""}`}>
                  <div style={{ fontWeight: 600 }}>{s.label}</div>
                  <div className="mono muted" style={{ marginTop: 2 }}>
                    {isDone ? `${ms} ms` : loading ? "running..." : "pending"}
                  </div>
                </div>
              );
            })}
        </div>
      )}

      {result && (
        <div className="grid-4" style={{ marginBottom: 18 }}>
          <div className="stat-box">
            <div className="stat-label">Faithfulness</div>
            <div className="stat-value" style={{ color: "var(--green)" }}>
              {(result.evidence.faithfulness * 100).toFixed(1)}%
            </div>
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
      )}

      {(streamingText || result) && (
        <div className="grid-2">
          <div className="card">
            <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 10 }}>
              <h3 className="card-title" style={{ margin: 0 }}>
                <CheckCircle2 size={17} color="var(--green)" />
                {result ? `Cited Answer (${result.generation_mode}: ${result.model_used})` : "Streaming Cited Answer..."}
              </h3>
              {result && (
                <button className="btn" onClick={exportMarkdownBrief}>
                  <Download size={14} /> Export Brief (.md)
                </button>
              )}
            </div>
            <div className="answer-box">{streamingText}</div>

            {result && (
              <div className="row-gap" style={{ marginTop: 12 }}>
                {Object.entries(result.stage_latency_ms).map(([stage, ms]) => (
                  <span key={stage} className="pill mono">
                    <Clock size={12} /> {stage}: {ms}ms
                  </span>
                ))}
              </div>
            )}
          </div>

          {result && (
            <div className="card">
              <h3 className="card-title">
                <ShieldAlert size={17} color="var(--accent)" />
                Verified Citations ({result.citations.length} — Click to highlight evidence)
              </h3>
              {result.citations.length === 0 ? (
                <p className="muted">No citations were referenced.</p>
              ) : (
                result.citations.map((c) => (
                  <div
                    key={c.index}
                    className="chunk-card"
                    style={{ cursor: "pointer" }}
                    onClick={() => setHighlightedChunkIdx(c.index - 1)}
                  >
                    <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                      <div className="row-gap">
                        <span className="pill cite-chip mono">[{c.index}]</span>
                        <span className={`pill ${c.source}`}>{c.source.toUpperCase()}</span>
                        <strong className="mono">{c.external_id}</strong>
                      </div>
                      {c.url && (
                        <a
                          href={c.url}
                          target="_blank"
                          rel="noreferrer"
                          style={{ color: "var(--accent)" }}
                          onClick={(e) => e.stopPropagation()}
                        >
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
          )}
        </div>
      )}

      {result && (
        <div className="card">
          <h3 className="card-title">Retrieved Evidence Chunks ({result.retrieved_chunks.length})</h3>
          {result.retrieved_chunks.map((chunk, i) => (
            <div
              key={chunk.chunk_id}
              className={`chunk-card ${highlightedChunkIdx === i ? "highlighted" : ""}`}
            >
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
      )}

      {history.length > 0 && (
        <div className="card">
          <h3 className="card-title">Recent Investigations (Click to reload)</h3>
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
