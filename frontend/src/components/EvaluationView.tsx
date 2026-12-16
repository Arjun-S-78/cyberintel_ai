import { useEffect, useState } from "react";
import { Download, FlaskConical, Play, Sparkles } from "lucide-react";
import { api, EvalRun, EvalSystemResult, GoldSetDetail, GoldSetSummary } from "../api/client";

export function EvaluationView() {
  const [goldSets, setGoldSets] = useState<GoldSetSummary[]>([]);
  const [selectedGoldSet, setSelectedGoldSet] = useState<GoldSetDetail | null>(null);
  const [evalRuns, setEvalRuns] = useState<EvalRun[]>([]);
  const [activeRun, setActiveRun] = useState<EvalRun | null>(null);
  const [selectedSystemResult, setSelectedSystemResult] = useState<EvalSystemResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    try {
      const [gs, runs] = await Promise.all([api.listGoldSets(), api.listEvalRuns()]);
      setGoldSets(gs);
      setEvalRuns(runs);
      if (runs.length > 0 && !activeRun) {
        setActiveRun(runs[0]);
        setSelectedSystemResult(runs[0].system_results[0] ?? null);
      }
      if (gs.length > 0 && !selectedGoldSet) {
        setSelectedGoldSet(await api.getGoldSet(gs[0].id));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load evaluation data");
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleSeed = async () => {
    setBusy(true);
    setError(null);
    try {
      const gs = await api.seedGoldSet({
        name: `cyberintel_seed_${Date.now().toString().slice(-4)}`,
        seed: 42,
        max_queries: 20,
      });
      setSelectedGoldSet(gs);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to seed gold set");
    } finally {
      setBusy(false);
    }
  };

  const handleRunEval = async () => {
    if (!selectedGoldSet) return;
    setBusy(true);
    setError(null);
    try {
      const run = await api.triggerEvalRun({
        gold_set_id: selectedGoldSet.id,
        top_k: 5,
        seed: 42,
        evaluate_generation: true,
      });
      setActiveRun(run);
      setSelectedSystemResult(run.system_results[0] ?? null);
      setEvalRuns(await api.listEvalRuns());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Evaluation run failed");
    } finally {
      setBusy(false);
    }
  };

  const handleSpotCheck = async (queryId: string, status: "verified" | "flagged") => {
    try {
      await api.spotCheckQuery(queryId, status);
      if (selectedGoldSet) {
        setSelectedGoldSet(await api.getGoldSet(selectedGoldSet.id));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Spot-check update failed");
    }
  };

  const exportEvalReport = () => {
    if (!activeRun) return;
    const blob = new Blob([JSON.stringify(activeRun, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cyberintel-eval-${activeRun.id.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div>
      {error && <div className="error-banner">{error}</div>}

      <div className="card">
        <h2 className="card-title">
          <FlaskConical size={18} /> Evaluation Lab (BM25 vs Vector vs Hybrid vs Hybrid + Rerank)
        </h2>
        <div className="row-gap">
          <select
            className="select"
            value={selectedGoldSet?.id ?? ""}
            onChange={async (e) => {
              if (e.target.value) setSelectedGoldSet(await api.getGoldSet(e.target.value));
            }}
          >
            <option value="">Select Gold Set...</option>
            {goldSets.map((gs) => (
              <option key={gs.id} value={gs.id}>
                {gs.name} (seed {gs.seed})
              </option>
            ))}
          </select>
          <button className="btn" onClick={handleSeed} disabled={busy}>
            <Sparkles size={15} /> Seed Gold Set from Corpus
          </button>
          <button
            className="btn primary"
            onClick={handleRunEval}
            disabled={busy || !selectedGoldSet}
          >
            <Play size={15} /> {busy ? "Running Benchmark..." : "Run 4-System Benchmark"}
          </button>
        </div>
        {selectedGoldSet && (
          <p className="muted" style={{ marginTop: 10, marginBottom: 0, fontSize: "0.86rem" }}>
            <strong>Build method:</strong> {selectedGoldSet.build_method}
          </p>
        )}
      </div>

      {activeRun && (
        <div className="card">
          <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 12 }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              Benchmark Results — Run {activeRun.id.slice(0, 8)} ({activeRun.status})
            </h3>
            <button className="btn" onClick={exportEvalReport}>
              <Download size={14} /> Export Report (.json)
            </button>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>System</th>
                  <th>nDCG@5</th>
                  <th>MRR</th>
                  <th>Precision@5</th>
                  <th>Recall@5</th>
                  <th>Faithfulness</th>
                  <th>Coverage</th>
                  <th>p50 / p95 (ms)</th>
                </tr>
              </thead>
              <tbody>
                {activeRun.system_results.map((sr) => {
                  const ndcg = sr.metrics["ndcg@5"] ?? 0;
                  return (
                    <tr
                      key={sr.id}
                      style={{
                        cursor: "pointer",
                        background:
                          selectedSystemResult?.id === sr.id ? "rgba(56, 189, 248, 0.08)" : undefined,
                      }}
                      onClick={() => setSelectedSystemResult(sr)}
                    >
                      <td className="mono">
                        <strong>{sr.system}</strong>
                      </td>
                      <td style={{ minWidth: 140 }}>
                        <div className="mono" style={{ marginBottom: 4 }}>
                          {(ndcg * 100).toFixed(1)}%
                        </div>
                        <div className="bar-track">
                          <div className="bar-fill" style={{ width: `${Math.min(100, ndcg * 100)}%` }} />
                        </div>
                      </td>
                      <td className="mono">{((sr.metrics.mrr ?? 0) * 100).toFixed(1)}%</td>
                      <td className="mono">{((sr.metrics["precision@5"] ?? 0) * 100).toFixed(1)}%</td>
                      <td className="mono">{((sr.metrics["recall@5"] ?? 0) * 100).toFixed(1)}%</td>
                      <td className="mono">{((sr.metrics.faithfulness ?? 0) * 100).toFixed(1)}%</td>
                      <td className="mono">{((sr.metrics.citation_coverage ?? 0) * 100).toFixed(1)}%</td>
                      <td className="mono">
                        {sr.latency_p50_ms ?? "-"} / {sr.latency_p95_ms ?? "-"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {selectedSystemResult && selectedSystemResult.per_query.length > 0 && (
            <div style={{ marginTop: 18 }}>
              <h4 style={{ margin: "0 0 10px" }}>
                Per-Query Breakdown — <span className="mono">{selectedSystemResult.system}</span>
              </h4>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Type</th>
                      <th>Query</th>
                      <th>nDCG@5</th>
                      <th>MRR</th>
                      <th>Faithfulness</th>
                      <th>Latency</th>
                      <th>Top Retrieved</th>
                    </tr>
                  </thead>
                  <tbody>
                    {selectedSystemResult.per_query.map((pq) => (
                      <tr key={pq.query_id}>
                        <td className="mono">{pq.query_type}</td>
                        <td>{pq.query}</td>
                        <td className="mono">{(pq.ndcg_at_k * 100).toFixed(1)}%</td>
                        <td className="mono">{(pq.mrr * 100).toFixed(1)}%</td>
                        <td className="mono">
                          {pq.faithfulness !== undefined ? `${(pq.faithfulness * 100).toFixed(1)}%` : "-"}
                        </td>
                        <td className="mono">{pq.latency_ms} ms</td>
                        <td className="mono">{pq.retrieved.join(", ")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {evalRuns.length > 0 && (
        <div className="card">
          <h3 className="card-title">Past Evaluation Runs</h3>
          <div className="row-gap">
            {evalRuns.map((run) => (
              <button
                key={run.id}
                className="btn"
                style={{
                  borderColor: activeRun?.id === run.id ? "var(--accent)" : undefined,
                }}
                onClick={() => {
                  setActiveRun(run);
                  setSelectedSystemResult(run.system_results[0] ?? null);
                }}
              >
                <span className="mono">{run.id.slice(0, 8)}</span>
                <span className="muted">{new Date(run.started_at).toLocaleTimeString()}</span>
              </button>
            ))}
          </div>
        </div>
      )}

      {selectedGoldSet && (
        <div className="card">
          <h3 className="card-title">Gold Queries & Spot-Checking ({selectedGoldSet.queries.length})</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Query</th>
                  <th>Relevant Targets</th>
                  <th>Spot-Check</th>
                </tr>
              </thead>
              <tbody>
                {selectedGoldSet.queries.map((q) => (
                  <tr key={q.id}>
                    <td className="mono">{q.query_type}</td>
                    <td>{q.query}</td>
                    <td className="mono">
                      {q.relevant.map((r) => `${r.source}:${r.external_id} (g${r.grade})`).join(", ")}
                    </td>
                    <td>
                      <div className="row-gap">
                        <span
                          className={`pill ${
                            q.spot_check_status === "verified"
                              ? "ok"
                              : q.spot_check_status === "flagged"
                                ? "err"
                                : ""
                          }`}
                        >
                          {q.spot_check_status}
                        </span>
                        <button
                          className="btn"
                          style={{ padding: "4px 8px", fontSize: "0.78rem" }}
                          onClick={() => handleSpotCheck(q.id, "verified")}
                        >
                          Verify
                        </button>
                        <button
                          className="btn"
                          style={{ padding: "4px 8px", fontSize: "0.78rem" }}
                          onClick={() => handleSpotCheck(q.id, "flagged")}
                        >
                          Flag
                        </button>
                      </div>
                    </td>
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
