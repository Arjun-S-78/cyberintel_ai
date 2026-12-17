import { useEffect, useState } from "react";
import { Activity, AlertTriangle, ExternalLink, Network, Search, ShieldAlert } from "lucide-react";
import { api, CorrelatedVuln, IntelligenceOverview, ThreatGraphData } from "../api/client";
import { ThreatGraph } from "./ThreatGraph";

export function ThreatIntelView({
  onInvestigateQuery,
}: {
  onInvestigateQuery: (query: string) => void;
}) {
  const [overview, setOverview] = useState<IntelligenceOverview | null>(null);
  const [selected, setSelected] = useState<CorrelatedVuln | null>(null);
  const [graphData, setGraphData] = useState<ThreatGraphData>({ nodes: [], edges: [] });
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      const [data, graph] = await Promise.all([api.intelligenceOverview(25), api.threatGraph(undefined, 4)]);
      setOverview(data);
      setGraphData(graph);
      if (data.prioritized_vulnerabilities.length > 0 && !selected) {
        setSelected(data.prioritized_vulnerabilities[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load threat posture");
    }
  };

  useEffect(() => {
    load();
  }, []);

  const selectCve = async (vuln: CorrelatedVuln) => {
    setSelected(vuln);
    try {
      setGraphData(await api.threatGraph(vuln.cve_id, 1));
    } catch {
      // keep existing graph on transient error
    }
  };

  if (error) return <div className="error-banner">{error}</div>;
  if (!overview) return <div className="card muted">Loading threat correlation posture...</div>;

  return (
    <div>
      <div className="grid-4" style={{ marginBottom: 18 }}>
        <div className="stat-box">
          <div className="stat-label">Unique CVEs Tracked</div>
          <div className="stat-value">{overview.total_unique_cves}</div>
        </div>
        <div className="stat-box">
          <div className="stat-label">CISA KEV Active Exploits</div>
          <div className="stat-value" style={{ color: "var(--amber)" }}>
            {overview.kev_exploited_cves}
          </div>
        </div>
        <div className="stat-box">
          <div className="stat-label">Ransomware-Linked CVEs</div>
          <div className="stat-value" style={{ color: "var(--red)" }}>
            {overview.ransomware_linked_cves}
          </div>
        </div>
        <div className="stat-box">
          <div className="stat-label">Total Intelligence Records</div>
          <div className="stat-value">{overview.total_documents}</div>
        </div>
      </div>

      {overview.prioritized_vulnerabilities.length === 0 ? (
        <div className="card muted">
          No CVEs ingested yet. Go to <strong>Sources &amp; Ingestion</strong> and click{" "}
          <strong>Load Sample Corpus</strong> or ingest live NVD/KEV/ATT&amp;CK feeds.
        </div>
      ) : (
        <>
          <div className="card">
            <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 10 }}>
              <h2 className="card-title" style={{ margin: 0 }}>
                <Network size={18} color="var(--accent)" />
                Interactive Threat Attack-Path Graph
                {selected ? ` — ${selected.cve_id}` : ""}
              </h2>
              <button
                className="btn"
                onClick={() => api.threatGraph(undefined, 5).then(setGraphData).catch(() => undefined)}
              >
                Show Top CVEs Graph
              </button>
            </div>
            <ThreatGraph data={graphData} />
          </div>

          <div className="grid-2">
            <div className="card">
              <h3 className="card-title">
                <Activity size={17} color="var(--accent)" /> Top Weaknesses (CWE)
              </h3>
              {overview.top_cwes.map((item) => {
                const pct = Math.min(100, (item.count / Math.max(1, overview.total_unique_cves)) * 100);
                return (
                  <div key={item.cwe} style={{ marginBottom: 10 }}>
                    <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 4 }}>
                      <span className="mono">{item.cwe}</span>
                      <span className="muted">{item.count} CVEs</span>
                    </div>
                    <div className="bar-track">
                      <div className="bar-fill" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="card">
              <h3 className="card-title">
                <ShieldAlert size={17} color="var(--purple)" /> MITRE ATT&amp;CK Coverage by Tactic
              </h3>
              <div className="row-gap">
                {overview.attack_tactics.map((t) => (
                  <span key={t.tactic} className="pill attack mono">
                    {t.tactic}: {t.count}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="card">
            <h2 className="card-title">
              <AlertTriangle size={18} color="var(--amber)" />
              Cross-Source Prioritized Risk Queue (Click row to inspect graph &amp; dossier)
            </h2>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Risk Score</th>
                    <th>Tier</th>
                    <th>CVE ID</th>
                    <th>CVSS</th>
                    <th>KEV</th>
                    <th>Ransomware</th>
                    <th>Mapped ATT&amp;CK</th>
                  </tr>
                </thead>
                <tbody>
                  {overview.prioritized_vulnerabilities.map((v) => (
                    <tr
                      key={v.cve_id}
                      style={{
                        cursor: "pointer",
                        background: selected?.cve_id === v.cve_id ? "rgba(56, 189, 248, 0.08)" : undefined,
                      }}
                      onClick={() => selectCve(v)}
                    >
                      <td style={{ minWidth: 110 }}>
                        <strong className="mono">{v.risk_score}/100</strong>
                        <div className="bar-track" style={{ marginTop: 4 }}>
                          <div className="bar-fill" style={{ width: `${v.risk_score}%` }} />
                        </div>
                      </td>
                      <td>
                        <span className={`pill mono ${v.priority_tier.startsWith("P0") ? "err" : ""}`}>
                          {v.priority_tier}
                        </span>
                      </td>
                      <td className="mono">
                        <strong>{v.cve_id}</strong>
                      </td>
                      <td className="mono">
                        {v.cvss_score ?? "-"} {v.cvss_severity ? `(${v.cvss_severity})` : ""}
                      </td>
                      <td>
                        <span className={`pill ${v.in_kev ? "kev" : ""}`}>{v.in_kev ? "YES" : "No"}</span>
                      </td>
                      <td>{v.ransomware_use ?? "-"}</td>
                      <td className="mono">{v.mapped_attack.map((m) => m.external_id).join(", ") || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {selected && (
            <div className="card">
              <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 12 }}>
                <h3 className="card-title" style={{ margin: 0 }}>
                  Correlated Threat Dossier — <span className="mono">{selected.cve_id}</span>
                </h3>
                <div className="row-gap">
                  <button
                    className="btn primary"
                    onClick={() =>
                      onInvestigateQuery(
                        `Analyze ${selected.cve_id}, its CISA KEV status, remediation steps, and related ATT&CK techniques`,
                      )
                    }
                  >
                    <Search size={14} /> Deep Investigate in RAG
                  </button>
                  {selected.nvd_url && (
                    <a className="btn" href={selected.nvd_url} target="_blank" rel="noreferrer">
                      <ExternalLink size={14} /> NVD Advisory
                    </a>
                  )}
                </div>
              </div>

              <p style={{ marginTop: 0 }}>{selected.title}</p>

              <div className="row-gap" style={{ marginBottom: 12 }}>
                {Object.entries(selected.score_breakdown).map(([factor, pts]) => (
                  <span key={factor} className="pill mono">
                    {factor}: +{pts} pts
                  </span>
                ))}
                {selected.due_date && <span className="pill kev mono">KEV Due: {selected.due_date}</span>}
              </div>

              {selected.required_action && (
                <div className="chunk-card">
                  <strong>CISA Required Action:</strong> {selected.required_action}
                </div>
              )}

              {selected.mapped_attack.length > 0 && (
                <div className="row-gap" style={{ marginTop: 10 }}>
                  {selected.mapped_attack.map((m) => (
                    <span key={m.external_id} className="pill attack">
                      <strong className="mono">{m.external_id}</strong> {m.name}
                      {m.tactics ? ` (${m.tactics})` : ""}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
