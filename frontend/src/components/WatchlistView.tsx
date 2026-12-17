import { useEffect, useState } from "react";
import { Bell, CheckCheck, Plus, Radio, Search, Trash2 } from "lucide-react";
import { api, ThreatAlert, WatchlistRule } from "../api/client";

export function WatchlistView({
  onAlertsChanged,
  onInvestigateAlert,
}: {
  onAlertsChanged: () => void;
  onInvestigateAlert: (query: string) => void;
}) {
  const [rules, setRules] = useState<WatchlistRule[]>([]);
  const [alerts, setAlerts] = useState<ThreatAlert[]>([]);
  const [name, setName] = useState("");
  const [keyword, setKeyword] = useState("");
  const [minRisk, setMinRisk] = useState("50");
  const [kevOnly, setKevOnly] = useState(false);
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      const [r, a] = await Promise.all([api.listWatchlists(), api.listAlerts(false)]);
      setRules(r);
      setAlerts(a);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load watchlists");
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !keyword.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await api.createWatchlist({
        name: name.trim(),
        keyword: keyword.trim(),
        min_risk_score: Number(minRisk) || 0,
        kev_only: kevOnly,
      });
      setName("");
      setKeyword("");
      await load();
      onAlertsChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create rule");
    } finally {
      setBusy(false);
    }
  };

  const handleSync = async (mode: "evaluate" | "sample" | "live") => {
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.syncRealtimeNow({ mode, source: "kev", max_records: 50 });
      setStatusMsg(
        `Sync (${mode}) complete: ${res.documents_updated} docs updated, ${res.chunks_indexed} chunks indexed, ${res.new_alerts} new alerts triggered.`,
      );
      await load();
      onAlertsChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sync failed");
    } finally {
      setBusy(false);
    }
  };

  const markRead = async (id: string) => {
    await api.markAlertRead(id);
    await load();
    onAlertsChanged();
  };

  const markAllRead = async () => {
    await api.markAllAlertsRead();
    await load();
    onAlertsChanged();
  };

  const deleteRule = async (id: string) => {
    await api.deleteWatchlist(id);
    await load();
    onAlertsChanged();
  };

  return (
    <div>
      {error && <div className="error-banner">{error}</div>}
      {statusMsg && (
        <div className="card" style={{ borderColor: "rgba(34, 197, 94, 0.45)", padding: "12px 16px" }}>
          {statusMsg}
        </div>
      )}

      <div className="card">
        <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 12 }}>
          <h2 className="card-title" style={{ margin: 0 }}>
            <Radio size={18} color="var(--green)" /> Real-Time Watchlist &amp; Continuous Sync
          </h2>
          <div className="row-gap">
            <button className="btn" disabled={busy} onClick={() => handleSync("evaluate")}>
              Scan Existing Corpus
            </button>
            <button className="btn" disabled={busy} onClick={() => handleSync("sample")}>
              Sync Sample Intel &amp; Watchlists
            </button>
            <button className="btn primary" disabled={busy} onClick={() => handleSync("live")}>
              {busy ? "Syncing..." : "Pull Live CISA KEV Now"}
            </button>
          </div>
        </div>

        <form onSubmit={handleCreateRule} className="row-gap">
          <input
            className="input"
            placeholder="Rule name (e.g. Production Apache)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
          <input
            className="input"
            placeholder="Keyword / vendor (e.g. apache, openssl)"
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            required
          />
          <input
            className="input"
            type="number"
            min={0}
            max={100}
            style={{ width: 110 }}
            value={minRisk}
            onChange={(e) => setMinRisk(e.target.value)}
            title="Minimum risk score (0-100)"
          />
          <label className="row-gap" style={{ fontSize: "0.85rem", cursor: "pointer" }}>
            <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />
            KEV only
          </label>
          <button className="btn primary" type="submit" disabled={busy}>
            <Plus size={14} /> Add Watchlist
          </button>
        </form>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 12 }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              <Bell size={17} color="var(--amber)" /> Live Alert Feed ({alerts.length})
            </h3>
            {alerts.some((a) => !a.is_read) && (
              <button className="btn" onClick={markAllRead}>
                <CheckCheck size={14} /> Mark All Read
              </button>
            )}
          </div>
          {alerts.length === 0 ? (
            <p className="muted">No alerts yet. Click "Scan Existing Corpus" or "Sync Sample Intel &amp; Watchlists".</p>
          ) : (
            alerts.map((alert) => (
              <div
                key={alert.id}
                className="chunk-card"
                style={{ borderColor: alert.is_read ? undefined : "rgba(245, 158, 11, 0.55)" }}
              >
                <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                  <div className="row-gap">
                    <span className={`pill ${alert.source}`}>{alert.source.toUpperCase()}</span>
                    <strong className="mono">{alert.external_id}</strong>
                    <span className={`pill mono ${alert.priority_tier.startsWith("P0") ? "err" : "warn"}`}>
                      {alert.risk_score}/100 ({alert.priority_tier})
                    </span>
                  </div>
                  <div className="row-gap">
                    <button
                      className="btn"
                      style={{ padding: "4px 9px", fontSize: "0.78rem" }}
                      onClick={() => onInvestigateAlert(`Investigate ${alert.external_id}: ${alert.title}`)}
                    >
                      <Search size={12} /> Investigate
                    </button>
                    {!alert.is_read && (
                      <button
                        className="btn"
                        style={{ padding: "4px 9px", fontSize: "0.78rem" }}
                        onClick={() => markRead(alert.id)}
                      >
                        Mark Read
                      </button>
                    )}
                  </div>
                </div>
                <div style={{ fontSize: "0.86rem", marginBottom: 4 }}>{alert.title}</div>
                <div className="muted" style={{ fontSize: "0.8rem" }}>
                  {alert.summary}
                </div>
              </div>
            ))
          )}
        </div>

        <div className="card">
          <h3 className="card-title">Monitored Watchlist Rules ({rules.length})</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Keyword</th>
                  <th>Min Risk</th>
                  <th>KEV</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.id}>
                    <td>{r.name}</td>
                    <td className="mono">{r.keyword}</td>
                    <td className="mono">{r.min_risk_score}</td>
                    <td>{r.kev_only ? "Yes" : "No"}</td>
                    <td>
                      <button className="btn" style={{ padding: "4px 8px" }} onClick={() => deleteRule(r.id)}>
                        <Trash2 size={13} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
