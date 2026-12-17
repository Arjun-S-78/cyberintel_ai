import { useEffect, useState } from "react";
import {
  Activity,
  Bell,
  Database,
  FileCode2,
  FlaskConical,
  LogIn,
  LogOut,
  Search,
  Shield,
  ShieldCheck,
} from "lucide-react";
import { api, getStoredToken, HealthReady, setStoredToken, UserProfile } from "./api/client";
import { AuditView, AuthModal } from "./components/AuthAuditPanel";
import { EvaluationView } from "./components/EvaluationView";
import { ExposureView } from "./components/ExposureView";
import { InvestigateView } from "./components/InvestigateView";
import { SourcesView } from "./components/SourcesView";
import { ThreatIntelView } from "./components/ThreatIntelView";
import { WatchlistView } from "./components/WatchlistView";

type TabKey = "investigate" | "posture" | "alerts" | "exposure" | "sources" | "evaluation" | "audit";

const TAB_TITLES: Record<TabKey, string> = {
  investigate: "Live Threat Investigation",
  posture: "Threat Posture & Attack-Path Graph",
  alerts: "Real-Time Watchlists & Alert Stream",
  exposure: "Passive SBOM & Dependency Exposure",
  sources: "Sources, Ingestion & Vector Index",
  evaluation: "Hybrid RAG Evaluation Lab",
  audit: "Security Audit Trail",
};

export default function App() {
  const [tab, setTab] = useState<TabKey>("investigate");
  const [pendingQuery, setPendingQuery] = useState<string | undefined>(undefined);
  const [health, setHealth] = useState<HealthReady | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [showAuth, setShowAuth] = useState(false);
  const [unreadAlerts, setUnreadAlerts] = useState(0);
  const [corpusDocCount, setCorpusDocCount] = useState<number | null>(null);
  const [sseConnected, setSseConnected] = useState(false);
  const [toast, setToast] = useState<{ title: string; summary: string } | null>(null);

  const refreshCounts = () => {
    api
      .listAlerts(true)
      .then((items) => setUnreadAlerts(items.length))
      .catch(() => undefined);
    api
      .processingStatus()
      .then((st) => setCorpusDocCount(st.total_documents))
      .catch(() => undefined);
  };

  useEffect(() => {
    api.healthReady().then(setHealth).catch(() => undefined);
    refreshCounts();
    if (getStoredToken()) {
      api.me().then(setUser).catch(() => setStoredToken(null));
    }

    const es = new EventSource("/api/realtime/stream");
    es.addEventListener("connected", () => setSseConnected(true));
    es.addEventListener("alert", (evt) => {
      try {
        const data = JSON.parse((evt as MessageEvent).data);
        setUnreadAlerts((c) => c + 1);
        setToast({ title: `${data.external_id}: ${data.priority_tier}`, summary: data.summary });
      } catch {
        // ignore malformed frame
      }
    });
    es.onerror = () => setSseConnected(false);
    return () => es.close();
  }, []);

  const logout = () => {
    setStoredToken(null);
    setUser(null);
  };

  const jumpToInvestigate = (q: string) => {
    setPendingQuery(q);
    setTab("investigate");
  };

  return (
    <div className="soc-layout">
      <aside className="soc-sidebar">
        <div className="brand-box">
          <div className="brand-icon">
            <Shield size={20} color="var(--accent)" />
          </div>
          <div>
            <div className="brand-title">CyberIntel AI</div>
            <div className="brand-sub">Defensive CTI &amp; RAG Lab</div>
          </div>
        </div>

        <div>
          <div className="nav-section-label">Operations</div>
          <nav className="nav-tabs-vertical">
            <button
              className={`nav-btn ${tab === "investigate" ? "active" : ""}`}
              onClick={() => setTab("investigate")}
            >
              <span className="nav-btn-inner">
                <Search size={15} /> Investigate
              </span>
            </button>
            <button
              className={`nav-btn ${tab === "posture" ? "active" : ""}`}
              onClick={() => setTab("posture")}
            >
              <span className="nav-btn-inner">
                <Activity size={15} /> Threat Posture
              </span>
            </button>
            <button
              className={`nav-btn ${tab === "alerts" ? "active" : ""}`}
              onClick={() => setTab("alerts")}
            >
              <span className="nav-btn-inner">
                <Bell size={15} /> Live Alerts
              </span>
              {unreadAlerts > 0 && <span className="badge-count">{unreadAlerts}</span>}
            </button>
            <button
              className={`nav-btn ${tab === "exposure" ? "active" : ""}`}
              onClick={() => setTab("exposure")}
            >
              <span className="nav-btn-inner">
                <FileCode2 size={15} /> SBOM Exposure
              </span>
            </button>
          </nav>
        </div>

        <div>
          <div className="nav-section-label">Platform &amp; Quality</div>
          <nav className="nav-tabs-vertical">
            <button
              className={`nav-btn ${tab === "sources" ? "active" : ""}`}
              onClick={() => setTab("sources")}
            >
              <span className="nav-btn-inner">
                <Database size={15} /> Sources &amp; Index
              </span>
            </button>
            <button
              className={`nav-btn ${tab === "evaluation" ? "active" : ""}`}
              onClick={() => setTab("evaluation")}
            >
              <span className="nav-btn-inner">
                <FlaskConical size={15} /> Evaluation Lab
              </span>
            </button>
            <button
              className={`nav-btn ${tab === "audit" ? "active" : ""}`}
              onClick={() => setTab("audit")}
            >
              <span className="nav-btn-inner">
                <ShieldCheck size={15} /> Audit Logs
              </span>
            </button>
          </nav>
        </div>

        <div className="sidebar-footer">
          <div className={`pill ${sseConnected ? "ok" : "warn"}`}>
            <span className="live-dot" style={{ background: sseConnected ? "var(--green)" : "var(--amber)" }} />
            {sseConnected ? "SSE Stream Active" : "Stream Reconnecting"}
          </div>
          {corpusDocCount !== null && (
            <div className="pill mono">{corpusDocCount} intel docs indexed</div>
          )}
        </div>
      </aside>

      <div className="soc-main">
        <header className="topbar">
          <div>
            <div style={{ fontWeight: 600, fontSize: "1.02rem" }}>{TAB_TITLES[tab]}</div>
          </div>

          <div className="status-row">
            {health &&
              Object.entries(health.checks).map(([dep, status]) => (
                <span key={dep} className={`pill ${status === "ok" ? "ok" : "err"}`}>
                  {dep}: {status === "ok" ? "ready" : "offline"}
                </span>
              ))}

            {user ? (
              <button className="btn" onClick={logout}>
                <LogOut size={14} /> {user.username} ({user.role})
              </button>
            ) : (
              <button className="btn" onClick={() => setShowAuth(true)}>
                <LogIn size={14} /> Sign In
              </button>
            )}
          </div>
        </header>

        <main className="page-content">
          {tab === "investigate" && (
            <InvestigateView
              initialQuery={pendingQuery}
              corpusDocCount={corpusDocCount}
              onCorpusBootstrapped={refreshCounts}
            />
          )}
          {tab === "posture" && <ThreatIntelView onInvestigateQuery={jumpToInvestigate} />}
          {tab === "alerts" && (
            <WatchlistView
              onAlertsChanged={refreshCounts}
              onInvestigateAlert={jumpToInvestigate}
            />
          )}
          {tab === "exposure" && <ExposureView onInvestigateCve={jumpToInvestigate} />}
          {tab === "sources" && <SourcesView />}
          {tab === "evaluation" && <EvaluationView />}
          {tab === "audit" && <AuditView user={user} />}
        </main>
      </div>

      {toast && (
        <div className="toast-alert">
          <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 6 }}>
            <strong style={{ color: "#fcd34d" }}>New Threat Alert: {toast.title}</strong>
            <button className="btn" style={{ padding: "2px 7px" }} onClick={() => setToast(null)}>
              ×
            </button>
          </div>
          <div className="muted" style={{ fontSize: "0.82rem", marginBottom: 8 }}>
            {toast.summary}
          </div>
          <button
            className="btn primary"
            style={{ padding: "5px 10px", fontSize: "0.8rem" }}
            onClick={() => {
              setToast(null);
              setTab("alerts");
            }}
          >
            View Live Alerts
          </button>
        </div>
      )}

      {showAuth && <AuthModal onClose={() => setShowAuth(false)} onAuthenticated={setUser} />}
    </div>
  );
}
