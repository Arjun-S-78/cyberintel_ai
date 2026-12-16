import { useEffect, useState } from "react";
import { Activity, Database, FlaskConical, LogIn, LogOut, Search, Shield, ShieldCheck } from "lucide-react";
import { api, getStoredToken, HealthReady, setStoredToken, UserProfile } from "./api/client";
import { AuditView, AuthModal } from "./components/AuthAuditPanel";
import { EvaluationView } from "./components/EvaluationView";
import { InvestigateView } from "./components/InvestigateView";
import { SourcesView } from "./components/SourcesView";
import { ThreatIntelView } from "./components/ThreatIntelView";

type TabKey = "investigate" | "posture" | "sources" | "evaluation" | "audit";

export default function App() {
  const [tab, setTab] = useState<TabKey>("investigate");
  const [pendingQuery, setPendingQuery] = useState<string | undefined>(undefined);
  const [health, setHealth] = useState<HealthReady | null>(null);
  const [user, setUser] = useState<UserProfile | null>(null);
  const [showAuth, setShowAuth] = useState(false);

  useEffect(() => {
    api.healthReady().then(setHealth).catch(() => undefined);
    if (getStoredToken()) {
      api.me().then(setUser).catch(() => setStoredToken(null));
    }
  }, []);

  const logout = () => {
    setStoredToken(null);
    setUser(null);
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <Shield size={22} color="var(--accent)" />
          <span>CyberIntel AI</span>
        </div>

        <nav className="nav-tabs">
          <button
            className={`nav-btn ${tab === "investigate" ? "active" : ""}`}
            onClick={() => setTab("investigate")}
          >
            <Search size={15} /> Investigate
          </button>
          <button
            className={`nav-btn ${tab === "posture" ? "active" : ""}`}
            onClick={() => setTab("posture")}
          >
            <Activity size={15} /> Threat Posture
          </button>
          <button
            className={`nav-btn ${tab === "sources" ? "active" : ""}`}
            onClick={() => setTab("sources")}
          >
            <Database size={15} /> Sources &amp; Ingestion
          </button>
          <button
            className={`nav-btn ${tab === "evaluation" ? "active" : ""}`}
            onClick={() => setTab("evaluation")}
          >
            <FlaskConical size={15} /> Evaluation Lab
          </button>
          <button
            className={`nav-btn ${tab === "audit" ? "active" : ""}`}
            onClick={() => setTab("audit")}
          >
            <ShieldCheck size={15} /> Audit Logs
          </button>
        </nav>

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

      <main>
        {tab === "investigate" && <InvestigateView initialQuery={pendingQuery} />}
        {tab === "posture" && (
          <ThreatIntelView
            onInvestigateQuery={(q) => {
              setPendingQuery(q);
              setTab("investigate");
            }}
          />
        )}
        {tab === "sources" && <SourcesView />}
        {tab === "evaluation" && <EvaluationView />}
        {tab === "audit" && <AuditView user={user} />}
      </main>

      {showAuth && <AuthModal onClose={() => setShowAuth(false)} onAuthenticated={setUser} />}
    </div>
  );
}
