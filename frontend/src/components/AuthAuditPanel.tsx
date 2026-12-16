import { useEffect, useState } from "react";
import { Lock, ShieldCheck } from "lucide-react";
import { api, AuditLogEntry, setStoredToken, UserProfile } from "../api/client";

export function AuthModal({
  onClose,
  onAuthenticated,
}: {
  onClose: () => void;
  onAuthenticated: (user: UserProfile) => void;
}) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (mode === "register") {
        await api.register({ username, password });
      }
      const res = await api.login({ username, password });
      setStoredToken(res.access_token);
      onAuthenticated(res.user);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <h3 className="card-title">
          <Lock size={17} /> {mode === "login" ? "Sign In" : "Create Account"}
        </h3>
        {error && <div className="error-banner">{error}</div>}
        <form onSubmit={submit} style={{ display: "grid", gap: 12 }}>
          <input
            className="input"
            placeholder="Username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
          />
          <input
            className="input"
            type="password"
            placeholder="Password (min 8 chars)"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
          <div className="row-gap" style={{ justifyContent: "space-between" }}>
            <button
              type="button"
              className="btn"
              onClick={() => setMode(mode === "login" ? "register" : "login")}
            >
              {mode === "login" ? "Need an account?" : "Back to Sign In"}
            </button>
            <div className="row-gap">
              <button type="button" className="btn" onClick={onClose}>
                Cancel
              </button>
              <button type="submit" className="btn primary" disabled={busy}>
                {busy ? "Working..." : mode === "login" ? "Login" : "Register & Login"}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}

export function AuditView({ user }: { user: UserProfile | null }) {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .listAuditLogs()
      .then(setLogs)
      .catch((err) => setError(err instanceof Error ? err.message : "Admin sign-in required to view audit logs"));
  }, [user]);

  return (
    <div className="card">
      <h2 className="card-title">
        <ShieldCheck size={18} /> Security Audit Log (Admin Only)
      </h2>
      {error ? (
        <div className="error-banner">{error}</div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Action</th>
                <th>User</th>
                <th>IP</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((entry) => (
                <tr key={entry.id}>
                  <td className="muted">{new Date(entry.created_at).toLocaleString()}</td>
                  <td className="mono">{entry.action}</td>
                  <td className="mono">{entry.username ?? "anonymous"}</td>
                  <td className="mono">{entry.ip_address ?? "-"}</td>
                  <td className="mono" style={{ fontSize: "0.78rem" }}>
                    {JSON.stringify(entry.details)}
                  </td>
                </tr>
              ))}
              {logs.length === 0 && (
                <tr>
                  <td colSpan={5} className="muted">
                    No audit entries recorded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
