import { useState } from "react";
import { FileCode2, Search, ShieldAlert, Upload } from "lucide-react";
import { api, ExposureReport } from "../api/client";

const SAMPLE_MANIFEST = `# Sample enterprise manifest (requirements.txt)
log4j-core==2.14.1
moveit-transfer==2022.1.0
fortios-client==7.4.2
fastapi==0.115.6
pydantic==2.10.4`;

export function ExposureView({
  onInvestigateCve,
}: {
  onInvestigateCve: (query: string) => void;
}) {
  const [filename, setFilename] = useState("requirements.txt");
  const [content, setContent] = useState(SAMPLE_MANIFEST);
  const [report, setReport] = useState<ExposureReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    setContent(await file.text());
  };

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!content.trim()) return;
    setBusy(true);
    setError(null);
    try {
      setReport(await api.analyzeExposure({ filename, content }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Exposure analysis failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      {error && <div className="error-banner">{error}</div>}

      <div className="card">
        <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 10 }}>
          <h2 className="card-title" style={{ margin: 0 }}>
            <FileCode2 size={18} color="var(--accent)" /> Passive SBOM &amp; Dependency Exposure Analyzer
          </h2>
          <label className="btn" style={{ cursor: "pointer" }}>
            <Upload size={14} /> Upload Manifest
            <input
              type="file"
              accept=".txt,.json,.sbom"
              style={{ display: "none" }}
              onChange={handleFileUpload}
            />
          </label>
        </div>

        <p className="muted" style={{ marginTop: 0, fontSize: "0.86rem" }}>
          Paste or upload <code>requirements.txt</code>, <code>package.json</code>, or CycloneDX SBOM JSON to passively
          match dependencies against ingested NVD CVEs, CISA KEV active exploits, and MITRE ATT&amp;CK mitigations.
        </p>

        <form onSubmit={handleAnalyze}>
          <div className="row-gap" style={{ marginBottom: 10 }}>
            <input
              className="input mono"
              value={filename}
              onChange={(e) => setFilename(e.target.value)}
              style={{ width: 220 }}
            />
            <button
              type="button"
              className="btn"
              onClick={() => {
                setFilename("requirements.txt");
                setContent(SAMPLE_MANIFEST);
              }}
            >
              Load Sample Manifest
            </button>
            <button type="submit" className="btn primary" disabled={busy || !content.trim()}>
              {busy ? "Analyzing..." : "Analyze Exposure"}
            </button>
          </div>
          <textarea
            className="textarea mono"
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="Paste requirements.txt, package.json, or CycloneDX JSON..."
          />
        </form>
      </div>

      {report && (
        <>
          <div className="grid-4" style={{ marginBottom: 18 }}>
            <div className="stat-box">
              <div className="stat-label">Format Detected</div>
              <div className="stat-value mono" style={{ fontSize: "1.15rem" }}>
                {report.format_detected}
              </div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Packages Parsed</div>
              <div className="stat-value">{report.packages_parsed}</div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Exposed Packages</div>
              <div className="stat-value" style={{ color: report.matched_packages.length > 0 ? "var(--red)" : "var(--green)" }}>
                {report.matched_packages.length}
              </div>
            </div>
            <div className="stat-box">
              <div className="stat-label">Peak Exposure Risk</div>
              <div className="stat-value">{report.overall_exposure_score}/100</div>
            </div>
          </div>

          <div className="card">
            <h3 className="card-title">
              <ShieldAlert size={17} color="var(--amber)" /> Matched Threat Findings ({report.findings.length})
            </h3>
            {report.findings.length === 0 ? (
              <p className="muted">
                No matches found in the currently ingested corpus. Make sure you loaded the Sample Corpus or ingested NVD/KEV feeds in Sources.
              </p>
            ) : (
              report.findings.map((f) => (
                <div key={`${f.package}-${f.cve_id}`} className="chunk-card">
                  <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                    <div className="row-gap">
                      <strong className="mono">
                        {f.package}
                        {f.detected_version ? `==${f.detected_version}` : ""}
                      </strong>
                      <span className="pill nvd mono">{f.cve_id}</span>
                      <span className={`pill mono ${f.priority_tier.startsWith("P0") ? "err" : "warn"}`}>
                        {f.risk_score}/100 ({f.priority_tier})
                      </span>
                      {f.in_kev && <span className="pill kev">CISA KEV</span>}
                    </div>
                    <button
                      className="btn primary"
                      style={{ padding: "5px 10px", fontSize: "0.8rem" }}
                      onClick={() => onInvestigateCve(`Remediation and attack path for ${f.cve_id} affecting ${f.package}`)}
                    >
                      <Search size={12} /> Investigate
                    </button>
                  </div>
                  <div style={{ fontSize: "0.88rem", marginBottom: 4 }}>{f.title}</div>
                  {f.required_action && (
                    <div className="muted" style={{ fontSize: "0.82rem" }}>
                      <strong>Action:</strong> {f.required_action} {f.due_date ? `(Due: ${f.due_date})` : ""}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </>
      )}
    </div>
  );
}
