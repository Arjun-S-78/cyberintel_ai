import { useEffect, useState } from "react";
import { Cpu, Database, RefreshCw, Sparkles } from "lucide-react";
import {
  api,
  DocumentDetail,
  DocumentSummary,
  IngestionRun,
  ProcessingStatus,
  SourceName,
} from "../api/client";

export function SourcesView() {
  const [runs, setRuns] = useState<IngestionRun[]>([]);
  const [docs, setDocs] = useState<DocumentSummary[]>([]);
  const [docTotal, setDocTotal] = useState(0);
  const [procStatus, setProcStatus] = useState<ProcessingStatus | null>(null);
  const [selectedDoc, setSelectedDoc] = useState<DocumentDetail | null>(null);

  const [sourceFilter, setSourceFilter] = useState<SourceName | "">("");
  const [searchText, setSearchText] = useState("");
  const [nvdDays, setNvdDays] = useState("7");
  const [nvdMax, setNvdMax] = useState("50");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const loadAll = async () => {
    try {
      const [r, p, d] = await Promise.all([
        api.listIngestionRuns(20),
        api.processingStatus(),
        api.listDocuments({
          source: sourceFilter || undefined,
          q: searchText.trim() || undefined,
          limit: 20,
        }),
      ]);
      setRuns(r);
      setProcStatus(p);
      setDocs(d.items);
      setDocTotal(d.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load sources");
    }
  };

  useEffect(() => {
    loadAll();
  }, [sourceFilter]);

  const handleIngest = async (source: SourceName) => {
    setBusy(`ingest-${source}`);
    setError(null);
    setMessage(null);
    try {
      const run = await api.triggerIngestion({
        source,
        since_days: source === "nvd" && nvdDays ? Number(nvdDays) : undefined,
        max_records: nvdMax ? Number(nvdMax) : undefined,
      });
      setMessage(
        `${source.toUpperCase()} ingestion ${run.status}: +${run.inserted} inserted, ${run.updated} updated, ${run.unchanged} unchanged.`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Ingestion failed");
    } finally {
      setBusy(null);
    }
  };

  const handleProcess = async () => {
    setBusy("process");
    setError(null);
    setMessage(null);
    try {
      const res = await api.runProcessing({ index_vectors: true });
      setMessage(
        `Processed ${res.documents_scanned} docs (${res.chunks_created} new chunks), indexed ${res.chunks_indexed} vectors (${res.embedder_provider ?? "none"}).`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Processing failed");
    } finally {
      setBusy(null);
    }
  };

  const handleLoadSample = async () => {
    setBusy("sample");
    setError(null);
    setMessage(null);
    try {
      const res = await api.loadSampleCorpus();
      setMessage(
        `Loaded sample corpus: ${res.documents_scanned} docs, ${res.chunks_created} chunks created, ${res.chunks_indexed} vectors indexed.`,
      );
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load sample corpus");
    } finally {
      setBusy(null);
    }
  };

  const openDocument = async (source: SourceName, externalId: string) => {
    try {
      setSelectedDoc(await api.getDocument(source, externalId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load document");
    }
  };

  return (
    <div>
      {error && <div className="error-banner">{error}</div>}
      {message && (
        <div className="card" style={{ borderColor: "rgba(34, 197, 94, 0.45)", padding: "12px 16px" }}>
          {message}
        </div>
      )}

      {procStatus && (
        <div className="grid-4" style={{ marginBottom: 18 }}>
          <div className="stat-box">
            <div className="stat-label">Documents</div>
            <div className="stat-value">{procStatus.total_documents}</div>
          </div>
          <div className="stat-box">
            <div className="stat-label">Total Chunks</div>
            <div className="stat-value">{procStatus.total_chunks}</div>
          </div>
          <div className="stat-box">
            <div className="stat-label">Embedded in Qdrant</div>
            <div className="stat-value">{procStatus.embedded_chunks}</div>
          </div>
          <div className="stat-box">
            <div className="stat-label">Pending Embedding</div>
            <div className="stat-value">{procStatus.unembedded_chunks}</div>
          </div>
        </div>
      )}

      <div className="card">
        <h2 className="card-title">
          <Database size={18} /> Ingestion & Index Pipeline
        </h2>
        <div className="row-gap">
          <button className="btn primary" onClick={() => handleIngest("kev")} disabled={busy !== null}>
            {busy === "ingest-kev" ? "Ingesting KEV..." : "Ingest CISA KEV"}
          </button>
          <button className="btn primary" onClick={() => handleIngest("attack")} disabled={busy !== null}>
            {busy === "ingest-attack" ? "Ingesting ATT&CK..." : "Ingest MITRE ATT&CK"}
          </button>
          <button className="btn primary" onClick={() => handleIngest("nvd")} disabled={busy !== null}>
            {busy === "ingest-nvd" ? "Ingesting NVD..." : "Ingest NVD CVEs"}
          </button>
          <input
            className="input"
            type="number"
            min={1}
            max={120}
            style={{ width: 95 }}
            value={nvdDays}
            onChange={(e) => setNvdDays(e.target.value)}
            title="NVD since days"
            placeholder="Days"
          />
          <input
            className="input"
            type="number"
            min={1}
            style={{ width: 105 }}
            value={nvdMax}
            onChange={(e) => setNvdMax(e.target.value)}
            title="Max records"
            placeholder="Max"
          />
          <button className="btn" onClick={handleLoadSample} disabled={busy !== null}>
            <Sparkles size={15} />
            {busy === "sample" ? "Loading Sample..." : "Load Sample Corpus"}
          </button>
          <button className="btn" onClick={handleProcess} disabled={busy !== null}>
            <Cpu size={15} />
            {busy === "process" ? "Chunking & Indexing..." : "Chunk & Index Vectors"}
          </button>
          <button className="btn" onClick={loadAll} disabled={busy !== null}>
            <RefreshCw size={15} /> Refresh
          </button>
        </div>
      </div>

      <div className="card">
        <h3 className="card-title">Ingestion Runs</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Source</th>
                <th>Status</th>
                <th>Version</th>
                <th>Seen</th>
                <th>Inserted</th>
                <th>Updated</th>
                <th>Unchanged</th>
                <th>Failed</th>
                <th>Started</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((run) => (
                <tr key={run.id}>
                  <td>
                    <span className={`pill ${run.source}`}>{run.source.toUpperCase()}</span>
                  </td>
                  <td>
                    <span className={`pill ${run.status === "succeeded" ? "ok" : run.status === "failed" ? "err" : ""}`}>
                      {run.status}
                    </span>
                  </td>
                  <td className="mono">{run.source_version ?? "-"}</td>
                  <td>{run.records_seen}</td>
                  <td>{run.inserted}</td>
                  <td>{run.updated}</td>
                  <td>{run.unchanged}</td>
                  <td>{run.failed}</td>
                  <td className="muted">{new Date(run.started_at).toLocaleString()}</td>
                </tr>
              ))}
              {runs.length === 0 && (
                <tr>
                  <td colSpan={9} className="muted">
                    No ingestion runs yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 12 }}>
          <h3 className="card-title" style={{ margin: 0 }}>
            Corpus Documents ({docTotal})
          </h3>
          <div className="row-gap">
            <select
              className="select"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value as SourceName | "")}
            >
              <option value="">All Sources</option>
              <option value="nvd">NVD</option>
              <option value="kev">KEV</option>
              <option value="attack">ATT&amp;CK</option>
            </select>
            <input
              className="input"
              placeholder="Search ID or title..."
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
            />
            <button className="btn" onClick={loadAll}>
              Filter
            </button>
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Source</th>
                <th>External ID</th>
                <th>Title</th>
                <th>Version</th>
                <th>Ingested</th>
              </tr>
            </thead>
            <tbody>
              {docs.map((doc) => (
                <tr
                  key={doc.id}
                  style={{ cursor: "pointer" }}
                  onClick={() => openDocument(doc.source, doc.external_id)}
                >
                  <td>
                    <span className={`pill ${doc.source}`}>{doc.source.toUpperCase()}</span>
                  </td>
                  <td className="mono">{doc.external_id}</td>
                  <td>{doc.title}</td>
                  <td className="mono">v{doc.version}</td>
                  <td className="muted">{new Date(doc.last_ingested_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {selectedDoc && (
        <div className="card">
          <div className="row-gap" style={{ justifyContent: "space-between", marginBottom: 10 }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              {selectedDoc.source.toUpperCase()} / {selectedDoc.external_id} (v{selectedDoc.version})
            </h3>
            <button className="btn" onClick={() => setSelectedDoc(null)}>
              Close
            </button>
          </div>
          <pre style={{ whiteSpace: "pre-wrap", fontSize: "0.83rem" }}>{selectedDoc.text}</pre>
          {selectedDoc.versions.length > 0 && (
            <>
              <h4>Previous Versions ({selectedDoc.versions.length})</h4>
              {selectedDoc.versions.map((v) => (
                <div key={v.id} className="chunk-card">
                  <div className="mono">
                    v{v.version} — superseded {new Date(v.superseded_at).toLocaleString()}
                  </div>
                  <div className="muted" style={{ fontSize: "0.82rem" }}>
                    {v.title}
                  </div>
                </div>
              ))}
            </>
          )}
        </div>
      )}
    </div>
  );
}
