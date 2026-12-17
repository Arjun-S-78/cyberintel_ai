export type SourceName = "nvd" | "kev" | "attack";
export type RetrievalSystem = "bm25" | "vector" | "hybrid" | "hybrid_rerank";

export interface HealthReady {
  status: "ok" | "degraded";
  checks: Record<string, string>;
}

export interface Citation {
  index: number;
  chunk_id: string;
  document_id: string;
  source: string;
  external_id: string;
  title: string;
  url: string | null;
  quote: string;
  score: number;
}

export interface RetrievedChunk {
  chunk_id: string;
  document_id: string;
  source: string;
  external_id: string;
  title: string;
  text: string;
  url: string | null;
  chunk_index: number;
  score: number;
  stage_scores: Record<string, number>;
  metadata: Record<string, unknown>;
}

export interface EvidenceReport {
  citation_coverage: number;
  faithfulness: number;
  valid_citation_indices: number[];
  invalid_citation_indices: number[];
  unsupported_claims: string[];
}

export interface InvestigateResponse {
  investigation_id: string;
  query: string;
  system: RetrievalSystem;
  answer_markdown: string;
  model_used: string;
  generation_mode: string;
  citations: Citation[];
  evidence: EvidenceReport;
  retrieved_chunks: RetrievedChunk[];
  stage_latency_ms: Record<string, number>;
}

export interface InvestigationHistory {
  id: string;
  query: string;
  filters: Record<string, unknown>;
  result: Record<string, unknown>;
  stage_latency_ms: Record<string, number>;
  created_at: string;
}

export interface IngestionRun {
  id: string;
  source: SourceName;
  status: string;
  source_url: string | null;
  source_version: string | null;
  started_at: string;
  finished_at: string | null;
  records_seen: number;
  inserted: number;
  updated: number;
  unchanged: number;
  failed: number;
  error: string | null;
}

export interface DocumentSummary {
  id: string;
  external_id: string;
  source: SourceName;
  title: string;
  publication_date: string | null;
  url: string | null;
  metadata: Record<string, unknown>;
  version: number;
  source_last_modified: string | null;
  first_ingested_at: string;
  last_ingested_at: string;
}

export interface DocumentDetail extends DocumentSummary {
  text: string;
  content_hash: string;
  last_ingestion_run_id: string | null;
  versions: Array<{
    id: string;
    version: number;
    title: string;
    text: string;
    metadata: Record<string, unknown>;
    content_hash: string;
    superseded_at: string;
  }>;
}

export interface ProcessingStatus {
  total_documents: number;
  total_chunks: number;
  embedded_chunks: number;
  unembedded_chunks: number;
}

export interface ProcessResponse {
  documents_scanned: number;
  documents_rechunked: number;
  documents_unchanged: number;
  chunks_created: number;
  chunks_indexed: number;
  embedder_provider: string | null;
}

export interface GoldSetSummary {
  id: string;
  name: string;
  build_method: string;
  seed: number;
  spot_checked: boolean;
  created_at: string;
}

export interface GoldQuery {
  id: string;
  query: string;
  query_type: string;
  spot_check_status: "unchecked" | "verified" | "flagged";
  relevant: Array<{
    id: string;
    source: string;
    external_id: string;
    grade: number;
  }>;
}

export interface GoldSetDetail extends GoldSetSummary {
  queries: GoldQuery[];
}

export interface EvalSystemResult {
  id: string;
  system: RetrievalSystem;
  metrics: Record<string, number>;
  latency_p50_ms: number | null;
  latency_p95_ms: number | null;
  per_query: Array<{
    query_id: string;
    query: string;
    query_type: string;
    precision_at_k: number;
    recall_at_k: number;
    mrr: number;
    ndcg_at_k: number;
    latency_ms: number;
    retrieved: string[];
    faithfulness?: number;
    citation_coverage?: number;
  }>;
}

export interface EvalRun {
  id: string;
  gold_set_id: string;
  seed: number;
  config: Record<string, unknown>;
  status: string;
  started_at: string;
  finished_at: string | null;
  system_results: EvalSystemResult[];
}

export interface UserProfile {
  id: string;
  username: string;
  role: "analyst" | "admin";
  is_active: boolean;
  created_at: string;
}

export interface AuditLogEntry {
  id: number;
  user_id: string | null;
  username: string | null;
  action: string;
  details: Record<string, unknown>;
  ip_address: string | null;
  created_at: string;
}

export interface CorrelatedVuln {
  cve_id: string;
  title: string;
  risk_score: number;
  priority_tier: string;
  cvss_score: number | null;
  cvss_severity: string | null;
  in_kev: boolean;
  ransomware_use: string | null;
  due_date: string | null;
  required_action: string | null;
  cwes: string[];
  products: string[];
  mapped_attack: Array<{
    external_id: string;
    name: string;
    entity_type: string;
    tactics: string;
    url: string;
  }>;
  score_breakdown: Record<string, number>;
  nvd_url: string | null;
  kev_url: string | null;
}

export interface IntelligenceOverview {
  total_documents: number;
  total_unique_cves: number;
  kev_exploited_cves: number;
  ransomware_linked_cves: number;
  source_counts: Record<string, number>;
  severity_counts: Record<string, number>;
  priority_tier_counts: Record<string, number>;
  top_cwes: Array<{ cwe: string; count: number }>;
  attack_tactics: Array<{ tactic: string; count: number }>;
  prioritized_vulnerabilities: CorrelatedVuln[];
}

export interface ThreatGraphNode {
  id: string;
  kind: "cve" | "cwe" | "product" | "attack" | "mitigation";
  label: string;
  risk_score?: number;
  priority_tier?: string;
  in_kev?: boolean;
  title?: string;
  tactics?: string;
}

export interface ThreatGraphEdge {
  source: string;
  target: string;
  relation: string;
}

export interface ThreatGraphData {
  nodes: ThreatGraphNode[];
  edges: ThreatGraphEdge[];
}

export interface WatchlistRule {
  id: string;
  name: string;
  keyword: string;
  min_risk_score: number;
  kev_only: boolean;
  is_active: boolean;
  created_at: string;
}

export interface ThreatAlert {
  id: string;
  rule_id: string;
  source: SourceName;
  external_id: string;
  title: string;
  risk_score: number;
  priority_tier: string;
  summary: string;
  is_read: boolean;
  created_at: string;
}

export interface ExposureFinding {
  package: string;
  detected_version: string | null;
  cve_id: string;
  title: string;
  risk_score: number;
  priority_tier: string;
  cvss_score: number | null;
  in_kev: boolean;
  ransomware_use: string | null;
  due_date: string | null;
  required_action: string | null;
  mapped_attack: Array<{
    external_id: string;
    name: string;
    entity_type: string;
    tactics: string;
    url: string;
  }>;
  nvd_url: string | null;
}

export interface ExposureReport {
  format_detected: string;
  packages_parsed: number;
  matched_packages: string[];
  unmatched_packages: string[];
  overall_exposure_score: number;
  findings: ExposureFinding[];
}

const TOKEN_KEY = "cyberintel_token";

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  const token = getStoredToken();
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const res = await fetch(path, { ...init, headers });
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const errBody = (await res.json()) as { detail?: string };
      if (errBody.detail) message = errBody.detail;
    } catch {
      // ignore non-json body
    }
    throw new Error(message);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export async function investigateStream(
  body: {
    query: string;
    system: RetrievalSystem;
    top_k: number;
    sources?: SourceName[];
    kev_only?: boolean;
    min_cvss?: number;
  },
  callbacks: {
    onStage: (evt: { stage: string; latency_ms: number; hits?: number; faithfulness?: number; coverage?: number }) => void;
    onToken: (text: string) => void;
    onComplete: (res: InvestigateResponse) => void;
    onError: (message: string) => void;
  },
): Promise<void> {
  const headers = new Headers({ "Content-Type": "application/json" });
  const token = getStoredToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);

  const res = await fetch("/api/investigate/stream", {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  if (!res.ok || !res.body) {
    throw new Error(`HTTP ${res.status}`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const frames = buffer.split("\n\n");
    buffer = frames.pop() ?? "";

    for (const frame of frames) {
      let eventName = "message";
      const dataLines: string[] = [];
      for (const line of frame.split("\n")) {
        if (line.startsWith("event:")) eventName = line.slice(6).trim();
        if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
      }
      if (dataLines.length === 0) continue;
      const parsed = JSON.parse(dataLines.join("\n"));
      if (eventName === "stage") callbacks.onStage(parsed);
      else if (eventName === "token") callbacks.onToken(String(parsed.text ?? ""));
      else if (eventName === "complete") callbacks.onComplete(parsed as InvestigateResponse);
      else if (eventName === "error") callbacks.onError(String(parsed.detail ?? "Stream error"));
    }
  }
}

export const api = {
  healthReady: () => request<HealthReady>("/api/health/ready"),

  investigate: (body: {
    query: string;
    system: RetrievalSystem;
    top_k: number;
    sources?: SourceName[];
    kev_only?: boolean;
    min_cvss?: number;
  }) => request<InvestigateResponse>("/api/investigate", { method: "POST", body: JSON.stringify(body) }),

  listInvestigations: (limit = 15) => request<InvestigationHistory[]>(`/api/investigations?limit=${limit}`),

  triggerIngestion: (body: {
    source: SourceName;
    since_days?: number;
    max_records?: number;
    cve_id?: string;
    background?: boolean;
  }) => request<IngestionRun>("/api/ingestion/runs", { method: "POST", body: JSON.stringify(body) }),

  loadSampleCorpus: () =>
    request<{ runs: IngestionRun[]; documents_scanned: number; chunks_created: number; chunks_indexed: number }>(
      "/api/ingestion/sample",
      { method: "POST" },
    ),

  listIngestionRuns: (limit = 20) => request<IngestionRun[]>(`/api/ingestion/runs?limit=${limit}`),

  listDocuments: (params: { source?: SourceName; q?: string; limit?: number; offset?: number }) => {
    const qs = new URLSearchParams();
    if (params.source) qs.set("source", params.source);
    if (params.q) qs.set("q", params.q);
    qs.set("limit", String(params.limit ?? 20));
    qs.set("offset", String(params.offset ?? 0));
    return request<{ total: number; items: DocumentSummary[] }>(`/api/documents?${qs.toString()}`);
  },

  getDocument: (source: SourceName, externalId: string) =>
    request<DocumentDetail>(`/api/documents/${source}/${encodeURIComponent(externalId)}`),

  processingStatus: () => request<ProcessingStatus>("/api/processing/status"),
  runProcessing: (body: { source?: SourceName; force_rechunk?: boolean; index_vectors?: boolean; rebuild_vectors?: boolean }) =>
    request<ProcessResponse>("/api/processing/run", { method: "POST", body: JSON.stringify(body) }),

  listGoldSets: () => request<GoldSetSummary[]>("/api/eval/gold-sets"),
  getGoldSet: (id: string) => request<GoldSetDetail>(`/api/eval/gold-sets/${id}`),
  seedGoldSet: (body: { name: string; seed: number; max_queries: number }) =>
    request<GoldSetDetail>("/api/eval/gold-sets/seed", { method: "POST", body: JSON.stringify(body) }),
  spotCheckQuery: (queryId: string, spot_check_status: "unchecked" | "verified" | "flagged") =>
    request<GoldQuery>(`/api/eval/gold-queries/${queryId}`, {
      method: "PATCH",
      body: JSON.stringify({ spot_check_status }),
    }),

  listEvalRuns: () => request<EvalRun[]>("/api/eval/runs"),
  triggerEvalRun: (body: { gold_set_id: string; top_k: number; seed: number; evaluate_generation: boolean }) =>
    request<EvalRun>("/api/eval/runs", { method: "POST", body: JSON.stringify(body) }),

  register: (body: { username: string; password: string }) =>
    request<UserProfile>("/api/auth/register", { method: "POST", body: JSON.stringify(body) }),
  login: (body: { username: string; password: string }) =>
    request<{ access_token: string; token_type: string; user: UserProfile }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  me: () => request<UserProfile>("/api/auth/me"),
  listAuditLogs: () => request<AuditLogEntry[]>("/api/audit-logs?limit=50"),

  intelligenceOverview: (limit = 20) =>
    request<IntelligenceOverview>(`/api/intelligence/overview?limit=${limit}`),
  correlateCve: (cveId: string) =>
    request<CorrelatedVuln>(`/api/intelligence/correlate/${encodeURIComponent(cveId)}`),
  threatGraph: (cveId?: string, limit = 5) => {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (cveId) qs.set("cve_id", cveId);
    return request<ThreatGraphData>(`/api/intelligence/graph?${qs.toString()}`);
  },

  listWatchlists: () => request<WatchlistRule[]>("/api/realtime/watchlists"),
  createWatchlist: (body: { name: string; keyword: string; min_risk_score: number; kev_only: boolean }) =>
    request<WatchlistRule>("/api/realtime/watchlists", { method: "POST", body: JSON.stringify(body) }),
  deleteWatchlist: (id: string) =>
    request<void>(`/api/realtime/watchlists/${id}`, { method: "DELETE" }),
  listAlerts: (unreadOnly = false) =>
    request<ThreatAlert[]>(`/api/realtime/alerts?unread_only=${unreadOnly}`),
  markAlertRead: (id: string) =>
    request<ThreatAlert>(`/api/realtime/alerts/${id}/read`, { method: "PATCH" }),
  markAllAlertsRead: () =>
    request<{ marked_read: number }>("/api/realtime/alerts/read-all", { method: "POST" }),
  syncRealtimeNow: (body: { mode: "evaluate" | "sample" | "live"; source?: SourceName; max_records?: number }) =>
    request<{ mode: string; documents_updated: number; chunks_indexed: number; new_alerts: number }>(
      "/api/realtime/sync-now",
      { method: "POST", body: JSON.stringify(body) },
    ),

  analyzeExposure: (body: { filename: string; content: string }) =>
    request<ExposureReport>("/api/exposure/analyze", { method: "POST", body: JSON.stringify(body) }),
};
