# CyberIntel AI

[![CyberIntel AI CI](https://github.com/Arjun-S-78/cyberintel_ai/actions/workflows/ci.yml/badge.svg)](https://github.com/Arjun-S-78/cyberintel_ai/actions/workflows/ci.yml)

**Real-Time Threat Intelligence, Cross-Source Attack-Path Correlation, Passive SBOM Exposure & Hybrid RAG Evaluation Platform**

CyberIntel AI ingests authoritative public threat feeds (**NVD CVE API v2.0**, **CISA KEV**, and **MITRE ATT&CK Enterprise STIX 2.1**), monitors tech-stack watchlists via **Server-Sent Events (SSE)**, passively analyzes dependency manifests (`requirements.txt`, `package.json`, CycloneDX SBOMs), maps CVEs to ATT&CK techniques in an interactive **Threat Knowledge Graph**, streams **4-stage Hybrid RAG** answers with automated citation verification, and benchmarks retrieval stages inside an **Evaluation Lab**.

> **Defensive Security Only:** Strictly focused on threat-intelligence research, passive dependency matching, vulnerability triage, and RAG evaluation. Contains zero scanning or exploitation features.

---

## System Architecture

```mermaid
flowchart LR
    Sources["NVD CVE / CISA KEV / MITRE ATT&CK"] --> Ingest["Idempotent Ingestion\n(SHA-256 + Version History)"]
    Ingest --> PG["PostgreSQL (Source of Truth)\ndocuments, document_versions, chunks"]
    PG --> Watch["Real-Time Watchlist Engine"]
    Watch --> SSE["Live SSE Alert Stream\n(/api/realtime/stream)"]
    PG --> Chunker["Offset-Preserving Chunker"]
    Chunker --> BM25["Okapi BM25 Index"]
    Chunker --> Qdrant["Qdrant Vector Store\n(chunks.id Sync)"]
    Query["Analyst Query + Filters"] --> Hybrid["Streaming Hybrid RRF\n(/api/investigate/stream)"]
    BM25 --> Hybrid
    Qdrant --> Hybrid
    Hybrid --> Rerank["Cross-Encoder Reranker"]
    Rerank --> Gen["Token Stream + Evidence Verifier\n(Faithfulness & Coverage)"]
    PG --> Correlator["Risk Correlator + Attack-Path Graph"]
    PG --> SBOM["Passive SBOM Exposure Analyzer"]
    PG --> EvalLab["Evaluation Lab\n(P@K, R@K, MRR, nDCG@K, p50/p95)"]
```

---

## Core Capabilities

| Module | Purpose |
|---|---|
| **Real-Time Watchlists & SSE** (`app/realtime`) | Continuous keyword/risk watchlists (`apache`, `fortinet`, `citrix`, etc.), deduplicated `threat_alerts`, and live SSE broadcast (`/api/realtime/stream`). |
| **Streaming Hybrid RAG** (`app/bm25`, `app/embeddings`, `app/vector_store`, `app/hybrid`, `app/reranker`) | Live stage-by-stage SSE streaming (`BM25` → `Vector` → `RRF` → `Cross-Encoder` → `Evidence Verifier`) with per-stage latency telemetry. |
| **Passive SBOM Exposure** (`app/exposure`) | Parses `requirements.txt`, `package.json`, and CycloneDX SBOM JSON to match dependencies against NVD CVEs, CISA KEV exploits, and ATT&CK mitigations. |
| **Threat Posture & Attack-Path Graph** (`app/intelligence`) | Cross-framework correlation (NVD + CISA KEV + CWE-to-ATT&CK) with 0–100 risk scores (`P0-CRITICAL`–`P3-LOW`) and interactive SVG graph (`/api/intelligence/graph`). |
| **Evidence & Incident Briefs** (`app/generation`, `app/evidence`) | OpenAI-compatible LLM or grounded extractive synthesis with `[n]` citation verification (`faithfulness`, `citation_coverage`) and `.md` brief export. |
| **Evaluation Lab** (`app/evaluation`) | Seedable gold sets referenced by `(source, external_id)`, query spot-checking, 4-system benchmarks, and JSON report export. |
| **Auth & Audit** (`app/auth`) | `scrypt` password hashing, HS256 JWT tokens, `admin`/`analyst` RBAC, and persistent security `audit_logs`. |

---

## Measured Evaluation Lab Benchmark

Measured on the seeded 12-document corpus (`seed=42`, `top_k=5`, 12 queries, `local_hash` embeddings + `heuristic` cross-encoder):

| System | nDCG@5 | MRR | Recall@5 | Precision@5 | Faithfulness | Coverage | p50 (ms) | p95 (ms) |
|---|---|---|---|---|---|---|---|---|
| `bm25` | 0.9825 | 1.0000 | 1.0000 | 0.3333 | 0.9805 | 1.0000 | 0.14 | 0.20 |
| `vector` | 0.9963 | 1.0000 | 1.0000 | 0.3333 | 0.9803 | 1.0000 | 1.92 | 2.93 |
| `hybrid` | 0.9805 | 1.0000 | 1.0000 | 0.3333 | 0.9797 | 1.0000 | 2.17 | 3.20 |
| `hybrid_rerank` | 0.9963 | 1.0000 | 1.0000 | 0.3333 | 0.9813 | 1.0000 | 5.02 | 6.50 |

---

## Quick Start (Docker Compose)
```bash
cp .env.example .env        # set POSTGRES_PASSWORD and JWT_SECRET
docker compose up --build   # runs Alembic migrations, serves API on :8000 and UI on :3000
curl http://localhost:8000/api/health/ready
```
- **Web App UI:** http://localhost:3000
- **Swagger API Docs:** http://localhost:8000/docs

## Local Development (Without Docker)
### Backend
```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:DATABASE_URL="sqlite:///../data/cyberintel_local.db"
$env:QDRANT_URL="local://../data/qdrant_local"
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```

### Frontend
```powershell
cd frontend
npm install
npm run dev
```

## Tests & CI
GitHub Actions CI runs backend `pytest` (including PostgreSQL + Alembic migration checks) and frontend `tsc -b && vite build` on every push to `main` via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
# Optional: run full PostgreSQL + Alembic migration integration tests
$env:TEST_DATABASE_URL="postgresql+psycopg://USER:PASS@localhost:5432/cyberintel_test"
.\.venv\Scripts\pytest.exe -v
```

See [`docs/decisions.md`](docs/decisions.md) for Architecture Decision Records (ADRs).
