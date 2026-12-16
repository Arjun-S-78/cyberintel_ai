# CyberIntel AI

**Evidence-Verified Threat Intelligence, Cross-Source Risk Correlation & Hybrid RAG Evaluation Platform**

CyberIntel AI ingests authoritative public threat feeds (**NVD CVE API v2.0**, **CISA KEV**, and **MITRE ATT&CK Enterprise STIX 2.1**), correlates vulnerabilities across frameworks into prioritized risk dossiers, answers analyst queries using **4-stage Hybrid RAG** (BM25 + Vector + RRF + Cross-Encoder Reranking) with automated citation verification, and benchmarks every retrieval stage inside an **Evaluation Lab**.

> **Defensive Security Only:** Strictly focused on threat-intelligence research, vulnerability triage, and RAG evaluation. Contains zero scanning or exploitation features.

---

## System Architecture

```mermaid
flowchart LR
    Sources["NVD CVE / CISA KEV / MITRE ATT&CK"] --> Ingest["Idempotent Ingestion\n(SHA-256 + Version History)"]
    Ingest --> PG["PostgreSQL (Source of Truth)\ndocuments, document_versions, chunks"]
    PG --> Chunker["Offset-Preserving Chunker"]
    Chunker --> BM25["Okapi BM25 Index"]
    Chunker --> Qdrant["Qdrant Vector Store\n(chunks.id Sync)"]
    Query["Analyst Query + Filters"] --> Hybrid["Hybrid RRF Fusion"]
    BM25 --> Hybrid
    Qdrant --> Hybrid
    Hybrid --> Rerank["Cross-Encoder Reranker"]
    Rerank --> Gen["Cited Synthesis + Evidence Verifier\n(Faithfulness & Coverage)"]
    PG --> Correlator["Cross-Source Risk Correlator\n(CVSS + KEV + Ransomware + ATT&CK)"]
    PG --> EvalLab["Evaluation Lab\n(P@K, R@K, MRR, nDCG@K, p50/p95)"]
```

---

## Core Capabilities

| Module | Purpose |
|---|---|
| **Ingestion** (`app/ingestion`) | Paginated NVD API v2.0, CISA KEV, and ATT&CK STIX 2.1 connectors with SHA-256 idempotency, savepoint error isolation, and `document_versions` history. |
| **Processing** (`app/processing`) | Character-offset-preserving chunking (`char_start`, `char_end`, `token_count`) and idempotent chunk resynchronization. |
| **Hybrid Retrieval** (`app/bm25`, `app/embeddings`, `app/vector_store`, `app/hybrid`, `app/reranker`) | Cybersecurity-ID-aware Okapi BM25 + dense vector search + weighted Reciprocal Rank Fusion + Cross-Encoder reranking with per-stage latency telemetry. |
| **Evidence & Generation** (`app/generation`, `app/evidence`) | OpenAI-compatible LLM or grounded extractive synthesis with automated `[n]` citation coverage and faithfulness scoring, plus `.md` Incident Brief export. |
| **Threat Posture & Risk Scoring** (`app/intelligence`) | Cross-framework correlation (NVD + CISA KEV + CWE-to-ATT&CK mapping) producing 0–100 composite risk scores (`P0-CRITICAL` to `P3-LOW`). |
| **Evaluation Lab** (`app/evaluation`) | Seedable gold sets referenced by `(source, external_id)`, query spot-checking, and 4-system benchmarks (`P@K`, `R@K`, `MRR`, `nDCG@K`, `faithfulness`, `p50`/`p95` ms). |
| **Auth & Audit** (`app/auth`) | `scrypt` password hashing, HS256 JWT tokens, `admin`/`analyst` RBAC, and persistent security `audit_logs`. |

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

## Tests
```powershell
cd backend
.\.venv\Scripts\pytest.exe -v
# Optional: run full PostgreSQL + Alembic migration integration tests
$env:TEST_DATABASE_URL="postgresql+psycopg://USER:PASS@localhost:5432/cyberintel_test"
.\.venv\Scripts\pytest.exe -v
```

See [`docs/decisions.md`](docs/decisions.md) for Architecture Decision Records (ADRs).
