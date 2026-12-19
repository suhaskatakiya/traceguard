# TraceGuard

**Incident Timeline and Evidence Collection for Small Teams**

TraceGuard is a lightweight Digital Forensics and Incident Response (DFIR) prototype built for a 2-day hackathon. It collects Linux Syslog, Apache access logs, and firewall logs; preserves original evidence byte-for-byte; verifies integrity using SHA-256 hashes; normalizes timestamps to UTC with explicit investigator-configured clock offsets; creates searchable incident timelines; correlates events across sources; reports parsing gaps; compares manual vs. automated triage times; and exports PDF incident reports.

## Current Status

**Phase 11 — End-to-End Integration Testing & Security Hardening (All Phases 1–11 Complete)**
- Full E2E integration tests across Scenarios 1–3, API security headers & CORS hardening, SQLite `busy_timeout=5000`, atomic `NormalizationGap` cleanup on re-parse, report ID deduplication, PDF stress testing, and measured 2,000-line synthetic benchmarks.
- See [docs/report_generation.md](docs/report_generation.md) and [docs/security_and_limitations.md](docs/security_and_limitations.md) for details.

See:
- [docs/architecture.md](docs/architecture.md)
- [docs/development_plan.md](docs/development_plan.md)
- [docs/security_and_limitations.md](docs/security_and_limitations.md)

## Tech Stack

- **Backend:** Python 3.11+, FastAPI, SQLite, SQLAlchemy, Pydantic, ReportLab, `hashlib`, `datetime`, `zoneinfo` (`tzdata`), `re`
- **Frontend:** React, Vite, JavaScript, Tailwind CSS, Recharts, React Router

## Project Structure

```text
traceguard/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── ingestion/
│   │   ├── integrity/
│   │   ├── parsers/
│   │   ├── normalization/
│   │   ├── correlation/
│   │   ├── analysis/
│   │   ├── reporting/
│   │   ├── config.py
│   │   ├── database.py
│   │   ├── models.py
│   │   ├── schemas.py
│   │   └── main.py
│   ├── storage/
│   │   ├── originals/
│   │   └── processed/
│   ├── sample_logs/
│   │   ├── scenario_1/
│   │   ├── scenario_2/
│   │   └── scenario_3/
│   ├── tests/
│   └── requirements.txt
├── frontend/
├── docs/
│   ├── architecture.md
│   └── development_plan.md
├── README.md
└── .gitignore
```

## Running Locally on Windows PowerShell

### 1. Backend Setup & Start

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Endpoints:
- Health check: `http://127.0.0.1:8000/api/health`
- Database status: `http://127.0.0.1:8000/api/system/database-status`
- Upload evidence: `POST http://127.0.0.1:8000/api/evidence/upload`
- List evidence: `GET http://127.0.0.1:8000/api/evidence`
- Evidence metadata: `GET http://127.0.0.1:8000/api/evidence/{evidence_id}`
- Verify integrity: `POST http://127.0.0.1:8000/api/evidence/{evidence_id}/verify`
- Custody history: `GET http://127.0.0.1:8000/api/evidence/{evidence_id}/custody`
- Parse evidence: `POST http://127.0.0.1:8000/api/parsing/{evidence_id}/parse`
- Parsed events: `GET http://127.0.0.1:8000/api/parsing/{evidence_id}/events`
- Parsing gaps: `GET http://127.0.0.1:8000/api/parsing/{evidence_id}/gaps`
- Configure normalization: `POST http://127.0.0.1:8000/api/normalization/{evidence_id}/configure`
- Normalize timestamps: `POST http://127.0.0.1:8000/api/normalization/{evidence_id}/normalize`
- Normalization status: `GET http://127.0.0.1:8000/api/normalization/{evidence_id}/status`
- Normalized events: `GET http://127.0.0.1:8000/api/normalization/{evidence_id}/events`
- Unified timeline: `GET http://127.0.0.1:8000/api/timeline`
- Timeline summary: `GET http://127.0.0.1:8000/api/timeline/summary`
- Unresolved events: `GET http://127.0.0.1:8000/api/timeline/unresolved`
- Cross-source correlation: `GET http://127.0.0.1:8000/api/correlation`
- Correlation detail: `GET http://127.0.0.1:8000/api/correlation/{correlation_id}`
- Scenario catalogue: `GET http://127.0.0.1:8000/api/scenarios`
- Scenario detail: `GET http://127.0.0.1:8000/api/scenarios/{scenario_id}`
- Prepare scenario run: `POST http://127.0.0.1:8000/api/scenarios/{scenario_id}/prepare`
- Scenario runs: `GET http://127.0.0.1:8000/api/scenarios/runs`
- Run metadata: `GET http://127.0.0.1:8000/api/scenarios/runs/{run_id}`
- Run validation results: `GET http://127.0.0.1:8000/api/scenarios/runs/{run_id}/results`
- Gap analytics: `GET http://127.0.0.1:8000/api/analytics/gaps/summary` | `/by-source` | `/by-category` | `/details`
- Triage tasks & measurements: `GET http://127.0.0.1:8000/api/analytics/triage/tasks` | `GET/POST /api/analytics/triage/measurements`
- Triage comparisons: `GET http://127.0.0.1:8000/api/analytics/triage/comparison` | `/comparison/{task_id}`
- Interactive API docs: `http://127.0.0.1:8000/docs`

### Example Parsing Request & Response

```powershell
# Upload and parse a synthetic Linux Syslog sample
$up = curl.exe -s -X POST "http://127.0.0.1:8000/api/evidence/upload" `
  -F "file=@sample_logs/scenario_1/linux_auth.log" `
  -F "source_type=linux_syslog" | ConvertFrom-Json
Invoke-RestMethod -Method Post "http://127.0.0.1:8000/api/parsing/$($up.evidence_id)/parse"
```

```json
{
  "evidence_id": "EV-20261219084500-ABCDEF123456",
  "source_type": "linux_syslog",
  "parser_name": "linux_syslog_parser",
  "status": "COMPLETED_WITH_GAPS",
  "total_lines": 9,
  "blank_lines_skipped": 0,
  "parsed_events_count": 8,
  "parsing_gaps_count": 1,
  "reprocessed": false,
  "encoding_used": "utf-8",
  "repeated_paths": null
}
```

Run backend tests:

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest
```

### 2. Frontend Setup & Start

Open a second PowerShell terminal:

```powershell
cd frontend
npm install
npm run dev
```

Frontend URL: `http://localhost:5173` (proxies `/api` requests to `http://127.0.0.1:8000`).

## Engineering Principles

- Original uploaded files are stored byte-for-byte in `backend/storage/originals/` and never modified.
- Original timestamps and raw log records are always preserved alongside UTC normalized timestamps.
- Clock-offset correction is strictly explicit and investigator-supplied (no automatic skew guessing).
- Every normalized event retains its `evidence_id` and source line location.
- Malformed and unparsed lines are preserved for gap analysis rather than silently dropped.
- No paid APIs, external AI services, live endpoint takeover, malware removal, or forensic certification claims.
