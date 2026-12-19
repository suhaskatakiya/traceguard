# TraceGuard

**Incident Timeline and Evidence Collection for Small Teams**

TraceGuard is a lightweight Digital Forensics and Incident Response (DFIR) prototype built for a 2-day hackathon. It collects Linux Syslog, Apache access logs, and firewall logs; preserves original evidence byte-for-byte; verifies integrity using SHA-256 hashes; normalizes timestamps to UTC with explicit investigator-configured clock offsets; creates searchable incident timelines; correlates events across sources; reports parsing gaps; compares manual vs. automated triage times; and exports PDF incident reports.

## Current Status

**Phase 1 — Initialization & Architecture**
- Modular backend and frontend project layout created.
- Minimal FastAPI backend with `GET /api/health`.
- Minimal React + Vite + Tailwind CSS + React Router frontend wired to `/api/health`.
- Architecture and 2-day development plan documented under `docs/`.

See:
- [docs/architecture.md](docs/architecture.md)
- [docs/development_plan.md](docs/development_plan.md)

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
- Interactive API docs: `http://127.0.0.1:8000/docs`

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
