# TraceGuard

**Incident Timeline and Evidence Collection for Small Teams**

TraceGuard is a lightweight Digital Forensics and Incident Response (DFIR) prototype built for a 2-day hackathon. It collects Linux Syslog, Apache access logs, and firewall logs; preserves original evidence byte-for-byte; verifies integrity using SHA-256 hashes; normalizes timestamps to UTC with explicit investigator-configured clock offsets; creates searchable incident timelines; correlates events across sources; reports parsing gaps; compares manual vs. automated triage times; and exports PDF incident reports.

## Current Status

**Phase 3 — Evidence Collection & SHA-256 Integrity Verification**
- Chunked multipart upload ingestion in `backend/app/ingestion/collector.py` preserving `.log`, `.txt`, and `.json` files byte-for-byte in `backend/storage/originals/` (20 MiB configurable limit, no overwrites, traversal protection, rollback cleanup).
- Reusable read-only chunked SHA-256 integrity fingerprinting (`backend/app/integrity/hashing.py`) and verification (`backend/app/integrity/verification.py`) returning `VERIFIED` or `MISMATCH` without overwriting baseline hashes.
- Evidence API (`backend/app/api/evidence.py`) with upload, paginated listing/filtering, metadata lookup, verification, and chronological chain-of-custody logs (`EVIDENCE_COLLECTED`, `HASH_VERIFIED`, `HASH_MISMATCH`) attributed to `traceguard-system`.
- Note: SHA-256 digests are integrity fingerprints against the stored baseline, not proof of authenticity or legal admissibility.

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
