# TraceGuard

**Incident Timeline and Evidence Collection for Small Teams**

TraceGuard is a lightweight, local-first Digital Forensics and Incident Response (DFIR) platform built for a 2-day hackathon. It collects Linux Syslog, Apache access logs, and firewall logs; preserves original evidence byte-for-byte; verifies integrity with SHA-256 fingerprints; normalizes timestamps into UTC with explicit investigator-supplied clock offsets; builds searchable incident timelines; correlates events across sources using deterministic rules; tracks parsing and normalization gaps separately; evaluates manual vs. assisted triage tasks; and exports professional ReportLab PDF incident reports aligned with **NIST SP 800-86**.

## Status

**Phases 1–12 Complete** — Final documentation, proposal PDF (`Proposed-structure-hackathon.pdf`), mentor pseudocode, demo script, and slide outline prepared.

- Backend test suite: `105 passed, 0 failed, 1 warning`
- Frontend production build: passed (`0` warnings)
- End-to-end synthetic scenarios: `3/3 PASS`

## Features

- **Evidence Preservation & Custody:** `.log`, `.txt`, `.json` upload allowlist (20 MiB cap), filename/traversal/null-byte validation, chunked streaming, atomic no-overwrite writes, and `custody_actions` audit log.
- **SHA-256 Integrity Verification:** Read-only chunked hashing and constant-time comparison (`VERIFIED`, `MISMATCH`, `MISSING`) without overwriting collection-time baseline hashes.
- **Multi-Format Log Parsing:** RFC3164/RFC5424 Linux Syslog, Apache Common/Combined, and documented Firewall format with repeat-safe re-parsing and preserved malformed lines (`parsing_gaps`).
- **UTC Normalization & Clock-Skew Correction:** Python `datetime`/`zoneinfo` (`tzdata`), DST ambiguity/nonexistent checks, and explicit investigator-supplied offsets (`corrected = normalized - offset`).
- **Unified Timeline & Cross-Source Correlation:** 11 combinable filters, pagination, separate `Unresolved Timestamps` view, and 3 deterministic rules (`shared_source_ip`, `shared_ip_time_proximity`, `event_sequence_observation`).
- **Synthetic Scenarios:** 3 reproducible scenarios with independent ground-truth validation (`PASS`, `PARTIAL`, `NEEDS REVIEW`).
- **Gap Analytics & Triage Evaluation:** Separate parsing vs. normalization gap metrics and 3 standardized manual vs. assisted triage tasks (`is_test_data` excluded by default).
- **PDF Incident Reports:** ReportLab Platypus exports with cover page, wrapped SHA-256 inventory, timeline, correlations disclaimer, separated gaps, human-authored investigator notes, and NIST SP 800-86 reference.
- **Security Hardening:** Parameterized SQLAlchemy queries, LIKE escaping, strict report ID regex, least-privilege CORS (`GET`, `POST`, `OPTIONS`), defensive HTTP headers (`nosniff`, `DENY`, `no-referrer`, `private, no-store` on `/api/`), and safe JSON 500 error handling.

## Architecture Overview

```text
React + Vite Frontend (127.0.0.1:5173)
  └── /api proxy ──► FastAPI Backend (127.0.0.1:8000)
                        ├── ingestion/integrity (storage/originals/ — immutable)
                        ├── parsers/normalization (RFC3164/5424, Apache, Firewall)
                        ├── correlation/analytics/scenarios
                        ├── reporting/ (ReportLab PDFs → storage/processed/reports/)
                        └── SQLite + SQLAlchemy 2.x (storage/traceguard.db, 9 tables)
```

## Technology Stack

- **Backend:** Python 3.11+ (verified on 3.13.5), FastAPI, Uvicorn, SQLite, SQLAlchemy 2.x, Pydantic v2, ReportLab 4.5.1, `hashlib`, `hmac`, `re`, `datetime`, `zoneinfo` (`tzdata`)
- **Frontend:** React 18, Vite 6, JavaScript, Tailwind CSS, Recharts 2, React Router 6
- **Testing:** `pytest` (isolated temporary SQLite DBs and storage directories)

## Prerequisites (Windows)

- Python 3.11+
- Node.js 18+ and `npm`
- Git

## Installation Instructions (Windows PowerShell)

Run from the project root (`D:\application_development\aws project\traceguard`):

```powershell
# 1. Create Python virtual environment and install backend dependencies
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cd ..

# 2. Install frontend dependencies
npm --prefix frontend install
```

## Running TraceGuard

### Backend Startup Command
```powershell
backend\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --app-dir backend
```

### Frontend Startup Command (separate terminal)
```powershell
npm --prefix frontend run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

### Test & Build Commands
```powershell
# Run full backend pytest suite
backend\.venv\Scripts\python.exe -m pytest backend\tests -v

# Build frontend for production
npm --prefix frontend run build
```

## Application URLs

- **Dashboard UI:** `http://127.0.0.1:5173/dashboard`
- **Evidence Management:** `http://127.0.0.1:5173/evidence`
- **Unified Timeline & Correlations:** `http://127.0.0.1:5173/timeline`
- **Synthetic Scenarios:** `http://127.0.0.1:5173/scenarios`
- **Parsing-Gap Analytics:** `http://127.0.0.1:5173/analytics`
- **Triage Evaluation:** `http://127.0.0.1:5173/analytics/triage`
- **PDF Reports:** `http://127.0.0.1:5173/reports`
- **Backend Health:** `http://127.0.0.1:8000/api/health`
- **Interactive OpenAPI Docs:** `http://127.0.0.1:8000/docs`

## Synthetic Incident Scenarios

All scenario datasets under `backend/app/scenarios/fixtures/` use 100% synthetic logs and RFC 5737 / RFC 1918 IP addresses:

1. **`scenario_1` — SSH Brute-Force and Suspicious Login:** `s1_linux_auth.log` + `s1_firewall.log` (`Asia/Kolkata`, `+120s` firewall offset, 1 deliberate malformed line).
2. **`scenario_2` — Web Application Attack Indicators:** `s2_apache_access.log` (embedded `+0530`) + `s2_firewall.log` (`Asia/Kolkata`, 1 deliberate malformed line).
3. **`scenario_3` — Suspicious Network Activity:** `s3_firewall.log` (`Europe/Berlin`, `+60s`), `s3_apache_access.log` (UTC), and `s3_linux_auth.log` (`Asia/Kolkata`, 1 deliberate malformed line).

## Documentation Links

- [Proposed-structure-hackathon.pdf](Proposed-structure-hackathon.pdf) — Hackathon Proposal & System Structure PDF
- [docs/FINAL_PROJECT_DOCUMENTATION.md](docs/FINAL_PROJECT_DOCUMENTATION.md) — Complete technical documentation
- [docs/MENTOR_PSEUDOCODE.md](docs/MENTOR_PSEUDOCODE.md) — End-to-end language-independent pseudocode
- [docs/FINAL_DEMO_SCRIPT.md](docs/FINAL_DEMO_SCRIPT.md) — 5–7 minute live demo script
- [docs/PRESENTATION_SLIDE_OUTLINE.md](docs/PRESENTATION_SLIDE_OUTLINE.md) — 10-slide presentation outline
- [docs/architecture.md](docs/architecture.md) — Detailed architecture reference
- [docs/development_plan.md](docs/development_plan.md) — Phase-by-phase plan
- [docs/scenario_guide.md](docs/scenario_guide.md) — Synthetic scenario details & validation rules
- [docs/evaluation_methodology.md](docs/evaluation_methodology.md) — Gap analytics & triage evaluation methodology
- [docs/report_generation.md](docs/report_generation.md) — ReportLab PDF generation guide
- [docs/security_and_limitations.md](docs/security_and_limitations.md) — Security controls, benchmarks & limitations

## Limitations and Security Notice

TraceGuard is a **local-first prototype** intended for loopback (`127.0.0.1`) investigation and hackathon demonstration:

- **No authentication or multi-user authorization:** Do not expose directly to untrusted networks or the public internet.
- **Local SQLite storage:** Not designed for distributed or high-concurrency deployments.
- **No live endpoint monitoring, takeover, or malware removal.**
- **No automatic clock-skew discovery:** Clock offsets are strictly investigator-supplied assumptions.
- **SHA-256 is an integrity fingerprint, not proof of authenticity or legal admissibility.**
- **Correlations are rule-based observations, not confirmed attack verdicts or forensic certification.**
- **Synthetic scenario data is not real-world incident evidence.**
