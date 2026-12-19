# TraceGuard Development Plan (2-Day Hackathon)

This plan sequences implementation across manageable phases to guarantee a reliable, demonstrable prototype within roughly two days.

## Phase 1 — Project Initialization & Architecture (Complete in this step)
- Inspect workspace and installed runtimes.
- Create modular `backend/` and `frontend/` directory layout.
- Configure Python dependencies (`requirements.txt`) and Node dependencies (`package.json`).
- Add minimal FastAPI app with `GET /api/health` and root metadata route.
- Add minimal React + Vite + Tailwind CSS + React Router frontend checking `/api/health`.
- Add `.gitignore`, `README.md`, `docs/architecture.md`, and `docs/development_plan.md`.
- Verify backend tests, backend startup, frontend build, and frontend startup.

## Phase 2 — Database Schema, Evidence Ingestion & Integrity
- Define SQLAlchemy models and SQLite initialization (`evidence`, `events`, `parsing_gaps`, `clock_offsets`, `correlations`, `triage_runs`).
- Implement byte-for-byte upload storage in `backend/storage/originals/`.
- Implement SHA-256 calculation during ingestion and on-demand verification endpoint.
- Write unit tests for preservation (byte identity) and tamper detection (hash mismatch).

## Phase 3 — Log Parsers, UTC Normalization & Clock-Offset Configuration
- Implement regex parsers for:
  - Linux Syslog
  - Apache access logs (Common/Combined format)
  - Firewall logs
- Implement `datetime` + `zoneinfo` UTC normalization with explicit investigator-supplied timezone/offset configuration.
- Retain original timestamps, raw log lines, `evidence_id`, and 1-based line numbers.
- Capture malformed/unparsed lines as explicit parsing gaps.
- Add three synthetic incident scenarios under `backend/sample_logs/scenario_1..3/`.

## Phase 4 — Timeline API, Correlation & Analysis
- Expose searchable, filterable chronological timeline API ordered by UTC/adjusted timestamp.
- Implement transparent cross-source correlation (e.g., shared IP/time window linking firewall, Apache, and Syslog records).
- Implement parsing-gap summary API.
- Implement manual vs. automated triage-time comparison metrics.

## Phase 5 — ReportLab PDF Export & End-to-End Backend Tests
- Build ReportLab PDF incident report generator including evidence hashes, integrity status, clock-offset config, gap summary, correlations, and timeline.
- Add backend integration tests covering upload → hash → parse → offset → timeline → correlate → PDF export.

## Phase 6 — Frontend Dashboard & Demo Polish
- Build navigation and views with React Router + Tailwind CSS:
  - Overview / Dashboard (with Recharts event-rate and triage comparison charts)
  - Evidence Intake & Integrity Verification
  - Clock Offset Configuration
  - Searchable Incident Timeline
  - Cross-Source Correlations & Parsing Gaps
  - PDF Report Export
- Verify full demo workflow against all three synthetic scenarios.

## Prioritization Rules
- Prioritize end-to-end working flow and clear forensic provenance over visual gimmicks.
- Keep all tests deterministic and fast using temporary SQLite databases and sample logs.
- Avoid adding auth, cloud deployment, or paid external services.
