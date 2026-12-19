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

## Phase 2 — Database Foundation & Backend Data Architecture (Complete)
- Centralized SQLite + SQLAlchemy 2.x configuration in `backend/app/database.py` with `PRAGMA foreign_keys=ON`, `SessionLocal`, `get_db()`, and idempotent `init_db()`.
- Defined ORM models in `backend/app/models.py`: `EvidenceRecord`, `NormalizedEvent`, `ParsingGap`, `SourceConfiguration`, `CustodyAction`, `TriageMeasurement`.
- Defined Pydantic v2 request/response schemas in `backend/app/schemas.py` (excluding `original_file_path` from public responses).
- Integrated `init_db()` into FastAPI lifespan startup and added `GET /api/system/database-status`.
- Added isolated temporary-SQLite pytest coverage in `backend/tests/test_database.py`.

## Phase 3 — Evidence Collection & SHA-256 Integrity Verification (Complete)
- Implemented streaming evidence collector in `backend/app/ingestion/collector.py` with `.log`/`.txt`/`.json` allowlist, 20 MiB configurable limit, empty-file rejection, path-traversal prevention, safe internal filenames, atomic no-overwrite storage, and rollback cleanup.
- Implemented chunked read-only SHA-256 fingerprinting in `backend/app/integrity/hashing.py` and constant-time baseline verification in `backend/app/integrity/verification.py`.
- Implemented `backend/app/api/evidence.py` (`POST /upload`, `GET ""`, `GET /{evidence_id}`, `POST /{evidence_id}/verify`, `GET /{evidence_id}/custody`) using neutral actor `traceguard-system` and zero internal path exposure.
- Added 15+ isolated tests in `backend/tests/test_evidence.py`.

## Phase 4 — Multi-Format Log Parsing (Complete)
- Added nullable backward-compatible columns (`parser_name`, `hostname`, `metadata_json`) to `NormalizedEvent` with idempotent SQLite column migration in `init_db()`.
- Implemented `backend/app/parsers/base.py`, `syslog_parser.py` (RFC3164 + RFC5424), `apache_parser.py` (Common + Combined), `firewall_parser.py` (documented format), and explicit `registry.py` (refuses `generic`/unknown formats).
- Implemented repeat-safe, read-only `backend/app/ingestion/parser_service.py` with UTF-8/BOM support and invalid-UTF-8 gap capture.
- Added `backend/app/api/parsing.py` (`POST /{evidence_id}/parse`, `GET /{evidence_id}/events`, `GET /{evidence_id}/gaps`).
- Created synthetic sample logs under `backend/sample_logs/scenario_1..3/`.
- Added isolated tests in `test_syslog_parser.py`, `test_apache_parser.py`, `test_firewall_parser.py`, and `test_parser_service.py`.

## Phase 5 — UTC Timestamp Normalization & Clock-Skew Correction (Complete)
- Added backward-compatible per-evidence fields (`evidence_id`, `reference_year`, `dst_fold`) on `SourceConfiguration` and dedicated `NormalizationGap` table separating normalization failures from parser gaps.
- Implemented `backend/app/normalization/timestamp_normalizer.py` using `datetime` + `zoneinfo` (`tzdata`), Apache/RFC5424 explicit offset precedence, yearless RFC3164/firewall validation, DST ambiguity/nonexistent detection, and investigator-supplied clock-skew formula (`corrected = normalized - offset`).
- Implemented `backend/app/normalization/service.py` and `backend/app/api/normalization.py` (`POST /configure`, `POST /normalize`, `GET /status`, `GET /events`).
- Added isolated tests in `test_timestamp_normalizer.py`, `test_normalization_service.py`, and `test_normalization_api.py`.

## Phase 6 — Unified Incident Timeline & Cross-Source Correlation (Complete)
- Added correlation window bounds (`MIN=30`, `DEFAULT=300`, `MAX=3600`) in `backend/app/config.py`.
- Implemented database-filtered, paginated `backend/app/correlation/timeline_service.py` (`corrected_timestamp_utc` > `normalized_timestamp_utc`), separate unresolved-events query, and non-duplicative descriptive summary aggregates.
- Implemented deterministic, zero-extra-table `backend/app/correlation/correlation_engine.py` with `shared_source_ip`, `shared_ip_time_proximity`, and `event_sequence_observation` rules.
- Added `backend/app/api/timeline.py` (`/api/timeline`, `/summary`, `/unresolved`, `/api/correlation`, `/api/correlation/{correlation_id}`).
- Created coordinated synthetic dataset under `backend/sample_logs/scenario_1..3/` sharing `192.168.1.50` plus `backend/sample_logs/README.md`.
- Added isolated tests in `test_timeline_service.py`, `test_timeline_api.py`, `test_correlation_engine.py`, and `test_correlation_api.py`.

## Phase 7 — Three Synthetic Incident Scenarios (Complete)
- Added `ScenarioRun` model (`scenario_runs`) in `backend/app/models.py` to track repeatable runs cleanly without overwriting prior evidence.
- Created `backend/app/scenarios/` (`models.py`, `registry.py`, `scenario_service.py`) and fixtures under `backend/app/scenarios/fixtures/scenario_1..3/`.
- Implemented full repeatable workflow reusing real Phase 3–6 services and independent ground-truth validation returning `PASS`, `PARTIAL`, or `NEEDS REVIEW`.
- Added `backend/app/api/scenarios.py` (`/api/scenarios`, `/{scenario_id}`, `/{scenario_id}/prepare`, `/runs`, `/runs/{run_id}`, `/runs/{run_id}/results`).
- Created `docs/scenario_guide.md` with Mermaid diagram and added isolated tests in `backend/tests/test_scenarios.py`.

## Phase 8 — Parsing-Gap Analytics & Triage-Time Evaluation (Complete)
- Extended `TriageMeasurement` backward-compatibly in `models.py` and `database.py` (added `measurement_id`, `task_id`, `scenario_id`, `scenario_run_id`, `measurement_mode`, `investigator_label`, timestamps, answer scoring columns, and `is_test_data`).
- Implemented `backend/app/analytics/gap_analytics.py` (separate parsing vs. normalization gap analytics, safe denominators, SQL aggregates, category mapping, searchable paginated details).
- Implemented `backend/app/analytics/triage_evaluation.py` (`task_scenario_1..3`, manual/assisted submission scoring, comparison excluding test data by default, preserving negative savings).
- Added `backend/app/api/analytics.py`, `docs/evaluation_methodology.md` (with Mermaid diagram), and isolated tests in `test_gap_analytics.py` and `test_triage_evaluation.py`.

## Phase 9 — Frontend Dashboard & Searchable Timeline Viewer (Complete)
- Built centralized API service (`frontend/src/services/api.js`) with zero extra npm dependencies.
- Built dark SOC-styled responsive app shell (`Layout.jsx`, collapsible sidebar, mobile drawer, live API health indicator, toast notifications).
- Implemented all 6 routes: `/dashboard`, `/evidence`, `/timeline`, `/scenarios`, `/analytics`, and `/analytics/triage`.
- All visualizations and tables consume real backend API responses (no hardcoded sample stats or fake time-series).

## Phase 10 — Professional PDF Incident Report Generation (Complete)
- Added `GeneratedReport` (`generated_reports`) model and `REPORTS_DIR` (`backend/storage/processed/reports/`).
- Implemented `backend/app/reporting/` (`report_models.py`, `report_service.py`, `pdf_generator.py`) using ReportLab Platypus reusing Phase 3–8 services directly.
- Added `backend/app/api/reports.py` (`POST /generate`, `GET ""`, `GET /{report_id}`, `GET /{report_id}/download`).
- Integrated `/reports` page (`frontend/src/pages/ReportsPage.jsx`) with generation form, scenario/evidence selectors, notes input, history table, and real PDF download.
- Created `docs/report_generation.md` and isolated test suite `backend/tests/test_reports.py`.

## Project Complete (Phases 1–10)
All core hackathon prototype milestones are implemented and verified.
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
