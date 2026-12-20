# TraceGuard — Final Project Documentation

**Project Title:** TraceGuard — Incident Timeline and Evidence Collection for Small Teams  
**Status:** Phases 1–12 Complete (Hackathon Prototype)  
**Repository Root:** `traceguard/`

---

## 1. Project Overview

TraceGuard is a lightweight, local-first Digital Forensics and Incident Response (DFIR) platform designed for small IT and security teams. It ingests heterogeneous log files (Linux Syslog, Apache access logs, and firewall logs), preserves original files byte-for-byte with SHA-256 integrity fingerprints, normalizes timestamps to UTC with explicit investigator-supplied clock offsets, builds a searchable unified chronological timeline, applies deterministic cross-source correlation rules, tracks parsing and normalization gaps separately, supports repeatable synthetic incident scenarios, evaluates manual vs. TraceGuard-assisted triage times, and generates downloadable ReportLab PDF incident reports.

## 2. Problem Statement and Motivation

Small teams frequently respond to security incidents using raw text logs spread across multiple hosts, formats, and local timezones—often without access to enterprise SIEM platforms. Manual triage creates three core risks:
1. **Evidence loss or alteration** when files are edited or renamed carelessly.
2. **Chronological confusion** caused by mixed timestamp formats, yearless Syslog entries, differing timezones, daylight-saving transitions, and skewed host clocks.
3. **Hidden blind spots** when malformed or unparseable log lines are silently ignored instead of preserved for investigation.

## 3. Objectives

- Preserve original uploaded evidence files byte-for-byte without modification.
- Compute and verify SHA-256 integrity fingerprints with chain-of-custody logging.
- Parse Linux Syslog, Apache access logs, and firewall logs into a unified schema while preserving malformed records in a separate gaps table.
- Normalize timestamps into UTC using explicit, investigator-supplied timezone, reference-year, DST fold, and clock-offset settings.
- Provide a unified searchable timeline and deterministic, explainable cross-source correlation observations.
- Quantify parsing gaps and normalization gaps separately with zero-denominator-safe metrics.
- Support repeatable end-to-end synthetic investigation scenarios and structured triage-time evaluation.
- Export professional, reproducible PDF incident reports citing **NIST SP 800-86**.

## 4. Main Features

1. **Evidence Ingestion & Preservation** (`.log`, `.txt`, `.json`, max 20 MiB, chunked streaming, no-overwrite atomic storage).
2. **SHA-256 Integrity Verification & Custody Logging** (`EVIDENCE_COLLECTED`, `HASH_VERIFIED`, `HASH_MISMATCH`).
3. **Multi-Format Log Parsing** (RFC3164/RFC5424 Linux Syslog, Apache Common/Combined, documented Firewall format) with repeat-safe re-parsing.
4. **UTC Timestamp Normalization & Clock-Skew Correction** (`datetime` + `zoneinfo` + `tzdata`, DST ambiguity/nonexistent detection, `corrected = normalized - offset`).
5. **Unified Chronological Timeline & Unresolved Events Separation** (11 combinable filters, pagination, expandable raw records).
6. **Cross-Source Correlation Engine** (3 deterministic rules, configurable 30–3600s proximity window, non-verdict disclaimers).
7. **Three Synthetic Incident Scenarios** with independent ground-truth validation (`PASS`, `PARTIAL`, `NEEDS REVIEW`).
8. **Parsing-Gap Analytics** (separate `parsing_gaps` and `normalization_gaps` tables and category breakdowns).
9. **Triage-Time Evaluation** (manual vs. assisted task scoring, `is_test_data` separation, honest negative time-savings preservation).
10. **PDF Incident Report Generation** (ReportLab Platypus, full wrapped SHA-256 hashes, NIST SP 800-86 reference, no-overwrite storage, `pdf_sha256`).

## 5. Technology Stack and Rationale

| Layer | Technology | Why Selected |
| --- | --- | --- |
| Backend API | Python 3.11+ (verified on 3.13.5), FastAPI, Pydantic v2 | Fast typed API development, automatic OpenAPI docs, strict input/output validation |
| Persistence | SQLite, SQLAlchemy 2.x | Zero-infrastructure local database with parameterized ORM queries and foreign-key enforcement |
| Core Forensics | `hashlib`, `hmac`, `re`, `datetime`, `zoneinfo`, `tzdata` | Standard-library reliability for hashing, regex parsing, and IANA/DST timezone handling on Windows |
| PDF Reporting | ReportLab Platypus (4.5.1) | Programmatic multi-page PDF layouts with repeating table headers and custom headers/footers |
| Frontend UI | React 18, Vite 6, JavaScript, Tailwind CSS | Responsive dark SOC-style single-page interface with fast dev builds and clean bundling |
| Charts & Routing | Recharts 2, React Router 6 | Lightweight data visualization backed strictly by live API responses and client-side routing |

No paid APIs, LLMs, or external cloud services are required.

## 6. System Architecture

```mermaid
flowchart LR
    UI["React + Vite Frontend (127.0.0.1:5173)"] -->|/api proxy| API["FastAPI Backend (127.0.0.1:8000)"]
    API --> COL["Ingestion & Preservation"]
    COL --> FS[("storage/originals/ (Immutable)")]
    API --> HASH["SHA-256 Hashing & Verification"]
    HASH --> FS
    API --> PARSE["Parsers (Syslog / Apache / Firewall)"]
    PARSE --> NORM["UTC Normalization & Clock Offset"]
    NORM --> TL["Unified Timeline & Correlation"]
    TL --> ANALYTICS["Gap Analytics & Triage Evaluation"]
    TL --> RPT["ReportLab PDF Generator"]
    RPT --> RFS[("storage/processed/reports/")]
    COL --> DB[("SQLite (storage/traceguard.db)")]
    PARSE --> DB
    NORM --> DB
    TL --> DB
    ANALYTICS --> DB
    RPT --> DB
```

## 7. Backend Architecture and Module Responsibilities

- `backend/app/config.py`: Paths, upload limits (20 MiB), extension allowlist, CORS origins, year/offset/window bounds.
- `backend/app/database.py`: SQLAlchemy engine, `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=5000`, idempotent `init_db()`, additive SQLite migrations.
- `backend/app/models.py`: 9 ORM models (`evidence_records`, `normalized_events`, `parsing_gaps`, `normalization_gaps`, `source_configurations`, `custody_actions`, `triage_measurements`, `scenario_runs`, `generated_reports`).
- `backend/app/schemas.py`: Pydantic v2 request/response contracts (no internal filesystem paths exposed).
- `backend/app/ingestion/`: `collector.py` (streaming upload, validation, atomic preservation), `parser_service.py` (repeat-safe orchestration, UTF-8/BOM handling, invalid-UTF-8 gap capture).
- `backend/app/integrity/`: `hashing.py` (chunked SHA-256 + constant-time comparison), `verification.py` (baseline check + custody logging).
- `backend/app/parsers/`: `base.py`, `syslog_parser.py`, `apache_parser.py`, `firewall_parser.py`, `registry.py`.
- `backend/app/normalization/`: `timestamp_normalizer.py` (IANA/DST/offset logic), `service.py` (per-evidence config and repeat-safe normalization).
- `backend/app/correlation/`: `timeline_service.py` (filtered UTC timeline, unresolved list, descriptive summary), `correlation_engine.py` (3 deterministic rules, SHA-256 correlation IDs).
- `backend/app/scenarios/`: `models.py`, `registry.py`, `scenario_service.py`, `fixtures/scenario_1..3/`.
- `backend/app/analytics/`: `gap_analytics.py`, `triage_evaluation.py`.
- `backend/app/reporting/`: `report_models.py`, `pdf_generator.py`, `report_service.py`.
- `backend/app/api/`: FastAPI routers for `health`, `system`, `evidence`, `parsing`, `normalization`, `timeline`/`correlation`, `scenarios`, `analytics`, and `reports`.

## 8. Frontend Architecture and Page Descriptions

Built with React + Vite + Tailwind CSS under `frontend/src/`. All data comes from live API calls via the centralized client `frontend/src/services/api.js`:

- **`/dashboard` (`DashboardPage.jsx`)**: Summary KPI cards, Recharts visualizations (events by source type, parse outcomes, gap categories, evidence integrity), and recent evidence table.
- **`/evidence` (`EvidencePage.jsx`)**: Drag-and-drop / browse upload, source type selector, searchable evidence table, detail inspector (`Overview & Normalization Config`, `Normalized Events`, `Parsing Gaps`, `Custody History`), and actions (`Verify Integrity`, `Parse Evidence`, `Normalize Timestamps`, `Save Normalization Settings`).
- **`/timeline` (`TimelinePage.jsx`)**: Three tabs (`Chronological Timeline`, `Unresolved Timestamps`, `Cross-Source Correlations`), 11 combinable filters, expandable raw records, and configurable proximity window.
- **`/scenarios` (`ScenariosPage.jsx`)**: Scenario catalogue cards, objective/config details, `Prepare & Run`, run history, and ground-truth validation report with `Re-verify` buttons.
- **`/analytics` (`AnalyticsPage.jsx`)**: Parsing vs. normalization gap summaries, source/parser/category charts, and searchable paginated gap details.
- **`/analytics/triage` (`TriagePage.jsx`)**: Standardized task selector, manual/assisted measurement submission form (`is_test_data` flag supported), recorded measurements table, and task comparisons.
- **`/reports` (`ReportsPage.jsx`)**: PDF report generator form (title, scenario run scope, evidence selection, UTC bounds, correlation window, investigator label/notes, unresolved toggle), report history table, and real PDF download.

## 9. Database Design and Important Models

SQLite database stored at `backend/storage/traceguard.db` with 9 tables:
- **`evidence_records`**: Public `evidence_id`, filename, stored filename, internal path, size, baseline `sha256_hash`, `source_type`, collection UTC timestamp, `integrity_status`.
- **`normalized_events`**: Unique `event_id`, FK to `evidence_records`, original timestamp, timezone, separate `normalized_timestamp_utc` and `corrected_timestamp_utc`, `clock_offset_seconds`, event fields, raw record, `source_line_number`, `metadata_json`.
- **`parsing_gaps`**: Malformed/unparseable or decode-failed raw lines with `parser_name`, `source_line_number`, and `failure_reason`.
- **`normalization_gaps`**: Parsed events that failed UTC conversion (`failure_code`, `failure_reason`, `stage`), strictly separated from `parsing_gaps`.
- **`source_configurations`**: Per-evidence investigator-supplied `timezone`, `reference_year`, `clock_offset_seconds`, `dst_fold`, and notes.
- **`custody_actions`**: Audit entries (`EVIDENCE_COLLECTED`, `HASH_VERIFIED`, `HASH_MISMATCH`) with actor, timestamp, previous hash, and current hash.
- **`scenario_runs`**: Tracks repeatable runs with unique `run_id`, `evidence_ids_json`, status, and validation JSON.
- **`triage_measurements`**: Manual and assisted task timing/accuracy records (`measurement_mode`, `is_test_data`, elapsed seconds, scored answers).
- **`generated_reports`**: Metadata for generated PDFs (`report_id`, `pdf_sha256`, `file_size_bytes`, counts, scope filters, investigator notes).

## 10. Evidence Collection and SHA-256 Integrity Workflow

1. Validate filename against traversal characters (`..`, `/`, `\`, `:`), control characters, null bytes (`%00`), and allowlisted extensions (`.log`, `.txt`, `.json`).
2. Stream file bytes in 1 MiB chunks to a temp file in `backend/storage/originals/`, enforcing the 20 MiB limit and rejecting empty files.
3. Flush, `fsync`, and move atomically to `<evidence_id><ext>` without overwriting existing files.
4. Re-hash the preserved file from disk (`hashlib.sha256`) and verify it matches the streaming digest before committing `EvidenceRecord` and `CustodyAction` (`EVIDENCE_COLLECTED`).
5. On verification (`POST /api/evidence/{evidence_id}/verify`), recalculate SHA-256 read-only and compare using `hmac.compare_digest`. Update only `integrity_status` (`VERIFIED`, `MISMATCH`, or `MISSING`)—never overwrite baseline `sha256_hash`.

*Caveat:* SHA-256 verifies byte-level consistency with the stored baseline; it is **not** proof of original source authenticity, provenance, or legal admissibility.

## 11. Supported Log Formats and Parsing Process

- **Linux Syslog (`syslog_parser.py`)**: RFC3164 (yearless, timezone-less) and RFC5424 (with explicit offset). Recognizes SSH failed/accepted logins, invalid users, sessions, sudo activity, and general system messages without declaring attacks.
- **Apache Access (`apache_parser.py`)**: Common and Combined formats. Preserves embedded timezone offsets (e.g., `+0530`, `+0000`) and recognizes HTTP `401`, `403`, `404`, and login/general requests.
- **Firewall (`firewall_parser.py`)**: Documented synthetic format (`<Mon> <Day> <HH:MM:SS> <host> <ALLOW|BLOCK|DROP> SRC=... DST=... PROTO=... DPT=...`).
- **Generic (`generic`)**: Preserved safely; returns an informative error if parsing is attempted (never guesses format).
- **Repeat-Safe Re-Parsing**: Reads files read-only (`utf-8` / `utf-8-sig`; invalid UTF-8 bytes captured as `parsing_gaps` via `latin-1`). Atomically clears prior `NormalizedEvent`, `ParsingGap`, and `NormalizationGap` rows for that `evidence_id` before inserting fresh output.

## 12. UTC Normalization and Investigator-Supplied Clock-Skew Correction

- Embedded timezone offsets (Apache, RFC5424) always take precedence over configured timezone.
- Yearless formats (RFC3164 Syslog, documented Firewall format) require explicit investigator-configured `reference_year` (`1970–2100`) and valid IANA `timezone` (e.g., `Asia/Kolkata`, `Europe/Berlin`, `UTC`). TraceGuard never silently assumes the current year or UTC.
- Ambiguous DST local times require explicit `dst_fold` (`0` or `1`) or are recorded as `normalization_gaps`. Nonexistent DST spring-forward times are recorded as `normalization_gaps`.
- **Clock-skew formula:** `corrected_timestamp_utc = normalized_timestamp_utc - clock_offset_seconds` (positive offset means the source clock is ahead of the reference clock; range `-86400` to `+86400` seconds; default `0`). Offsets are explicitly investigator-supplied—never claimed as automatically discovered.

## 13. Unified Timeline and Correlation Process

- **Timeline Ordering Priority:** `corrected_timestamp_utc` when present; otherwise `normalized_timestamp_utc`. Unresolved events are strictly excluded from chronological ordering and returned separately on `/api/timeline/unresolved`.
- **Deterministic Correlation Rules** (`correlation_engine.py`, default window `300s`, bounds `30–3600s`):
  1. `shared_source_ip`: Same source IP across 2+ evidence records or source types.
  2. `shared_ip_time_proximity`: Same source IP across 2+ evidence records or source types with consecutive timestamps within the configured window.
  3. `event_sequence_observation`: Descriptive sequences (multiple SSH failures followed by accepted login; multiple HTTP 401s followed by HTTP 2xx/3xx; firewall BLOCK/DROP followed by cross-source activity within window).
- Correlation IDs are deterministic SHA-256 hashes of rule inputs. Every result includes an explicit disclaimer that correlations are rule-based observations, not confirmed attacks or compromises.

## 14. Three Synthetic Incident Scenarios

All scenarios use 100% synthetic data under `backend/app/scenarios/fixtures/` (see [scenario_guide.md](scenario_guide.md)):
1. **`scenario_1` — SSH Brute-Force and Suspicious Login** (`s1_linux_auth.log` + `s1_firewall.log`, `Asia/Kolkata`, `+120s` firewall offset, 1 deliberate malformed line).
2. **`scenario_2` — Web Application Attack Indicators** (`s2_apache_access.log` with `+0530` + `s2_firewall.log`, 1 deliberate malformed line).
3. **`scenario_3` — Suspicious Network Activity** (`s3_firewall.log` in `Europe/Berlin` `+60s`, `s3_apache_access.log` in UTC, `s3_linux_auth.log` in `Asia/Kolkata`, 1 deliberate malformed line).

## 15. Parsing-Gap Analytics

Implemented in `backend/app/analytics/gap_analytics.py` (see [evaluation_methodology.md](evaluation_methodology.md)). Tracks `parsing_gaps` and `normalization_gaps` separately with SQL aggregations, category breakdowns (`MALFORMED_RECORD`, `INVALID_ENCODING`, `UNSUPPORTED_FORMAT`, `INVALID_TIMESTAMP`, `MISSING_TIMESTAMP`, `MISSING_TIMEZONE`, `AMBIGUOUS_TIMESTAMP`, `NONEXISTENT_LOCAL_TIME`, `OTHER`), and null-safe percentages when denominators equal zero.

## 16. Triage-Time Evaluation Methodology

Three standardized tasks (`task_scenario_1`, `task_scenario_2`, `task_scenario_3`) compare manual investigation of raw logs against TraceGuard-assisted investigation (see [evaluation_methodology.md](evaluation_methodology.md)). Ground-truth answers derive strictly from the scenario fixtures. Synthetic test submissions use `is_test_data=true` and are excluded by default from real comparisons. Negative time savings are preserved honestly, and small sample sizes (`n < 5`) trigger statistical-caution notices.

## 17. PDF Incident-Report Generation

Implemented with ReportLab Platypus (`backend/app/reporting/`, see [report_generation.md](report_generation.md)). Includes cover page, table of contents, executive summary, investigation details, evidence inventory (wrapped full SHA-256 hashes, never omitting `MISMATCH`/`MISSING` files), chronological timeline + separate unresolved section, cross-source correlations with disclaimers, separated parsing/normalization gaps, human-authored investigator notes, and methodology/limitations citing **NIST SP 800-86** (`https://csrc.nist.gov/pubs/sp/800/86/final`).

## 18. API Overview

- **System:** `GET /`, `GET /api/health`, `GET /api/system/database-status`
- **Evidence:** `POST /api/evidence/upload`, `GET /api/evidence`, `GET /api/evidence/{id}`, `POST /api/evidence/{id}/verify`, `GET /api/evidence/{id}/custody`
- **Parsing:** `POST /api/parsing/{id}/parse`, `GET /api/parsing/{id}/events`, `GET /api/parsing/{id}/gaps`
- **Normalization:** `POST /api/normalization/{id}/configure`, `POST /api/normalization/{id}/normalize`, `GET /api/normalization/{id}/status`, `GET /api/normalization/{id}/events`
- **Timeline & Correlation:** `GET /api/timeline`, `GET /api/timeline/summary`, `GET /api/timeline/unresolved`, `GET /api/correlation`, `GET /api/correlation/{corr_id}`
- **Scenarios:** `GET /api/scenarios`, `GET /api/scenarios/{id}`, `POST /api/scenarios/{id}/prepare`, `GET /api/scenarios/runs`, `GET /api/scenarios/runs/{run_id}`, `GET /api/scenarios/runs/{run_id}/results`
- **Analytics & Triage:** `GET /api/analytics/gaps/{summary,by-source,by-category,details}`, `GET /api/analytics/triage/tasks`, `GET/POST /api/analytics/triage/measurements`, `GET /api/analytics/triage/comparison[/{task_id}]`
- **Reports:** `POST /api/reports/generate`, `GET /api/reports`, `GET /api/reports/{report_id}`, `GET /api/reports/{report_id}/download`

Interactive OpenAPI specification is served at `http://127.0.0.1:8000/docs`.

## 19. Security Controls and Remaining Limitations

See [security_and_limitations.md](security_and_limitations.md) for full details.
- **Controls:** Filename/traversal/null-byte validation, extension allowlist, 20 MiB upload cap, atomic no-overwrite storage, parameterized SQLAlchemy queries, LIKE escaping, strict report ID regex, least-privilege CORS (`GET`, `POST`, `OPTIONS`), defensive headers (`nosniff`, `DENY`, `no-referrer`, `private, no-store` on `/api/`), safe JSON 500 handler, zero path leaks.
- **Limitations:** No authentication/multi-user authorization (local loopback prototype), single-node SQLite, no live endpoint monitoring/remediation, no automatic clock-skew discovery, no forensic certification or admissibility guarantee, correlations are rule-based observations only, and built-in scenarios use synthetic logs only.

## 20. Testing Results

Verified in Phase 11 (and re-verified in Phase 12):
- **Backend pytest suite (`backend/tests/`):** `105 passed, 0 failed, 1 warning` (`StarletteDeprecationWarning` on `httpx` vs `httpx2` in `TestClient`).
- **Frontend production build (`npm --prefix frontend run build`):** Passed with `0` warnings (`468 modules transformed`).
- **Live HTTP probes:** `7/7` SPA routes and `17/17` proxied API endpoints returned HTTP `200`, with security headers confirmed on `/api/health`.
- **Browser UI screenshot note:** Automated Chrome screenshots were unavailable in this environment (`DevToolsActivePort` not enabled).

## 21. Actual Benchmark Results

Measured via `test_controlled_synthetic_performance_2000_lines` on a **2,000-line synthetic firewall log** (1,990 valid events, 10 malformed lines; local Windows environment):

| Stage | Measured Time |
| --- | --- |
| Parsing (2,000 lines) | `0.750s` |
| UTC Normalization (1,990 events) | `0.448s` |
| Timeline Query (`page=1, page_size=50`) | `0.028s` |
| Correlation Computation (`window=300s`) | `0.304s` |
| PDF Generation (all 1,990 rows) | `17.894s` (`291,303` bytes) |

*These are synthetic software performance measurements, not human triage-time study results.*

## 22. Installation and Execution Instructions

```powershell
# 1. Backend setup (once)
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cd ..

# 2. Frontend setup (once)
npm --prefix frontend install

# 3. Start backend
backend\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --app-dir backend

# 4. Start frontend dev server (separate terminal)
npm --prefix frontend run dev -- --host 127.0.0.1 --port 5173 --strictPort

# 5. Run tests & production build
backend\.venv\Scripts\python.exe -m pytest backend\tests -v
npm --prefix frontend run build
```

## 23. Future Improvements

- Add user authentication, RBAC, and TLS for multi-user team deployments.
- Support PostgreSQL and background task queues for larger datasets.
- Add pagination/summary modes for ReportLab PDF timelines exceeding ~1,000 rows to reduce PDF generation latency.
- Support Unicode fonts in PDFs and additional log formats (e.g., Windows Event Logs, JSON/ECS, Nginx, cloud audit logs).
- Conduct real controlled human triage studies (`n >= 5` per task) with real manual vs. assisted timestamps.
