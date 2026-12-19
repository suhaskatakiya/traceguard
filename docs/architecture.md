# TraceGuard Architecture

**Project Title:** Incident Timeline and Evidence Collection for Small Teams  
**Status:** Phase 10 — Professional PDF Incident Report Generation

## 1. Purpose and Scope

TraceGuard is a lightweight Digital Forensics and Incident Response (DFIR) prototype designed for small teams and a 2-day hackathon build. It focuses on collecting multi-source logs (Linux Syslog, Apache access logs, and firewall logs), preserving original evidence byte-for-byte, verifying integrity with SHA-256 hashes, normalizing timestamps into UTC with explicit investigator-configured clock offsets, generating searchable timelines, correlating cross-source events, analyzing parsing gaps, measuring triage-time improvements, and exporting PDF incident reports.

### Non-Goals (Out of Scope)
- Live endpoint takeover or active agent deployment.
- Automated malware removal or remediation.
- Legal/forensic certification claims.
- Paid APIs or external AI services.
- Unnecessary authentication or cloud infrastructure in the prototype.

## 2. High-Level System Architecture

```text
+-----------------------+       HTTP / JSON       +--------------------------------------+
|   React + Vite UI     | <---------------------> |            FastAPI Backend           |
|  (Tailwind, Recharts, |                         |                                      |
|     React Router)     |                         |  api/                                |
+-----------------------+                         |    -> ingestion/ (originals/)        |
                                                  |    -> integrity/ (SHA-256)           |
                                                  |    -> parsers/ (Syslog/Apache/FW)    |
                                                  |    -> normalization/ (UTC + offsets) |
                                                  |    -> correlation/ (cross-source)    |
                                                  |    -> analysis/ (gaps + triage)      |
                                                  |    -> reporting/ (ReportLab PDF)     |
                                                  +------------------+-------------------+
                                                                     |
                                                   +-----------------+------------------+
                                                   |                                    |
                                                   v                                    v
                                          SQLite (SQLAlchemy)                  Local Evidence Store
                                        metadata, events, gaps,               storage/originals/ (RO)
                                        offsets, correlations                 storage/processed/
```

## 3. Repository Structure

```text
traceguard/
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI routers (/api/health, /api/system/database-status)
│   │   ├── ingestion/      # Evidence intake and immutable file storage
│   │   ├── integrity/      # SHA-256 hashing and verification
│   │   ├── parsers/        # Regex parsers for Syslog, Apache, Firewall
│   │   ├── normalization/  # UTC conversion, explicit clock offsets, event schema
│   │   ├── correlation/    # Cross-source event correlation rules
│   │   ├── analysis/       # Parsing-gap metrics and triage-time comparison
│   │   ├── reporting/      # ReportLab PDF generation
│   │   ├── config.py       # Paths, DB URL, CORS settings
│   │   ├── database.py     # SQLite engine, PRAGMAs, SessionLocal, get_db, init_db
│   │   ├── models.py       # SQLAlchemy 2.x ORM models
│   │   ├── schemas.py      # Pydantic v2 request/response schemas
│   │   └── main.py         # FastAPI entry point & lifespan initialization
│   ├── storage/
│   │   ├── originals/      # Byte-for-byte immutable uploaded evidence
│   │   └── processed/      # Derived artifacts (e.g., generated PDF reports)
│   ├── sample_logs/
│   │   ├── scenario_1/     # Synthetic scenario 1 logs
│   │   ├── scenario_2/     # Synthetic scenario 2 logs
│   │   └── scenario_3/     # Synthetic scenario 3 logs
│   ├── tests/              # pytest test suite
│   └── requirements.txt
├── frontend/               # React + Vite + JavaScript + Tailwind + Recharts + Router
├── docs/
│   ├── architecture.md
│   └── development_plan.md
├── README.md
└── .gitignore
```

## 4. Module Responsibilities

1. **Evidence Ingestion & Preservation (`app/ingestion/`)**
   - Accepts log files and writes them byte-for-byte to `backend/storage/originals/`.
   - Never mutates, re-encodes, or truncates original files during upload or parsing.
   - Assigns an `evidence_id` and records original filename, source type, upload time, byte size, and storage path.

2. **SHA-256 Integrity Verification (`app/integrity/`)**
   - Computes SHA-256 digests using Python `hashlib` during ingestion.
   - Recomputes hashes on demand to verify whether preserved evidence files still match their baseline digest.

3. **Linux Syslog Parser (`app/parsers/`)**
   - Uses regular expressions to extract timestamp, hostname, process/service, PID (optional), and message.
   - Retains raw line text and 1-based line number for traceability.

4. **Apache Access Log Parser (`app/parsers/`)**
   - Parses Common/Combined Log Format entries (client IP, timestamp with offset, method, path, status, bytes, referrer, user-agent).
   - Preserves malformed entries instead of dropping them.

5. **Firewall Log Parser (`app/parsers/`)**
   - Extracts timestamp, action (`ALLOW`/`DENY`/`DROP`), protocol, source IP/port, destination IP/port, and interface metadata.
   - Flags unparseable records as parsing gaps.

6. **UTC Timestamp Normalization (`app/normalization/`)**
   - Uses Python `datetime` and `zoneinfo` (backed by `tzdata` on Windows) to convert source timestamps into UTC ISO-8601 strings.
   - Preserves original timestamp strings verbatim alongside normalized UTC timestamps.

7. **Configurable Source Clock-Offset Correction (`app/normalization/`)**
   - Stores explicit, investigator-supplied offsets (seconds and/or source timezone) per evidence source.
   - Does **not** claim or attempt to automatically discover real-world clock skew.
   - Keeps both `normalized_timestamp_utc` and `adjusted_timestamp_utc` (plus applied offset) transparent and auditable.

8. **Standardized Event Schema (`app/normalization/`)**
   - Normalizes heterogeneous log lines into a consistent Pydantic/SQLAlchemy model.
   - Every event retains `evidence_id`, `source_line_number`, `raw_record`, `original_timestamp`, `normalized_timestamp_utc`, `adjusted_timestamp_utc`, `clock_offset_seconds`, `source_type`, `parse_status`, and extracted entity fields (host, src_ip, dst_ip, action, severity, message).

9. **Chronological Incident Timeline (`app/api/`, frontend)**
   - Queries SQLite for normalized/adjusted events ordered by UTC timestamp.
   - Supports filtering by source type, IP, host, severity, parse status, keyword, and time window.

10. **Cross-Source Event Correlation (`app/correlation/`)**
    - Groups related events across Linux Syslog, Apache access, and firewall logs using shared attributes (e.g., source IP, host, time proximity windows).
    - Records transparent rule-based correlation reasons so analysts can inspect why events were linked.

11. **Parsing-Gap Analysis (`app/analysis/`)**
    - Tracks parsed vs. malformed/unparsed records per evidence file.
    - Exposes exact line numbers and raw text of failed records so nothing is silently lost.

12. **Manual vs. Automated Triage-Time Comparison (`app/analysis/`)**
    - Compares documented baseline manual triage duration estimates against measured automated ingestion/parsing/timeline build time.
    - Clearly distinguishes measured machine processing times from baseline assumptions.

13. **Synthetic Incident Scenarios (`backend/sample_logs/`)**
    - Houses three self-contained multi-source scenarios (`scenario_1`, `scenario_2`, `scenario_3`) for repeatable hackathon demos, testing clock-offset correction, correlation, and parsing gaps.

14. **PDF Incident-Report Generation (`app/reporting/`)**
    - Uses ReportLab to export structured PDF reports containing incident summary, evidence inventory with SHA-256 digests, integrity check status, applied clock-offset configurations, parsing-gap summary, correlated highlights, and chronological timeline entries.

## 5. Database Schema and Initialization (Phase 2)

TraceGuard uses **SQLite** with **SQLAlchemy 2.x ORM** (`backend/app/database.py`, `backend/app/models.py`, `backend/app/schemas.py`). The default database file is created at `backend/storage/traceguard.db`.

### Initialization Lifecycle
- FastAPI's `lifespan` startup handler calls `ensure_storage_dirs()` followed by `init_db()`.
- `init_db()` runs `Base.metadata.create_all(bind=engine)`, creating missing tables automatically without ever dropping, overwriting, or truncating an existing database.
- On every SQLite connection, `PRAGMA foreign_keys=ON` is executed so foreign-key integrity is enforced at the database layer.
- `check_same_thread=False` is configured for safe use across FastAPI worker threads.
- `get_db()` provides scoped per-request sessions with automatic rollback on `SQLAlchemyError`.
- `GET /api/system/database-status` exposes connectivity, engine dialect, table names, and initialization state without revealing internal filesystem paths.

### Core Tables & Relationships

| Table | Model | Key Constraints & Indexes | Purpose |
| --- | --- | --- | --- |
| `evidence_records` | `EvidenceRecord` | PK `id`; unique/indexed `evidence_id`; unique `stored_filename`; indexed `sha256_hash`, `source_type`; `file_size >= 0` | Preserved raw evidence metadata and integrity baseline. Internal `original_file_path` is omitted from public `EvidenceRecordResponse`. |
| `normalized_events` | `NormalizedEvent` | PK `id`; unique/indexed `event_id`; FK/indexed `evidence_id` (`ON DELETE RESTRICT`); unique `(evidence_id, source_line_number)`; indexed `source_type`, `normalized_timestamp_utc`, `corrected_timestamp_utc`, `event_type`, `severity`, `source_ip`; `source_line_number >= 1` | Standardized events retaining `original_timestamp`, `raw_record`, `normalized_timestamp_utc`, explicit `clock_offset_seconds`, and `corrected_timestamp_utc`. |
| `parsing_gaps` | `ParsingGap` | PK `id`; FK/indexed `evidence_id` (`ON DELETE RESTRICT`); unique `(evidence_id, source_line_number, parser_name)`; indexed `parser_name`; `source_line_number >= 1` | Preserved malformed/unparsed records with failure reason and parser identifier. |
| `source_configurations` | `SourceConfiguration` | PK `id`; unique/indexed `source_name`; indexed `source_type` | Explicit investigator-supplied timezone and `clock_offset_seconds` configuration per source. |
| `custody_actions` | `CustodyAction` | PK `id`; FK/indexed `evidence_id` (`ON DELETE RESTRICT`); indexed `action_type`, `action_timestamp_utc` | Chain-of-custody audit log with `previous_hash` and `current_hash`. |
| `triage_measurements` | `TriageMeasurement` | PK `id`; indexed `scenario_name`; non-negative checks on durations and `missed_events` | Empirical manual vs. automated triage timing and accuracy records (no fabricated defaults). |

```text
evidence_records (1) ──< (N) normalized_events
evidence_records (1) ──< (N) parsing_gaps
evidence_records (1) ──< (N) custody_actions

source_configurations (standalone investigator settings)
triage_measurements   (standalone benchmark measurements)
```

## 6. Evidence Collection & Integrity Verification (Phase 3)

### Ingestion & Storage Strategy (`app/ingestion/collector.py`)
- Uploads enter via `POST /api/evidence/upload` using multipart streaming reads in 1 MiB chunks (`UPLOAD_CHUNK_SIZE_BYTES`), avoiding full in-memory buffering.
- Allowed extensions are `.log`, `.txt`, and `.json`. Uploaded MIME types are never trusted.
- Maximum upload size defaults to 20 MiB (`TRACEGUARD_MAX_UPLOAD_SIZE_BYTES`). Empty and oversized files are rejected and cleaned up immediately.
- Filenames are validated strictly to reject empty names, control characters, drive designators, directory separators, and `..` path traversal sequences.
- Each accepted upload receives a unique `evidence_id` (`EV-<UTCSTAMP>-<HEX>`) and is stored under `backend/storage/originals/<evidence_id><ext>` using atomic no-overwrite placement (`os.link` + unlink fallback to `os.rename` after existence check).
- Source type can be explicitly supplied by the investigator (`linux_syslog`, `apache_access`, `firewall`, `generic`). If omitted, conservative filename matching applies, defaulting to `generic`.
- If database registration fails, newly created target/temp files are unlinked and the transaction is rolled back to avoid orphaned files or records.

### SHA-256 Integrity Fingerprinting (`app/integrity/hashing.py`, `app/integrity/verification.py`)
- SHA-256 digests are calculated in read-only binary mode (`"rb"`) in 1 MiB chunks using Python `hashlib` and stored as lowercase 64-character hex strings.
- On upload, the stored file is re-hashed directly from disk before committing `EvidenceRecord` and the initial `EVIDENCE_COLLECTED` custody action.
- `POST /api/evidence/{evidence_id}/verify` recalculates SHA-256 on the preserved file and compares it in constant time (`hmac.compare_digest`) against the collection-time baseline:
  - Match → `integrity_status = "VERIFIED"`, records `HASH_VERIFIED`.
  - Difference → `integrity_status = "MISMATCH"`, records `HASH_MISMATCH`.
  - Missing/inaccessible file → `integrity_status = "MISSING"`, returns HTTP `404` with no filesystem path leakage.
- The original collection-time `sha256_hash` is **never** overwritten during verification.
- **Forensic caveat:** A SHA-256 digest is an *integrity fingerprint* confirming byte consistency with the stored baseline; it is not proof of authenticity or legal admissibility.

### Chain-of-Custody Logging (`CustodyAction`)
- Actions recorded chronologically: `EVIDENCE_COLLECTED`, `HASH_VERIFIED`, and `HASH_MISMATCH`.
- Because no user authentication is used in this prototype, actions are attributed to the neutral actor `traceguard-system` rather than invented investigator identities.

### Evidence API Endpoints (`app/api/evidence.py`)
- `POST /api/evidence/upload` — Multipart evidence upload (`201 Created`).
- `GET /api/evidence` — Paginated listing with `search` (filename) and `source_type` filters.
- `GET /api/evidence/{evidence_id}` — Safe evidence metadata (no `original_file_path`).
- `POST /api/evidence/{evidence_id}/verify` — Re-hash & compare integrity fingerprint.
- `GET /api/evidence/{evidence_id}/custody` — Chronological custody audit log.

## 7. Multi-Format Log Parsing (Phase 4)

### Backward-Compatible `normalized_events` Extension
Three nullable columns were added safely to `NormalizedEvent` (`backend/app/models.py`) and migrated idempotently on existing SQLite databases inside `init_db()` (`_ensure_backward_compatible_columns()` in `backend/app/database.py`):
- `parser_name` (indexed `VARCHAR(100)`): identifies which parser produced the event.
- `hostname` (indexed `VARCHAR(255)`): stores Syslog host or firewall device name.
- `metadata_json` (`TEXT`): stores JSON-serialized parser-specific fields (`process_name`, `process_id`, `source_port`, `http_method`, `request_path`, `http_protocol`, `status_code`, `response_size`, `referrer`, `user_agent`, `ident`, `action`, `protocol`, `destination_port`, `timestamp_resolution`, etc.) so no extracted detail is discarded. Exposed as decoded `details` on `NormalizedEventResponse`.

### Parser Registry (`app/parsers/registry.py`)
Explicitly maps `source_type` values without guessing:
- `linux_syslog` → `LinuxSyslogParser` (`linux_syslog_parser`)
- `apache_access` → `ApacheAccessLogParser` (`apache_access_parser`)
- `firewall` → `FirewallLogParser` (`firewall_log_parser`)
- `generic` or unknown values raise `UnsupportedSourceTypeError` (HTTP `400`).

### Supported Formats & Limitations
1. **Linux Syslog (`app/parsers/syslog_parser.py`)**
   - Supports RFC3164 (`Mon D[D] HH:MM:SS host proc[pid]: message`) and RFC5424 (`<PRI>1 timestamp host app pid msgid structured-data message`).
   - Classifies `ssh_failed_login`, `ssh_accepted_login`, `ssh_invalid_user`, `session_opened`, `session_closed`, `sudo_activity`, `ssh_event`, and `system_message` neutrally (does not classify every SSH message as an attack).
   - **Timestamp assumption:** RFC3164 timestamps omit year and timezone. `original_timestamp` is kept verbatim, `timezone` stays `None`, and `details.timestamp_resolution = "year_and_timezone_pending"`. No year or UTC assumption is invented.
   - **Limitation:** Does not parse vendor-proprietary multi-line stack traces or non-standard custom syslog headers.
2. **Apache Access Logs (`app/parsers/apache_parser.py`)**
   - Supports Apache Common Log Format (CLF) and Combined Log Format (including referrer and user-agent).
   - Classifies `http_auth_failure` (401), `http_forbidden` (403), `http_not_found` (404), `http_server_error` (5xx), `http_client_error` (other 4xx), `http_login_request` (2xx/3xx login paths), and `http_request` neutrally.
   - **Timestamp assumption:** Preserves full original timestamp string and extracted timezone offset (`+0530`, `-0400`, etc.) without converting to UTC (`timestamp_resolution = "utc_normalization_pending"`).
   - **Limitation:** Does not treat 401/403/404 status codes alone as proof of an attack; custom Apache `LogFormat` layouts are recorded as parsing gaps.
3. **Firewall Logs (`app/parsers/firewall_parser.py`)**
   - Supports TraceGuard's documented format: `<Mon> <D|DD> <HH:MM:SS> <device> <ALLOW|BLOCK|DROP> SRC=<ip> DST=<ip> PROTO=<proto> DPT=<port> [KEY=VALUE ...]`.
   - Validates calendar bounds, action allowlist, IPv4/IPv6 addresses, alphanumeric protocol, and port range `0–65535`.
   - **Timestamp assumption:** Year and timezone are omitted in this format, so `timezone` stays `None` and `details.timestamp_resolution = "year_and_timezone_pending"`.
   - **Limitation:** Does not attempt to support all third-party firewall vendor schemas (Cisco ASA, Palo Alto, Fortinet, etc.).

### Parsing Service, Encoding & Repeat-Safety (`app/ingestion/parser_service.py`)
- Reads preserved evidence strictly in read-only binary mode (`"rb"`). Original evidence bytes, `sha256_hash`, and `CustodyAction` records are never modified.
- Decodes UTF-8 and UTF-8 with BOM (`utf-8-sig`, stripping BOM in memory only on line 1). Lines containing invalid UTF-8 bytes are not dropped; they are stored in `parsing_gaps` using a `latin-1` representation with an explicit failure reason.
- Preserves exact 1-based physical line numbers and raw line text (only trailing `\r\n`/`\n` removed).
- **Repeat-safe reprocessing:** All lines are parsed in memory first; then inside one DB transaction, existing `normalized_events` and `parsing_gaps` rows for that `evidence_id` are deleted and replaced atomically, leaving zero duplicates or stale rows.
- `normalized_timestamp_utc` and `corrected_timestamp_utc` remain `None` until Phase 5.

### Synthetic Sample Scenarios (`backend/sample_logs/`)
- `scenario_1/linux_auth.log` — RFC3164 SSH failed logins, invalid user, accepted publickey login, session open/close, sudo command, and 1 deliberate malformed line (line 8).
- `scenario_2/apache_access.log` — Mixed Common and Combined Apache entries with normal GET, repeated `POST /login` (401/200), 403, 404, and 1 deliberate malformed line (line 7).
- `scenario_3/firewall.log` — Documented firewall format with `ALLOW`, `BLOCK`, and `DROP` entries across TCP/UDP ports (22, 53, 80, 161, 443, 3389) and 1 deliberate malformed line (line 6).
- All sample logs use RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and fictional usernames.

### Parsing API Endpoints (`app/api/parsing.py`)
- `POST /api/parsing/{evidence_id}/parse` — Runs parsing and returns line/event/gap counts, parser name, encoding used, `reprocessed` flag, and neutral `repeated_paths` (for Apache logs).
- `GET /api/parsing/{evidence_id}/events` — Paginated events ordered by `source_line_number` (no filesystem paths exposed).
- `GET /api/parsing/{evidence_id}/gaps` — Paginated parsing gaps with line numbers, raw text, parser name, and failure reason.

## 8. UTC Timestamp Normalization & Clock-Skew Correction (Phase 5)

### Core Components
- `backend/app/normalization/timestamp_normalizer.py` — Pure stdlib (`datetime`, `zoneinfo` + `tzdata`) UTC conversion, DST ambiguity/gap detection, and clock-skew formula.
- `backend/app/normalization/service.py` — Per-evidence configuration persistence, repeat-safe normalization orchestration, status metrics, and paginated event views.
- `backend/app/api/normalization.py` — REST routes under `/api/normalization`.

### Backward-Compatible Schema Extensions
- **`source_configurations`**: Added nullable `evidence_id` (unique FK to `evidence_records.evidence_id`), `reference_year`, and `dst_fold` (`0`, `1`, or `NULL`). Ensures each uploaded evidence file maintains strictly isolated settings; one file's config is never applied to another.
- **`normalization_gaps`** (new dedicated table): Separates timestamp normalization failures from syntax parsing failures (`parsing_gaps`). Records `evidence_id`, `event_id`, `source_line_number`, `original_timestamp`, `stage="timestamp_normalization"`, `failure_code`, and `failure_reason`. Repeat-safe via unique `(evidence_id, event_id)`.

### Format-Specific Normalization Rules
- **Apache Access Logs:** Always converted using the embedded numeric offset (`+0530`, `+0000`, etc.). Investigator-configured timezone never overrides Apache's actual offset.
- **Linux RFC5424 Syslog:** Uses explicit ISO-8601 offset when present; missing/dash timestamps remain unresolved (`missing_timestamp`). Naive RFC5424 timestamps require an explicit configured IANA timezone.
- **Linux RFC3164 Syslog & Firewall Logs:** Yearless timestamps require **both** explicit `reference_year` (`1970–2100`) and valid IANA `timezone` (`Asia/Kolkata`, `UTC`, `Europe/Berlin`, `America/New_York`, etc.). TraceGuard never silently assumes the current year or UTC.

### DST Ambiguity & Nonexistent Local Times
- Uses round-trip `fold=0` / `fold=1` comparisons via `zoneinfo.ZoneInfo`:
  - **Spring-forward nonexistent time** (e.g., `2026-03-08 02:30:00` in `America/New_York`): left unresolved with `failure_code="nonexistent_dst_time"`.
  - **Fall-back ambiguous time** (e.g., `2026-11-01 01:30:00` in `America/New_York`): left unresolved with `failure_code="ambiguous_dst_time"` unless the investigator supplies explicit `dst_fold=0` (first occurrence) or `dst_fold=1` (second occurrence). Never guesses arbitrarily.

### Clock-Skew Correction Definition & Formula
- **Positive offset** means the source system clock is **ahead** of the reference clock.
- **Formula:** `corrected_timestamp_utc = normalized_timestamp_utc - clock_offset_seconds`
- **Example:** `Dec 19 16:00:00` in `Asia/Kolkata` (`reference_year=2026`, `clock_offset_seconds=+120`) → `normalized_timestamp_utc = 2026-12-19T10:30:00Z`, `corrected_timestamp_utc = 2026-12-19T10:28:00Z`.
- **Negative offset** moves the corrected timestamp forward (e.g., `-180` → `10:33:00Z`). Default is `0` (bounds: `-86400` to `+86400` seconds).
- TraceGuard does **not** automatically detect real-world clock skew. All offsets are explicitly investigator-supplied assumptions, **not proof of actual clock time**.
- `original_timestamp`, parser-extracted `timezone`, `raw_record`, original file bytes, and `EvidenceRecord.sha256_hash` are never overwritten.

### Normalization API Endpoints (`app/api/normalization.py`)
- `POST /api/normalization/{evidence_id}/configure` — Save per-evidence timezone, `reference_year`, `clock_offset_seconds`, `dst_fold`, and notes.
- `POST /api/normalization/{evidence_id}/normalize` — Repeat-safe normalization updating timestamps and replacing `normalization_gaps` for that evidence record only.
- `GET /api/normalization/{evidence_id}/status` — Summary counts, active config, and status (`NO_EVENTS`, `PENDING`, `COMPLETED`, `COMPLETED_WITH_GAPS`, `PARTIAL`).
- `GET /api/normalization/{evidence_id}/events` — Paginated view with original timestamp, timezone, normalized UTC, corrected UTC, offset, resolution status, and any unresolved code/reason.

## 9. Unified Incident Timeline & Cross-Source Correlation (Phase 6)

```mermaid
flowchart LR
    A["Evidence Files (originals/)"] --> B["Multi-Format Parsing (Syslog / Apache / Firewall)"]
    B --> C["UTC Normalization & Explicit Clock Offsets"]
    C --> D["Unified Chronological Timeline"]
    D --> E["Cross-Source Correlation Engine"]
    C -. "Unresolved timestamps" .-> F["Separate Unresolved Events View"]
```

### Unified Timeline (`app/correlation/timeline_service.py`)
- Combines resolved events across all uploaded evidence files using database-level SQLAlchemy filtering and pagination.
- **Timestamp priority:** `corrected_timestamp_utc` when available, otherwise `normalized_timestamp_utc` (`COALESCE(corrected_timestamp_utc, normalized_timestamp_utc)`).
- Original unnormalized timestamps are never used for sorting, and unresolved events are strictly excluded from chronological ordering (available separately via `GET /api/timeline/unresolved`).
- Stable tie-breaking order: `(effective_utc, evidence_id, source_line_number, id)`.
- Supports combinable filters: `start_utc`, `end_utc`, `evidence_id`, `source_type`, `event_type`, `severity`, `source_ip`, `destination_ip`, `ip` (matches source or destination), `username`, `hostname`, and free-text `search`.
- `GET /api/timeline/summary` computes descriptive counts across evidence and events via SQL aggregates (no double-counting, no attack verdicts).

### Cross-Source Correlation Engine (`app/correlation/correlation_engine.py`)
Computes deterministic, explainable observations directly from stored events (no extra persistence table that could go stale on re-parsing/re-normalizing). Correlation IDs are SHA-256 hashes of rule + IP + window + sorted event IDs so repeated calls return identical results.

1. **`shared_source_ip`**: Groups events sharing the same `source_ip` across >= 2 distinct evidence files or source types.
2. **`shared_ip_time_proximity`**: Groups resolved-timestamp events sharing the same `source_ip` into clusters where consecutive timestamps lie within `time_window_seconds` (min `30`, default `300`, max `3600`) across >= 2 distinct evidence files or source types. Unresolved events are excluded.
3. **`event_sequence_observation`**: Identifies descriptive chronological sequences for the same `source_ip`:
   - Multiple SSH failures followed by an accepted SSH login.
   - Multiple HTTP 401 responses followed by an HTTP 2xx/3xx response.
   - Firewall `BLOCK`/`DROP` followed by cross-source activity within `time_window_seconds`.

### Limitations & Investigative Caveats
- IP-based correlation can be affected by NAT, shared gateways, DHCP reassignment, or spoofed source addresses.
- `match_strength` (`high` / `medium`) measures **rule-match strength only**, never the probability of an attack.
- Events are never correlated solely on `username`.
- Co-occurrence and event sequences do **not** prove compromise or malicious intent.

### Phase 6 API Endpoints (`app/api/timeline.py`)
- `GET /api/timeline` — Filtered, paginated unified chronological timeline.
- `GET /api/timeline/summary` — Descriptive counts and resolved time span.
- `GET /api/timeline/unresolved` — Events without resolved UTC timestamps plus normalization failure codes/reasons.
- `GET /api/correlation` — Deterministic correlations (`time_window_seconds`, `ip`, `evidence_id`, `rule_name`).
- `GET /api/correlation/{correlation_id}` — One correlation enriched with full traceable underlying event records.

## 10. Synthetic Incident Scenarios & Validation (Phase 7)

See [docs/scenario_guide.md](scenario_guide.md) for the full scenario walkthrough and Mermaid workflow diagram.

- **Module layout:** `backend/app/scenarios/` (`models.py`, `registry.py`, `scenario_service.py`, `fixtures/scenario_1..3/`).
- **Persistence:** `ScenarioRun` (`scenario_runs`) tracks each repeatable execution by unique `run_id`, storing collected `evidence_ids_json`, descriptive status (`PASS`, `PARTIAL`, `NEEDS REVIEW`, `FAILED`), and validation snapshot JSON.
- **No shortcuts:** `prepare_and_run_scenario()` invokes the real Phase 3–6 services (`collect_evidence_upload`, `parse_evidence_record`, `configure_evidence_normalization`, `normalize_evidence_events`, `verify_evidence_integrity`, and `compute_correlations`). Repeated runs create separate `run_id`s and separate `evidence_id`s without overwriting prior runs or modifying fixtures.
- **Validation:** Compares actual database state scoped strictly to the run's `evidence_ids` against independent ground-truth expectations (events, expected parsing gaps, UTC ordering checks, correlations, and SHA-256 verification). Never labels any scenario as a "confirmed attack" or "confirmed compromise".
- **API routes (`app/api/scenarios.py`):** `GET /api/scenarios`, `GET /api/scenarios/{scenario_id}`, `POST /api/scenarios/{scenario_id}/prepare`, `GET /api/scenarios/runs`, `GET /api/scenarios/runs/{run_id}`, `GET /api/scenarios/runs/{run_id}/results`.

## 11. Parsing-Gap Analytics & Triage-Time Evaluation (Phase 8)

See [docs/evaluation_methodology.md](evaluation_methodology.md) for formulas, fairness rules, and the Mermaid evaluation pipeline diagram.

- **Gap Analytics (`backend/app/analytics/gap_analytics.py`):** Uses SQLite SQL aggregates to summarize parsing gaps separately from normalization gaps, compute zero-safe percentages, break down counts by `source_type`, `parser_name`, category, and `error_code`, and serve searchable paginated details without exposing filesystem paths.
- **Triage Evaluation (`backend/app/analytics/triage_evaluation.py`):** Defines `task_scenario_1..3` derived directly from Phase 7 fixtures, validates and scores manual/assisted submissions appended to the extended `TriageMeasurement` table (keeping `is_test_data` separated by default), and computes honest comparisons preserving negative time savings and small-sample warnings.
- **API routes (`app/api/analytics.py`):**
  - `GET /api/analytics/gaps/summary`, `/by-source`, `/by-category`, `/details`
  - `GET /api/analytics/triage/tasks`, `GET|POST /api/analytics/triage/measurements`, `GET /api/analytics/triage/comparison`, `GET /api/analytics/triage/comparison/{task_id}`

## 12. Frontend Architecture (Phase 9)

Built with **React 18**, **Vite 6**, **React Router 7**, **Tailwind CSS v4**, and **Recharts 2** (zero extra packages added beyond Phase 1).

- `frontend/src/services/api.js` — Centralized API client targeting `/api` (proxied to `http://127.0.0.1:8000` in dev; optional `VITE_API_BASE_URL` override), including chunked `XMLHttpRequest` upload progress and consistent FastAPI error parsing.
- `frontend/src/components/` — `Layout.jsx` (collapsible dark SOC sidebar, mobile drawer, live backend status pill, refresh trigger), `Icons.jsx`, `StatusBadge.jsx`, `ToastContext.jsx`, and `FeedbackStates.jsx` (`LoadingState`, `EmptyState`, `ErrorBanner`, `StatCard`, `ConfirmDialog`).
- **Routes (`frontend/src/pages/`):**
  - `/dashboard` (`DashboardPage.jsx`) — Live KPI summary cards, 4 Recharts charts backed exclusively by real API data, and recent evidence table.
  - `/evidence` (`EvidencePage.jsx`) — Drag-and-drop upload, searchable/filterable paginated table, detail inspector (metadata, SHA-256 copy + caveat, verify, parse, explicit normalization config form, normalize, events, parsing gaps, and custody log).
  - `/timeline` (`TimelinePage.jsx`) — 11 combinable filters, expandable event rows showing `corrected UTC` vs `normalized UTC`, separate Unresolved Timestamps tab, and Cross-Source Correlations tab with traceable event inspection.
  - `/scenarios` (`ScenariosPage.jsx`) — Scenario catalogue, objectives, evidence specs, safe execution button (disabled while running), run history, and ground-truth validation report (`PASS` / `PARTIAL` / `NEEDS REVIEW`).
  - `/analytics` (`AnalyticsPage.jsx`) — Separate parsing-gap vs. normalization-gap KPIs (`N/A` on zero denominator), per-source/per-parser metrics, category breakdowns, and searchable paginated gap details.
  - `/analytics/triage` (`TriagePage.jsx`) — Standardized task guide, measurement submission form, comparison cards respecting `include_test_data=false` by default, and measurement history distinguishing `HUMAN` vs. `TEST DATA`.

## 13. PDF Incident Report Generation (Phase 10)

See [docs/report_generation.md](report_generation.md) for the complete section breakdown, storage guarantees, and API examples.

- **Package layout:** `backend/app/reporting/` (`report_models.py`, `report_service.py`, `pdf_generator.py`).
- **Persistence:** `GeneratedReport` (`generated_reports`) stores safe report metadata, scope counts, `stored_filename`, `pdf_sha256`, and `file_size_bytes`.
- **Rendering:** ReportLab Platypus with custom running header/footer (`Page X of Y`), repeating table headers, full wrapped 64-char SHA-256 fingerprints, strict XML escaping, separate unresolved/parsing/normalization sections, investigator notes callout, and NIST SP 800-86 reference.
- **Security:** Unique `RPT-<UTCSTAMP>-<HEX>` IDs validated via regex, atomic no-overwrite writes under `backend/storage/processed/reports/`, zero internal filesystem paths exposed, and original evidence completely untouched.
- **API routes (`app/api/reports.py`):** `POST /api/reports/generate`, `GET /api/reports`, `GET /api/reports/{report_id}`, `GET /api/reports/{report_id}/download`.
- **Frontend:** `/reports` (`frontend/src/pages/ReportsPage.jsx`) integrated into sidebar navigation and `api.js`.

## 14. Key Engineering Constraints

| Constraint | Design Enforcement |
| --- | --- |
| Byte-for-byte evidence preservation | Raw uploads are streamed directly to `storage/originals/` and opened read-only during parsing. |
| Raw data & timestamp retention | Both `raw_record` and `original_timestamp` are stored permanently alongside normalized UTC fields. |
| Explicit clock offsets only | Offsets require explicit investigator input; no hidden "auto-skew" heuristics. |
| Complete provenance | Every normalized event carries `evidence_id` and `source_line_number`. |
| No silent drops | Malformed/unparsed lines are saved with status and raw content for gap analysis. |
| Local & zero-cost stack | SQLite + local disk + Python stdlib/OSS packages + ReportLab; no paid APIs or external AI. |
