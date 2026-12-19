# TraceGuard Architecture

**Project Title:** Incident Timeline and Evidence Collection for Small Teams  
**Status:** Phase 3 — Evidence Collection & SHA-256 Integrity Verification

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

## 7. Key Engineering Constraints

| Constraint | Design Enforcement |
| --- | --- |
| Byte-for-byte evidence preservation | Raw uploads are streamed directly to `storage/originals/` and opened read-only during parsing. |
| Raw data & timestamp retention | Both `raw_record` and `original_timestamp` are stored permanently alongside normalized UTC fields. |
| Explicit clock offsets only | Offsets require explicit investigator input; no hidden "auto-skew" heuristics. |
| Complete provenance | Every normalized event carries `evidence_id` and `source_line_number`. |
| No silent drops | Malformed/unparsed lines are saved with status and raw content for gap analysis. |
| Local & zero-cost stack | SQLite + local disk + Python stdlib/OSS packages + ReportLab; no paid APIs or external AI. |
