# TraceGuard Architecture

**Project Title:** Incident Timeline and Evidence Collection for Small Teams  
**Status:** Phase 1 — Initialized Skeleton & Architecture Baseline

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
│   │   ├── api/            # FastAPI routers (Phase 1: /api/health)
│   │   ├── ingestion/      # Evidence intake and immutable file storage
│   │   ├── integrity/      # SHA-256 hashing and verification
│   │   ├── parsers/        # Regex parsers for Syslog, Apache, Firewall
│   │   ├── normalization/  # UTC conversion, explicit clock offsets, event schema
│   │   ├── correlation/    # Cross-source event correlation rules
│   │   ├── analysis/       # Parsing-gap metrics and triage-time comparison
│   │   ├── reporting/      # ReportLab PDF generation
│   │   ├── config.py       # Paths, DB URL, CORS settings
│   │   └── main.py         # FastAPI entry point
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

## 5. Key Engineering Constraints

| Constraint | Design Enforcement |
| --- | --- |
| Byte-for-byte evidence preservation | Raw uploads are streamed directly to `storage/originals/` and opened read-only during parsing. |
| Raw data & timestamp retention | Both `raw_record` and `original_timestamp` are stored permanently alongside normalized UTC fields. |
| Explicit clock offsets only | Offsets require explicit investigator input; no hidden "auto-skew" heuristics. |
| Complete provenance | Every normalized event carries `evidence_id` and `source_line_number`. |
| No silent drops | Malformed/unparsed lines are saved with status and raw content for gap analysis. |
| Local & zero-cost stack | SQLite + local disk + Python stdlib/OSS packages + ReportLab; no paid APIs or external AI. |
