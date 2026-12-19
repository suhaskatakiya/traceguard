# TraceGuard — Security Posture and Known Limitations

**Phase 11 Integration Testing & Security Hardening Review**

TraceGuard is a lightweight, local-first Digital Forensics and Incident Response (DFIR) prototype built for small teams and hackathon demonstration. This document records the security controls verified in Phase 11, defects fixed, real performance measurements, and explicit remaining limitations.

## 1. Security Controls Implemented and Verified

- **Evidence Preservation & No-Overwrite Storage** (`backend/app/ingestion/collector.py`):
  - Allowed extensions restricted to `.log`, `.txt`, and `.json`; uploaded MIME types are not trusted.
  - Configurable maximum upload size (default 20 MiB); empty files rejected.
  - Filename validation rejects traversal sequences (`..`), directory separators (`/` and `\`), drive designators (`:`), control characters, and literal/encoded null bytes (`%00`).
  - Uploaded bytes are streamed to a temporary file, fsynced, finalized atomically without overwriting existing files, and re-hashed directly from disk to verify write fidelity.
- **Cryptographic Integrity Verification** (`backend/app/integrity/`):
  - Read-only chunked SHA-256 hashing (`hashlib.sha256`) and constant-time comparison (`hmac.compare_digest`).
  - Baseline hashes stored at collection time are never overwritten during verification, parsing, normalization, or report generation.
  - Tampered files are flagged `MISMATCH` and recorded in `custody_actions` with both baseline and recalculated hashes.
- **API & Input Security** (`backend/app/main.py`, `backend/app/api/`, `backend/app/schemas.py`):
  - Parameterized SQLAlchemy ORM queries across all search and filter paths, with LIKE wildcard escaping (`\`, `%`, `_`).
  - Strict report ID validation (`^RPT-\d{14}-[0-9A-F]{8}$`) and repository-containment checks preventing path traversal.
  - Bounded pagination (`page >= 1`, `page_size <= 100` or `200` per route), correlation window bounds (`30–3600s`), and report `evidence_ids` list bound (`max_length=500`).
  - Least-privilege CORS methods (`GET`, `POST`, `OPTIONS`) and headers (`Content-Type`, `Accept`).
  - Defensive HTTP headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: private, no-store` on `/api/` responses.
  - Safe global unhandled-exception handler returning `{"detail": "Internal server error."}` without stack traces or internal filesystem paths.
  - Zero internal absolute filesystem paths exposed in public API responses or generated PDF artifacts.
- **Database Reliability** (`backend/app/database.py`, `backend/app/ingestion/parser_service.py`):
  - SQLite `PRAGMA foreign_keys=ON` and `PRAGMA busy_timeout=5000`.
  - Idempotent `init_db()` and backward-compatible additive column checks without resetting existing data.
  - Atomic re-parse transactions clear stale `NormalizedEvent`, `ParsingGap`, and `NormalizationGap` rows together.

## 2. Phase 11 Defects Found and Fixed

1. **Stale `NormalizationGap` rows on re-parse** (`backend/app/ingestion/parser_service.py`): Re-parsing deleted old `NormalizedEvent` and `ParsingGap` rows but left stale `NormalizationGap` rows. Fixed to delete all three within the same transaction.
2. **Duplicate `evidence_ids` double-counting in reports** (`backend/app/reporting/report_service.py`): Passing duplicate IDs in `POST /api/reports/generate` could double-count timeline events, unresolved rows, and gap totals. Fixed via order-preserving deduplication (`dict.fromkeys`).
3. **Unbounded `evidence_ids` list in `ReportGenerateRequest`** (`backend/app/schemas.py`): Added `max_length=500`.
4. **SQLite busy timeout missing** (`backend/app/database.py`): Added `PRAGMA busy_timeout=5000` and aligned the pragma helper docstring with its actual behavior.
5. **Overly permissive CORS & missing security headers / safe exception handler** (`backend/app/main.py`): Tightened CORS, added defensive headers, and added a safe JSON 500 handler.
6. **Exception type name leaked in scenario preparation error** (`backend/app/api/scenarios.py`): Logged full error server-side and returned a generic safe message.
7. **Missing rollback guard & accuracy denominator edge case** (`backend/app/analytics/triage_evaluation.py`): Added rollback on `SQLAlchemyError` and averaged non-null `investigation_accuracy` values by `len(values)`.

## 3. Measured Synthetic Performance (Local Windows Environment)

From `backend/tests/test_pdf_stress_and_perf.py` (`test_controlled_synthetic_performance_2000_lines`) on a 2,000-line synthetic firewall log (1,990 valid events, 10 malformed lines):

| Operation | Measured Duration | Notes |
| --- | --- | --- |
| Log parsing (2,000 lines) | `0.750s` | 1,990 events + 10 gaps persisted in one transaction |
| UTC normalization (1,990 events) | `0.448s` | `UTC`, reference year `2026`, offset `0s` |
| Unified timeline query (`page_size=50`) | `0.028s` | Indexed SQL query & pagination |
| Correlation engine (`window=300s`) | `0.304s` | Deterministic in-process rule evaluation |
| PDF report generation (1,990 events) | `17.894s` | `291,303` bytes (ReportLab Platypus table layout) |

*Note:* ReportLab's single multi-page table layout becomes noticeably slower above ~1,000–2,000 rows; scoping large investigations by UTC time range or selected evidence IDs keeps PDF generation responsive.

## 4. Remaining Known Limitations

- **No authentication or multi-user authorization:** TraceGuard is designed for single-investigator local or hackathon use on loopback (`127.0.0.1`). Do not expose it directly to untrusted networks or the public internet without adding authentication, TLS, and access control.
- **Local SQLite storage:** Not intended for high-concurrency distributed deployments or multi-node write scaling.
- **No live endpoint monitoring or automated response:** TraceGuard analyzes collected log files only; it performs no endpoint takeover, malware removal, or live containment.
- **No automatic discovery of clock skew:** Clock offsets are strictly investigator-supplied assumptions, not empirically verified NTP offsets.
- **No forensic certification or legal admissibility guarantee:** SHA-256 fingerprints verify byte-level consistency against the collection-time baseline only; they do not by themselves prove original source authenticity, provenance, or court admissibility.
- **Rule-based correlations are not attack verdicts:** Correlation groupings and `match_strength` labels reflect deterministic matching criteria only—not proof of malicious activity or confirmed compromise.
- **Synthetic scenario data:** Built-in scenarios (`scenario_1`, `scenario_2`, `scenario_3`) use synthetic logs and IPs; they are not real-world incident evidence.
- **PDF detail caps and fonts:** Gap detail tables in PDFs are capped at 200 entries per gap type, and built-in ReportLab `Helvetica`/`Courier` fonts target Latin-1 characters.
- **Automated browser visual check:** Chrome remote debugging (`DevToolsActivePort`) was unavailable in this environment, so frontend integration checks were verified via Vite production build and live HTTP probes rather than interactive screenshots.
