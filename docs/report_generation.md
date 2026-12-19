# TraceGuard PDF Incident Report Generation

TraceGuard generates professional, multi-page PDF incident reports using **ReportLab Platypus** (`reportlab`), populated strictly from live SQLite investigation records via the existing Phase 3–8 services.

## Report Sections

1. **Cover Page** — TraceGuard branding, report title, unique Report ID (`RPT-<UTCSTAMP>-<HEX>`), scenario/scope metadata, generated UTC timestamp, report status, and triage-aid caveat banner.
2. **Table of Contents** — Numbered section guide.
3. **Executive Summary** — Evidence files examined, parsed/resolved/unresolved counts, parsing vs. normalization gap totals, correlation count, and integrity verification summary (descriptive language only).
4. **Investigation Details & Scope** — Scenario run ID/name, investigation objectives, source types, resolved UTC date range, and active filters.
5. **Evidence Inventory** — Repeating-header table with Evidence ID, filename, source type, size, collection timestamp, full wrapped 64-char SHA-256 fingerprint, and integrity status (`VERIFIED`, `COLLECTED (unverified)`, `MISMATCH`, `MISSING`). Failed or unverified files are never silently omitted; internal filesystem paths are never exposed.
6. **Unified Chronological Incident Timeline** — Repeating-header table labeled `[C] corrected UTC` or `[N] normalized UTC`, with a **separate Unresolved Timestamps subsection** (`4.1`) when `include_unresolved=true`.
7. **Cross-Source Correlation Observations** — Correlation ID, rule name, match strength, shared IP, UTC span, event count, related evidence IDs, and explicit rule-based observation disclaimer.
8. **Parsing & Normalization Gap Analysis** — Strictly separate `6.1 Parsing Gaps` and `6.2 Normalization Gaps` tables with categories, codes, reasons, and raw records.
9. **Investigator Notes** — Human-authored notes clearly separated from automated system observations (safely XML-escaped for ReportLab).
10. **Methodology, Assumptions & Limitations** — Documents preservation, SHA-256 caveat, investigator-supplied clock offsets, rule-based correlation limits, synthetic scenarios, triage-aid scope (not forensic certification), and references **NIST SP 800-86** (`https://csrc.nist.gov/pubs/sp/800/86/final`).

## API Endpoints

- `POST /api/reports/generate` (`201 Created`) — Generate and store a PDF report.
- `GET /api/reports` — List generated reports (newest first).
- `GET /api/reports/{report_id}` — Safe metadata lookup (no internal paths).
- `GET /api/reports/{report_id}/download` — Download PDF (`application/pdf`).

## Storage & Security Behavior

- Reports are stored under `backend/storage/processed/reports/<report_id>.pdf` using atomic no-overwrite writes.
- Report IDs are strictly validated (`^RPT-\d{14}-[0-9A-F]{8}$`) to prevent path traversal.
- User-supplied output paths are never accepted, and absolute filesystem paths are never exposed in API responses or PDF text.
- Each generated PDF records its own `pdf_sha256` fingerprint in `generated_reports`.
- Original evidence files and their baseline SHA-256 hashes are never modified.

## Known Limitations

- Dynamic gap detail tables currently include up to the first 200 parsing gaps and 200 normalization gaps per report scope (summary counts always reflect the full total).
- ReportLab uses built-in Helvetica/Courier fonts for maximum portability (non-Latin Unicode glyphs outside Latin-1 may render as replacement characters).
- Generated PDFs are triage aids, not legally certified forensic reports.

## PowerShell Example

```powershell
$rpt = Invoke-RestMethod -Method Post "http://127.0.0.1:8000/api/reports/generate" `
  -ContentType "application/json" `
  -Body '{"title":"Scenario 1 Investigation Report","include_unresolved":true,"investigator_label":"Analyst Demo","investigator_notes":"Reviewed firewall offset assumption."}'

Invoke-WebRequest "http://127.0.0.1:8000/api/reports/$($rpt.report_id)/download" `
  -OutFile "traceguard-$($rpt.report_id).pdf"
```
