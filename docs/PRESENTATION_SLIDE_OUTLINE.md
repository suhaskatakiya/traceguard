# TraceGuard — Presentation Slide Outline (10 Slides)

Concise outline for the final hackathon pitch (no PowerPoint file generated).

---

### Slide 1 — Title & Team Introduction
- **Title:** TraceGuard — Incident Timeline & Evidence Collection for Small Teams
- **Bullets:**
  - Lightweight, local-first Digital Forensics & Incident Response (DFIR) prototype
  - Team name, members, roles, and hackathon track
  - Built in 2 days with zero paid APIs or external cloud lock-in
- **Recommended Visual:** Dark navy title banner with TraceGuard shield logo and tagline.

### Slide 2 — Problem Statement
- **Title:** Why Small Teams Struggle With Incident Logs
- **Bullets:**
  - Raw logs scattered across Linux, web servers, and firewalls with no enterprise SIEM
  - Editing or renaming files carelessly risks altering original evidence
  - Mixed formats, yearless Syslog entries, differing timezones, DST rules, and skewed host clocks break timelines
  - Ad-hoc scripts silently drop malformed lines, hiding investigative blind spots
- **Recommended Visual:** Three-column problem graphic (Fragmented Evidence · Broken Timelines · Silent Gaps).

### Slide 3 — Proposed Solution
- **Title:** TraceGuard: Evidence-First Log Triage
- **Bullets:**
  - Preserve original evidence byte-for-byte with SHA-256 baseline fingerprints
  - Parse multi-format logs while capturing malformed records as explicit gaps
  - Normalize timestamps to UTC with explicit investigator-supplied clock offsets
  - Provide unified chronological timeline, explainable correlations, and PDF reports
- **Recommended Visual:** Simple 6-stage linear flow diagram (Collect → Verify → Parse → Normalize → Correlate → Report).

### Slide 4 — System Architecture
- **Title:** Modular, Local-First Architecture
- **Bullets:**
  - **Frontend:** React 18 + Vite + Tailwind CSS + Recharts (7 investigation pages)
  - **Backend:** Python 3.13 + FastAPI + Pydantic v2 (strict validation, security headers, least-privilege CORS)
  - **Storage:** SQLite (SQLAlchemy 2.x, 9 tables, FK enforcement) + immutable `storage/originals/` and `storage/processed/reports/`
  - **Zero external dependencies:** `hashlib`, `hmac`, `re`, `datetime`, `zoneinfo`, `tzdata`, ReportLab
- **Recommended Visual:** Architecture diagram from `docs/FINAL_PROJECT_DOCUMENTATION.md` Section 6.

### Slide 5 — Evidence Collection & Integrity
- **Title:** Byte-for-Byte Preservation & Chain of Custody
- **Bullets:**
  - Strict validation: `.log`/`.txt`/`.json` allowlist, 20 MiB cap, traversal & null-byte blocking
  - Streaming 1 MiB chunk writes, `fsync`, atomic no-overwrite storage
  - Constant-time SHA-256 verification (`VERIFIED` / `MISMATCH` / `MISSING`)
  - Baseline hashes never overwritten; audit actions logged in `custody_actions`
  - Caveat: SHA-256 proves byte consistency, not source authenticity or legal admissibility
- **Recommended Visual:** Screenshot/mockup of the Evidence detail inspector showing SHA-256 hash and `Custody History` tab.

### Slide 6 — Parsing & UTC Timestamp Normalization
- **Title:** Multi-Format Parsing & Honest Clock-Skew Handling
- **Bullets:**
  - Parsers: Linux Syslog (RFC3164/5424), Apache Common/Combined, documented Firewall format
  - Repeat-safe re-parsing clears stale events, parsing gaps, and normalization gaps atomically
  - Embedded offsets take precedence; yearless logs require explicit reference year + IANA timezone
  - Formula: `corrected_utc = normalized_utc - clock_offset_seconds` (investigator-supplied only)
  - Ambiguous/nonexistent DST times flagged as explicit `normalization_gaps`
- **Recommended Visual:** Side-by-side timestamp example (`Dec 19 15:59:45 IST`, `+120s` offset → `10:29:45Z` normalized → `10:27:45Z` corrected).

### Slide 7 — Unified Timeline & Cross-Source Correlation
- **Title:** Searchable Timeline & Rule-Based Observations
- **Bullets:**
  - 11 combinable database filters + pagination + expandable raw records
  - Unresolved timestamps quarantined separately from chronological sorting
  - 3 deterministic correlation rules (`shared_source_ip`, `shared_ip_time_proximity`, `event_sequence_observation`)
  - Configurable 30–3600s proximity window; deterministic SHA-256 correlation IDs
  - Explicitly framed as descriptive observations—never confirmed attack verdicts
- **Recommended Visual:** Diagram/screenshot of the Timeline page showing `[corrected UTC]` rows aligned across sources.

### Slide 8 — Synthetic Scenarios & Evaluation Framework
- **Title:** Three Reproducible Scenarios & Honest Evaluation
- **Bullets:**
  - **Scenario 1:** SSH Brute-Force & Suspicious Login (`Asia/Kolkata`, `+120s` firewall offset)
  - **Scenario 2:** Web App Attack Indicators (Apache `+0530` + Firewall)
  - **Scenario 3:** Suspicious Network Activity (3 timezones: Berlin `+60s`, UTC, IST)
  - Parsing gaps vs. normalization gaps tracked separately (null-safe denominators)
  - 3 standardized triage tasks exclude `is_test_data=true` from real comparisons by default
- **Recommended Visual:** Scenario validation summary card (`PASS` badges + gap metrics).

### Slide 9 — Verified Results, Benchmarks & Limitations
- **Title:** What We Verified — And What Remains Out of Scope
- **Bullets:**
  - **Tests:** 105 passed, 0 failed, 1 non-blocking warning; frontend build 0 warnings; 7/7 SPA routes & 17/17 API endpoints HTTP 200
  - **2,000-line synthetic benchmark:** Parse `0.750s`, Normalize `0.448s`, Timeline query `0.028s`, Correlation `0.304s`, PDF `17.894s`
  - **Key limitations:** Local loopback prototype (no auth/RBAC), single-node SQLite, no live endpoint control, investigator-supplied clock offsets, synthetic scenarios only
- **Recommended Visual:** Clean horizontal bar chart of measured pipeline timings (clearly labeled *synthetic software benchmark*).

### Slide 10 — Conclusion & Future Scope
- **Title:** Ready for Small-Team Triage — Roadmap Ahead
- **Bullets:**
  - TraceGuard delivers an auditable, end-to-end DFIR workflow aligned with **NIST SP 800-86**
  - **Next steps:** Authentication/RBAC & TLS, PostgreSQL & async workers, faster large-timeline PDF summary modes, Unicode PDF fonts, Windows/JSON/Nginx parsers, and real human triage studies (`n >= 5`)
  - Live Q&A / Repository link (`https://github.com/aiori-hackathon`)
- **Recommended Visual:** Closing slide with NIST SP 800-86 citation and key demo takeaways.
