# TraceGuard Scenario Guide

All scenarios in TraceGuard use **100% synthetic, fictional log data** with RFC 5737 / RFC 1918 documentation/private IP addresses and fictional usernames. They contain no real personal data, credentials, or live targets.

## End-to-End Scenario Workflow

```mermaid
flowchart LR
    A["Scenario Selection"] --> B["Evidence Preparation (fixtures/)"]
    B --> C["Evidence Collection & SHA-256"]
    C --> D["Multi-Format Parsing"]
    D --> E["UTC Normalization & Offsets"]
    E --> F["Unified Timeline"]
    F --> G["Cross-Source Correlation"]
    G --> H["Ground-Truth Scenario Validation"]
```

Every call to `POST /api/scenarios/{scenario_id}/prepare` generates a unique `run_id` (`RUN-<UTCSTAMP>-<HEX>`), feeds the immutable fixture files through the **real** Phase 3–6 services (`collect_evidence_upload` → `parse_evidence_record` → `configure_evidence_normalization` → `normalize_evidence_events` → `verify_evidence_integrity`), and validates actual stored database state against independent ground-truth expectations. Original fixtures are never altered, and repeated runs never overwrite prior runs.

---

## Scenario 1 — SSH Brute-Force and Suspicious Login (`scenario_1`)

- **Difficulty:** `intermediate`
- **Synthetic Evidence Files:**
  - `s1_linux_auth.log` (`linux_syslog`, `timezone="Asia/Kolkata"`, `reference_year=2026`, `clock_offset_seconds=0`, 1 deliberate malformed line at line 9)
  - `s1_firewall.log` (`firewall`, `timezone="Asia/Kolkata"`, `reference_year=2026`, `clock_offset_seconds=120`)
- **Expected Observations:**
  - Three failed SSH logins (`admin`, `admin`, `root`) and one invalid-user attempt (`backup_svc`) from `192.168.1.50`.
  - Subsequent accepted SSH login and `sudo` command by `ops_demo`.
  - Firewall `BLOCK` shifted from `10:29:45Z` raw to `10:27:45Z` corrected (preceding the first SSH failure at `10:28:00Z`).
  - `shared_source_ip`, `shared_ip_time_proximity`, and `event_sequence_observation` correlations for `192.168.1.50`.
  - One expected parsing gap at line 9 of `s1_linux_auth.log`.

## Scenario 2 — Web Application Attack Indicators (`scenario_2`)

- **Difficulty:** `intermediate`
- **Synthetic Evidence Files:**
  - `s2_apache_access.log` (`apache_access`, embedded `+0530` offset retained directly, 1 deliberate malformed line at line 9)
  - `s2_firewall.log` (`firewall`, `timezone="Asia/Kolkata"`, `reference_year=2026`, `clock_offset_seconds=0`)
- **Expected Observations:**
  - Three HTTP `401` `POST /login` responses from `203.0.113.45`.
  - Two HTTP `403` responses (`/admin/export?format=csv` and SQL-like query parameter) and one `404` probe (`/wp-config.php.bak`).
  - Subsequent HTTP `200` `POST /login` for `web_demo`.
  - Firewall `ALLOW` (`10:30:55Z`) preceding the first `401` (`10:31:05Z`) and `BLOCK` (`10:32:25Z`).
  - One expected parsing gap at line 9 of `s2_apache_access.log`.

## Scenario 3 — Suspicious Network Activity (`scenario_3`)

- **Difficulty:** `beginner`
- **Synthetic Evidence Files (3 distinct timezones):**
  - `s3_firewall.log` (`firewall`, `timezone="Europe/Berlin"` `+01:00`, `reference_year=2026`, `clock_offset_seconds=60`, 1 deliberate malformed line at line 6)
  - `s3_apache_access.log` (`apache_access`, embedded `+0000` UTC offset)
  - `s3_linux_auth.log` (`linux_syslog`, `timezone="Asia/Kolkata"` `+05:30`, `reference_year=2026`, `clock_offset_seconds=0`)
- **Expected Observations:**
  - Two firewall `BLOCK` events, one `DROP`, and one `ALLOW` for `192.0.2.88`.
  - Cross-timezone alignment placing Berlin (`10:29:10Z` corrected), UTC (`10:30:25Z`), and IST (`10:30:50Z`) records accurately on one UTC timeline.
  - High match-strength shared-IP correlation across all three source types for `192.0.2.88`.
  - One expected parsing gap at line 6 of `s3_firewall.log`.

---

## Validation Method & Status Labels

Ground-truth validation (`GET /api/scenarios/runs/{run_id}/results`) evaluates actual stored database rows and correlations scoped strictly to that run's `evidence_ids`:

- **`PASS`**: All expected events found, 0 missing, parsing gap count matches expected exactly, 0 unresolved timestamps, all timestamp ordering checks pass, all expected correlations found, and all evidence SHA-256 hashes are `VERIFIED`.
- **`PARTIAL`**: Evidence integrity is intact and no unexpected parsing gaps occurred, but one or more expected events, correlations, or timestamp checks are incomplete.
- **`NEEDS REVIEW`**: Any evidence hash mismatch/missing file, unexpected parsing gap count, or zero expected events matched.

> **Important Limitation:** TraceGuard never emits labels such as *"confirmed attack"* or *"confirmed compromise"*. All observations and validation results reflect deterministic data-processing checks on synthetic evidence only.

## Executing Scenarios via PowerShell

```powershell
# List scenario catalogue
Invoke-RestMethod "http://127.0.0.1:8000/api/scenarios"

# Inspect scenario details
Invoke-RestMethod "http://127.0.0.1:8000/api/scenarios/scenario_1"

# Prepare and run a scenario end-to-end (creates a new isolated run_id)
$run = Invoke-RestMethod -Method Post "http://127.0.0.1:8000/api/scenarios/scenario_1/prepare"

# Check run metadata and validation results
Invoke-RestMethod "http://127.0.0.1:8000/api/scenarios/runs/$($run.run_id)"
Invoke-RestMethod "http://127.0.0.1:8000/api/scenarios/runs/$($run.run_id)/results"
```
