# TraceGuard Evaluation Methodology

This document explains how TraceGuard measures **parsing-gap quality** and **manual vs. TraceGuard-assisted triage efficiency** honestly, reproducibly, and without fabricated metrics.

## Analytics & Evaluation Pipeline

```mermaid
flowchart LR
    A["Processed Evidence"] --> B["Parsing Gaps (parsing_gaps)"]
    A --> C["Normalized Events"]
    C --> D["Normalization Gaps (normalization_gaps)"]
    B --> E["Gap Analytics API (/api/analytics/gaps/*)"]
    D --> E
    C --> F["TraceGuard-Assisted Workflow"]
    G["Raw Synthetic Logs"] --> H["Manual Investigation Baseline"]
    F --> I["Scored Triage Measurements"]
    H --> I
    I --> J["Comparison API (/api/analytics/triage/comparison)"]
```

---

## 1. Parsing Gaps vs. Normalization Gaps

TraceGuard keeps these two gap tables strictly separate:

- **Parsing gaps (`parsing_gaps`)**: Lines that failed syntax/encoding extraction during Phase 4 (e.g., malformed structure, invalid UTF-8 bytes, unsupported format).
- **Normalization gaps (`normalization_gaps`)**: Lines that parsed cleanly into `normalized_events` but could not be converted to UTC during Phase 5 (e.g., missing year/timezone, invalid calendar date, ambiguous or nonexistent DST local time).

Normalization failures are **never** counted as parsing failures.

## 2. Gap Categories

- **Parsing categories** (derived from `failure_reason`):
  - `INVALID_ENCODING`
  - `UNSUPPORTED_FORMAT`
  - `INVALID_TIMESTAMP`
  - `MALFORMED_RECORD`
  - `OTHER`
- **Normalization categories** (mapped from `failure_code`):
  - `MISSING_TIMESTAMP`
  - `INVALID_TIMESTAMP`
  - `MISSING_TIMEZONE`
  - `AMBIGUOUS_TIMESTAMP`
  - `NONEXISTENT_LOCAL_TIME`
  - `OTHER`

## 3. Parsing-Gap Formulas & Zero-Denominator Safety

- `total_attempted_records = total_parsed_events + total_parsing_gaps`
- `parsing_success_percentage = (total_parsed_events / total_attempted_records) * 100`
- `gap_percentage = (total_parsing_gaps / total_attempted_records) * 100`
- `normalization_success_percentage = (total_resolved_events / total_parsed_events) * 100`

When a denominator is `0`, the API returns `null` rather than dividing by zero or displaying misleading percentages.

---

## 4. Triage-Time Evaluation

### Standardized Tasks
Three tasks (`task_scenario_1`, `task_scenario_2`, `task_scenario_3`) align directly with the Phase 7 synthetic scenarios. Ground-truth answers are derived from the actual scenario fixtures—never invented.

### Manual Baseline Collection
1. Investigator reviews the **original synthetic log files** directly without TraceGuard's timeline or correlation endpoints.
2. Investigator records `started_at_utc`, `completed_at_utc`, submitted answers, and optional notes via `POST /api/analytics/triage/measurements` with `measurement_mode="manual"`.
3. If no human baseline exists, `/api/analytics/triage/comparison` reports `MISSING_MANUAL_BASELINE` or `NO_MEASUREMENTS`.

### TraceGuard-Assisted Measurement Collection
1. Investigator runs the matching scenario (`POST /api/scenarios/{scenario_id}/prepare`) to obtain a `scenario_run_id`.
2. Investigator uses TraceGuard's timeline and correlation APIs/UI to answer the same standardized questions.
3. Elapsed wall-clock investigation time is recorded with `measurement_mode="assisted"` and the matching `scenario_run_id`. Backend processing time alone is **not** counted as human triage time.

### Comparison & Accuracy Formulas
- `elapsed_seconds = completed_at_utc - started_at_utc` (strictly `> 0`)
- `accuracy_percentage = (correct_answers / total_scored_answers) * 100`
- `time_saved_seconds = manual_avg_seconds - assisted_avg_seconds`
- `time_saved_percentage = ((manual_avg_seconds - assisted_avg_seconds) / manual_avg_seconds) * 100`

### Honesty & Fairness Rules
- **Negative time savings are preserved** if assisted investigation takes longer.
- Only equivalent `task_id` entries are compared.
- Synthetic test submissions set `is_test_data=true` and are **excluded by default** from comparisons (`include_test_data=false`) so test entries never impersonate human study data.
- Small sample sizes (`n < 5`) display an explicit warning not to generalize statistically.
- No performance improvement should be claimed without real recorded human measurements.
