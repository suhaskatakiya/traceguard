# TraceGuard — Final Hackathon Demonstration Script (5–7 Minutes)

This script uses **exact** UI navigation links, tab names, and button labels from the TraceGuard React frontend (`http://127.0.0.1:5173`). Confirm both servers are running before starting (`API Online` badge visible in the top-right header).

---

## Pre-Demo Checklist
- Backend running: `http://127.0.0.1:8000` (`/api/health` returns `status: ok`).
- Frontend running: `http://127.0.0.1:5173` (top-right pill shows green `API Online`).
- Sample log ready for optional live upload: `backend\sample_logs\scenario_1\linux_auth.log`.

---

## Step 1 — Introduction & Overview (0:00 – 0:45)
- **Page to open:** Sidebar → **Overview** (`/dashboard`).
- **Action:** Point out the header pill **`API Online`**, the 6 KPI summary cards, and the Recharts visualizations (events by source type, parse outcomes, gap categories, evidence integrity).
- **What appears on screen:** Live counts directly from SQLite (zero hardcoded/fake numbers).
- **What to say:**
  > "Small teams rarely have enterprise SIEMs during security incidents. They inspect raw Linux, web, and firewall logs manually—risking altered evidence, mismatched timezones, and silently ignored malformed lines. TraceGuard solves this locally with byte-for-byte evidence preservation, SHA-256 verification, UTC normalization with explicit clock offsets, cross-source correlation, gap analytics, and PDF incident reports."

## Step 2 — Run Synthetic Scenario 1 End-to-End (0:45 – 1:45)
- **Page to open:** Sidebar → **Scenarios** (`/scenarios`).
- **Action:**
  1. Show the three scenario cards: **`scenario_1`**, **`scenario_2`**, **`scenario_3`**.
  2. Click **Details** on `scenario_1` (SSH Brute-Force and Suspicious Login) to show its objectives and evidence config (`s1_linux_auth.log` and `s1_firewall.log` with `Asia/Kolkata`, `+120s` firewall offset).
  3. Click **Prepare & Run** (if run previously, confirm **Run Again** in the dialog).
  4. Wait for the toast notification confirming the new `RUN-...` ID and `PASS` status, then inspect the **Validation Report** panel.
- **What appears on screen:** Expected events (`FOUND`), correlation checks (`MATCHED`), timestamp ordering checks (`PASS`), parsing gap count (`1/1`, unexpected `0`), and `SHA-256 Evidence Integrity` cards with **`VERIFIED`** badges and **Re-verify** buttons.
- **What to say:**
  > "Notice that `Prepare & Run` doesn't fake results—it feeds our synthetic fixture files through the exact same real collection, SHA-256 hashing, parsing, normalization, and verification services as manual uploads. And notice our wording: we report `PASS` on data checks, never 'confirmed attack' or 'confirmed compromise'."

## Step 3 — Manual Upload, Integrity Verification, Parsing & Normalization (1:45 – 3:15)
- **Page to open:** Sidebar → **Evidence** (`/evidence`).
- **Action:**
  1. Click **Browse Files**, pick `backend\sample_logs\scenario_1\linux_auth.log`, set **Source Type** to `Linux Syslog`, and click **Upload Evidence**.
  2. Click **Verify Integrity** on the newly selected evidence detail inspector.
  3. Click **Parse Evidence** and open the **Parsing Gaps** sub-tab.
  4. In **Overview & Normalization Config**, enter `Asia/Kolkata` (IANA Timezone), `2026` (Reference Year), `0` (Clock Offset seconds), click **Save Normalization Settings**, and click **Normalize Timestamps**.
  5. Open the **Normalized Events** and **Custody History** sub-tabs.
- **What appears on screen:**
  - Unique `EV-...` ID and full 64-char SHA-256 fingerprint (with copy icon and authenticity disclaimer).
  - Custody history showing `EVIDENCE_COLLECTED` and `HASH_VERIFIED` entries.
  - Deliberate malformed line preserved under **Parsing Gaps** instead of being dropped.
  - Separate `Original TS`, `Normalized UTC`, and `Corrected UTC` columns.
- **What to say:**
  > "Original bytes are stored atomically without overwriting existing files. We never overwrite the baseline SHA-256 hash—if a file is tampered with on disk, `Verify Integrity` flags `MISMATCH`. Also notice the explicit yellow note under normalization config: clock offsets are strictly investigator-supplied assumptions—TraceGuard never claims to automatically discover clock skew."

## Step 4 — Unified Chronological Timeline & Cross-Source Correlations (3:15 – 4:30)
- **Page to open:** Sidebar → **Timeline** (`/timeline`).
- **Action:**
  1. In **Chronological Timeline**, type `192.168.1.50` in **Source IP** and click **Apply Filters**.
  2. Click a firewall row to expand its detail panel (showing `Event ID`, `Evidence ID`, `Source Line`, `Original Timestamp`, `Normalized UTC`, `Corrected UTC`, and `Raw Log Record`).
  3. Briefly click the **Unresolved Timestamps** tab to show that unresolved events are kept strictly separate from chronological sorting.
  4. Click the **Cross-Source Correlations** tab, keep proximity window `300`, optionally enter `192.168.1.50` in **Shared IP Filter**, and click **Run Correlation**. Click **Inspect Events** on one correlation card.
- **What appears on screen:**
  - Ordered UTC timestamps labeled `corrected UTC (+120s)` or `normalized UTC`—showing the offset-corrected firewall `BLOCK` aligned accurately before the SSH failures.
  - Correlation cards for `shared_source_ip`, `shared_ip_time_proximity`, and `event_sequence_observation` with the amber rule-based observation disclaimer banner.
- **What to say:**
  > "Every timeline row links directly back to its raw log line and evidence ID. Events missing a valid UTC timestamp are quarantined in `Unresolved Timestamps` so nothing is ever placed in the wrong order. Correlations are deterministic, explainable rule matches—never automated attack verdicts."

## Step 5 — Parsing-Gap Analytics (4:30 – 5:00)
- **Page to open:** Sidebar → **Analytics** (`/analytics`).
- **Action:** Scroll through the summary KPI cards, source/parser charts, and searchable gap details table.
- **What appears on screen:** Separate counts and percentages for parsing gaps vs. normalization gaps (safe `N/A` if a denominator is zero).
- **What to say:**
  > "We separate syntax/encoding parsing gaps from timestamp-normalization gaps so investigators see exactly where data quality needs attention rather than blending two different failure types."

## Step 6 — Generate & Download PDF Incident Report (5:00 – 6:00)
- **Page to open:** Sidebar → **Reports** (`/reports`).
- **Action:**
  1. Enter a **Report Title (optional)**, select the Scenario 1 `RUN-...` entry in **Scenario Run Scope (optional)**, enter an **Investigator Name / Label (optional)** and short **Investigator Notes**, leave **Include separate Unresolved Timestamps section in PDF** checked, and click **Generate PDF Report**.
  2. In **Generated Reports**, click **PDF** to download `traceguard-RPT-....pdf`.
  3. Open the downloaded PDF briefly to highlight the Cover Page, Evidence Inventory (wrapped SHA-256 hashes), Timeline, Correlations disclaimer, Gaps section, Investigator Notes, and Methodology citing **NIST SP 800-86**.
- **What appears on screen:** Report row showing `evidence_count`, `event_count`, `correlation_count`, `p-gaps`, `n-gaps`, `pdf_sha256`, and real downloaded PDF file.
- **What to say:**
  > "Everything is reproducible and evidence-based. Our PDF keeps investigator notes separate from system observations, never hides failed or missing evidence hashes, never leaks internal server paths, and cites NIST SP 800-86."

## Step 7 — Conclusion (6:00 – 6:30)
- **What to say:**
  > "In summary, TraceGuard is verified with 105 passing backend tests, a clean production frontend build, 3 end-to-end synthetic scenarios, and real security hardening. We remain transparent about prototype boundaries: no auth yet for multi-user deployment, local SQLite storage, investigator-supplied clock offsets, and rule-based observations rather than forensic certification. Thank you—we're ready for questions."
