# TraceGuard Synthetic Sample Logs

All logs in this directory are **fictional and synthetic** for hackathon testing and demonstrations. They contain no real personal data or production credentials.

## 1. Per-Format Parsing Samples (Phases 4–5)

Each file contains one deliberate malformed line to demonstrate parsing-gap capture:

- `scenario_1/linux_auth.log` — `linux_syslog` (9 lines: 8 valid RFC3164 events, 1 malformed line at line 8)
- `scenario_2/apache_access.log` — `apache_access` (8 lines: 7 valid Common/Combined entries, 1 malformed line at line 7)
- `scenario_3/firewall.log` — `firewall` (7 lines: 6 valid `ALLOW`/`BLOCK`/`DROP` entries, 1 malformed line at line 6)

## 2. Coordinated Multi-Source Dataset (Phase 6)

These three files share synthetic source IP `192.168.1.50` and demonstrate cross-source chronological alignment with an investigator-supplied clock offset:

| File | `source_type` | Recommended Normalization Config |
| --- | --- | --- |
| `scenario_1/coordinated_linux_auth.log` | `linux_syslog` | `timezone="Asia/Kolkata"`, `reference_year=2026`, `clock_offset_seconds=0` |
| `scenario_2/coordinated_apache_access.log` | `apache_access` | Embedded `+0530` offset takes precedence (`clock_offset_seconds=0`) |
| `scenario_3/coordinated_firewall.log` | `firewall` | `timezone="Asia/Kolkata"`, `reference_year=2026`, `clock_offset_seconds=120` (firewall clock assumed 2 minutes ahead) |

### Expected Chronological Sequence (After Normalization & Clock-Offset Correction)

1. `2026-12-19T10:27:50Z` — **Firewall** `BLOCK` from `192.168.1.50` → `10.0.0.10:22` (raw `15:59:50 IST`, normalized `10:29:50Z`, corrected `-120s` → `10:27:50Z`).
2. `2026-12-19T10:28:00Z` – `10:28:30Z` — **Linux Syslog** repeated failed SSH logins and invalid user from `192.168.1.50`.
3. `2026-12-19T10:29:10Z` – `10:29:45Z` — **Linux Syslog** accepted SSH login, session opened, and sudo command by `ops_demo`.
4. `2026-12-19T10:29:55Z` — **Firewall** `ALLOW` from `192.168.1.50` → `10.0.0.10:443` (corrected `-120s`).
5. `2026-12-19T10:30:05Z` – `10:31:05Z` — **Apache** two `POST /login` `401`, one `POST /login` `200`, `GET /admin/export` `403`, and `GET /archive.tar.gz` `404` from `192.168.1.50`.
6. `2026-12-19T10:31:15Z` — **Firewall** `DROP` from `192.168.1.50` → `10.0.0.12:3389` (corrected `-120s`).
7. `2026-12-19T10:32:00Z` – `10:34:00Z` — Benign background firewall, Apache, and CRON records.

> **Important:** These events are grouped as potentially related investigative observations based on shared IP and timestamp proximity. Co-occurrence does **not** prove a successful attack or compromise.
