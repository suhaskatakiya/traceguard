"""Catalogue registry defining TraceGuard's three synthetic investigation scenarios."""

from __future__ import annotations

from pathlib import Path

from app.scenarios.models import (
    ExpectedCorrelationSpec,
    ExpectedEventSpec,
    ExpectedTimestampOrderingSpec,
    ScenarioDefinition,
    ScenarioEvidenceSpec,
)

FIXTURES_DIR: Path = Path(__file__).resolve().parent / "fixtures"


class ScenarioNotFoundError(LookupError):
    """Raised when a requested scenario_id does not exist in the catalogue."""


_SCENARIOS: dict[str, ScenarioDefinition] = {
    "scenario_1": ScenarioDefinition(
        scenario_id="scenario_1",
        name="SSH Brute-Force and Suspicious Login",
        short_description=(
            "Repeated failed SSH logins and an invalid-user attempt followed by a successful "
            "login, sudo command, and related firewall activity with a +120s clock offset."
        ),
        difficulty="intermediate",
        objectives=(
            "Preserve and verify SHA-256 integrity of Linux Syslog and Firewall evidence.",
            "Resolve yearless timestamps with explicit Asia/Kolkata timezone and +120s firewall offset.",
            "Identify repeated failed SSH logins followed by an accepted login from 192.168.1.50.",
            "Correlate firewall BLOCK/ALLOW activity with SSH events without claiming compromise.",
        ),
        evidence_files=(
            ScenarioEvidenceSpec(
                filename="s1_linux_auth.log",
                source_type="linux_syslog",
                timezone="Asia/Kolkata",
                reference_year=2026,
                clock_offset_seconds=0,
                description="RFC3164 SSH authentication log with 1 deliberate malformed line (line 9).",
            ),
            ScenarioEvidenceSpec(
                filename="s1_firewall.log",
                source_type="firewall",
                timezone="Asia/Kolkata",
                reference_year=2026,
                clock_offset_seconds=120,
                description="Synthetic firewall log assumed to run 120 seconds ahead of reference UTC.",
            ),
        ),
        expected_observations=(
            "Three failed SSH login attempts and one invalid-user attempt from 192.168.1.50.",
            "Subsequent accepted SSH login and sudo activity by ops_demo.",
            "Firewall BLOCK moved from 10:29:45Z to 10:27:45Z after -120s clock-offset correction.",
            "One expected parsing gap at line 9 of s1_linux_auth.log.",
            "Shared-IP, time-proximity, and sequence correlations for 192.168.1.50.",
        ),
        expected_events=(
            ExpectedEventSpec("Firewall BLOCK on port 22", "firewall", 1, "firewall_block", "192.168.1.50"),
            ExpectedEventSpec("SSH failed login #1 (admin)", "linux_syslog", 1, "ssh_failed_login", "192.168.1.50"),
            ExpectedEventSpec("SSH failed login #2 (admin)", "linux_syslog", 2, "ssh_failed_login", "192.168.1.50"),
            ExpectedEventSpec("SSH failed login #3 (root)", "linux_syslog", 3, "ssh_failed_login", "192.168.1.50"),
            ExpectedEventSpec("SSH invalid user (backup_svc)", "linux_syslog", 4, "ssh_invalid_user", "192.168.1.50"),
            ExpectedEventSpec("SSH accepted login (ops_demo)", "linux_syslog", 5, "ssh_accepted_login", "192.168.1.50"),
            ExpectedEventSpec("Sudo activity (ops_demo)", "linux_syslog", 7, "sudo_activity", None),
        ),
        expected_correlations=(
            ExpectedCorrelationSpec("shared_source_ip", "192.168.1.50"),
            ExpectedCorrelationSpec("shared_ip_time_proximity", "192.168.1.50"),
            ExpectedCorrelationSpec("event_sequence_observation", "192.168.1.50"),
        ),
        expected_parsing_gaps_count=1,
        expected_timestamp_notes=(
            "Both logs are yearless; reference_year=2026 and timezone='Asia/Kolkata' are applied explicitly.",
            "Firewall clock_offset_seconds=+120 shifts BLOCK from 10:29:45Z to 10:27:45Z (before SSH failures).",
        ),
        ordering_checks=(
            ExpectedTimestampOrderingSpec(
                label="Corrected firewall BLOCK precedes first SSH failed login",
                first_source_type="firewall",
                first_line_number=1,
                second_source_type="linux_syslog",
                second_line_number=1,
                expected_first_utc="2026-12-19T10:27:45Z",
            ),
        ),
    ),
    "scenario_2": ScenarioDefinition(
        scenario_id="scenario_2",
        name="Web Application Attack Indicators",
        short_description=(
            "Apache access logs showing repeated HTTP 401/403 responses, suspicious URL paths/query "
            "parameters, a subsequent HTTP 200 login, and correlated firewall events."
        ),
        difficulty="intermediate",
        objectives=(
            "Preserve embedded Apache timezone offsets (+0530) without overriding them.",
            "Identify repeated HTTP 401 authentication failures, 403 forbidden requests, and 404 probes.",
            "Correlate client IP 203.0.113.45 across Apache and Firewall logs.",
            "Avoid claiming confirmed exploitation from HTTP status codes alone.",
        ),
        evidence_files=(
            ScenarioEvidenceSpec(
                filename="s2_apache_access.log",
                source_type="apache_access",
                timezone=None,
                reference_year=None,
                clock_offset_seconds=0,
                description="Combined Apache log (+0530 offset) with 1 deliberate malformed line (line 9).",
            ),
            ScenarioEvidenceSpec(
                filename="s2_firewall.log",
                source_type="firewall",
                timezone="Asia/Kolkata",
                reference_year=2026,
                clock_offset_seconds=0,
                description="Synthetic firewall log aligned in Asia/Kolkata with 203.0.113.45 ALLOW/BLOCK events.",
            ),
        ),
        expected_observations=(
            "Three HTTP 401 POST /login responses from 203.0.113.45.",
            "Two HTTP 403 responses (/admin/export?format=csv and SQL-like query string) and one 404 probe.",
            "Subsequent HTTP 200 POST /login response for web_demo.",
            "Cross-source linkage with firewall ALLOW/BLOCK entries for 203.0.113.45.",
            "One expected parsing gap at line 9 of s2_apache_access.log.",
        ),
        expected_events=(
            ExpectedEventSpec("Firewall ALLOW port 443", "firewall", 1, "firewall_allow", "203.0.113.45"),
            ExpectedEventSpec("Apache 401 #1 (/login)", "apache_access", 2, "http_auth_failure", "203.0.113.45"),
            ExpectedEventSpec("Apache 401 #2 (/login)", "apache_access", 3, "http_auth_failure", "203.0.113.45"),
            ExpectedEventSpec("Apache 401 #3 (/login)", "apache_access", 4, "http_auth_failure", "203.0.113.45"),
            ExpectedEventSpec("Apache 403 (/admin/export)", "apache_access", 5, "http_forbidden", "203.0.113.45"),
            ExpectedEventSpec("Apache 403 (suspicious query)", "apache_access", 6, "http_forbidden", "203.0.113.45"),
            ExpectedEventSpec("Apache 404 (/wp-config.php.bak)", "apache_access", 7, "http_not_found", "203.0.113.45"),
            ExpectedEventSpec("Apache 200 login (web_demo)", "apache_access", 8, "http_login_request", "203.0.113.45"),
            ExpectedEventSpec("Firewall BLOCK port 8443", "firewall", 2, "firewall_block", "203.0.113.45"),
        ),
        expected_correlations=(
            ExpectedCorrelationSpec("shared_source_ip", "203.0.113.45"),
            ExpectedCorrelationSpec("shared_ip_time_proximity", "203.0.113.45"),
            ExpectedCorrelationSpec("event_sequence_observation", "203.0.113.45"),
        ),
        expected_parsing_gaps_count=1,
        expected_timestamp_notes=(
            "Apache timestamps use embedded +0530 offset directly (16:01:05 +0530 -> 10:31:05Z).",
            "Firewall log uses explicit reference_year=2026 and timezone='Asia/Kolkata'.",
        ),
        ordering_checks=(
            ExpectedTimestampOrderingSpec(
                label="Firewall ALLOW precedes first Apache 401 response",
                first_source_type="firewall",
                first_line_number=1,
                second_source_type="apache_access",
                second_line_number=2,
                expected_first_utc="2026-12-19T10:30:55Z",
            ),
        ),
    ),
    "scenario_3": ScenarioDefinition(
        scenario_id="scenario_3",
        name="Suspicious Network Activity",
        short_description=(
            "Multi-timezone investigation combining Firewall BLOCK/DROP/ALLOW records (Europe/Berlin, "
            "+60s offset), Apache requests (UTC), and Linux Syslog (Asia/Kolkata)."
        ),
        difficulty="beginner",
        objectives=(
            "Normalize three evidence sources configured in three distinct timezones into UTC.",
            "Distinguish blocked/dropped connection attempts from allowed connections.",
            "Correlate source IP 192.0.2.88 across all three source types without labeling it malicious.",
        ),
        evidence_files=(
            ScenarioEvidenceSpec(
                filename="s3_firewall.log",
                source_type="firewall",
                timezone="Europe/Berlin",
                reference_year=2026,
                clock_offset_seconds=60,
                description="Firewall log in Europe/Berlin (+01:00) with +60s clock offset and 1 malformed line (line 6).",
            ),
            ScenarioEvidenceSpec(
                filename="s3_apache_access.log",
                source_type="apache_access",
                timezone=None,
                reference_year=None,
                clock_offset_seconds=0,
                description="Apache Combined log with embedded UTC (+0000) offset.",
            ),
            ScenarioEvidenceSpec(
                filename="s3_linux_auth.log",
                source_type="linux_syslog",
                timezone="Asia/Kolkata",
                reference_year=2026,
                clock_offset_seconds=0,
                description="Linux Syslog in Asia/Kolkata (+05:30).",
            ),
        ),
        expected_observations=(
            "Two firewall BLOCK events, one DROP event, and one ALLOW event for 192.0.2.88.",
            "Cross-timezone alignment placing Berlin, UTC, and IST records in chronological UTC order.",
            "High match-strength shared-IP correlation across all three source types for 192.0.2.88.",
            "One expected parsing gap at line 6 of s3_firewall.log.",
        ),
        expected_events=(
            ExpectedEventSpec("Firewall BLOCK port 22", "firewall", 1, "firewall_block", "192.0.2.88"),
            ExpectedEventSpec("Firewall BLOCK port 3389", "firewall", 2, "firewall_block", "192.0.2.88"),
            ExpectedEventSpec("Firewall DROP port 161", "firewall", 3, "firewall_drop", "192.0.2.88"),
            ExpectedEventSpec("Firewall ALLOW port 443", "firewall", 4, "firewall_allow", "192.0.2.88"),
            ExpectedEventSpec("Apache 200 (/status)", "apache_access", 1, "http_request", "192.0.2.88"),
            ExpectedEventSpec("Apache 403 (/admin)", "apache_access", 2, "http_forbidden", "192.0.2.88"),
            ExpectedEventSpec("SSH failed login (net_audit)", "linux_syslog", 1, "ssh_failed_login", "192.0.2.88"),
        ),
        expected_correlations=(
            ExpectedCorrelationSpec("shared_source_ip", "192.0.2.88"),
            ExpectedCorrelationSpec("shared_ip_time_proximity", "192.0.2.88"),
            ExpectedCorrelationSpec("event_sequence_observation", "192.0.2.88"),
        ),
        expected_parsing_gaps_count=1,
        expected_timestamp_notes=(
            "Firewall: Dec 19 11:30:10 Europe/Berlin (+01:00) -> 10:30:10Z raw -> 10:29:10Z corrected (-60s).",
            "Apache: embedded +0000 UTC offset retained directly.",
            "Linux Syslog: Dec 19 16:00:50 Asia/Kolkata (+05:30) -> 10:30:50Z.",
        ),
        ordering_checks=(
            ExpectedTimestampOrderingSpec(
                label="Corrected Berlin firewall BLOCK precedes UTC Apache /status request",
                first_source_type="firewall",
                first_line_number=1,
                second_source_type="apache_access",
                second_line_number=1,
                expected_first_utc="2026-12-19T10:29:10Z",
            ),
        ),
    ),
}


def list_scenarios() -> list[ScenarioDefinition]:
    """Return all registered scenarios in deterministic ID order."""
    return [_SCENARIOS[key] for key in sorted(_SCENARIOS.keys())]


def get_scenario(scenario_id: str) -> ScenarioDefinition:
    """Return one ScenarioDefinition or raise ScenarioNotFoundError."""
    normalized = (scenario_id or "").strip().lower()
    scenario = _SCENARIOS.get(normalized)
    if scenario is None:
        raise ScenarioNotFoundError(f"Unknown scenario_id '{scenario_id}'.")
    return scenario
