"""Linux Syslog parser supporting RFC3164 (yearless) and RFC5424 records."""

from __future__ import annotations

import re
from typing import Any, Optional

from app.parsers.base import (
    BaseLogParser,
    ParsedEventData,
    ParseError,
    ParseOutcome,
    strip_line_ending,
    validate_ip_address,
    validate_yearless_syslog_timestamp,
)

# RFC3164: "Dec 19 10:30:12 server01 sshd[1234]: Failed password for ..."
_RFC3164_RE = re.compile(
    r"^(?P<timestamp>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<hostname>\S+)"
    r"\s+(?P<process>[A-Za-z0-9._/\-]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<message>.*)$"
)

# RFC5424: "<34>1 2026-12-19T10:30:12Z server01 sshd 1234 - - Message"
_RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>1"
    r"\s+(?P<timestamp>\S+)"
    r"\s+(?P<hostname>\S+)"
    r"\s+(?P<process>\S+)"
    r"\s+(?P<pid>\S+)"
    r"\s+(?P<msgid>\S+)"
    r"\s+(?P<sd>-|(?:\[[^\]]*\])+)"
    r"(?:\s+(?P<message>.*))?$"
)

_RFC5424_TZ_RE = re.compile(r"(Z|[+-]\d{2}:\d{2})$")

# Neutral message-classification regexes (do not label individual events as attacks).
_SSH_FAILED_RE = re.compile(
    r"Failed\s+(?:password|publickey|keyboard-interactive(?:/pam)?)\s+for\s+(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SESSION_OPENED_RE = re.compile(
    r"session\s+opened\s+for\s+user\s+(?P<user>[^\s(]+)",
    re.IGNORECASE,
)
_SESSION_CLOSED_RE = re.compile(
    r"session\s+closed\s+for\s+user\s+(?P<user>[^\s(]+)",
    re.IGNORECASE,
)
_SUDO_RE = re.compile(
    r"^\s*(?P<user>[^\s:]+)\s*:(?P<body>.*)$"
)
_SUDO_TARGET_RE = re.compile(r"USER=(?P<target>\S+)")
_SUDO_COMMAND_RE = re.compile(r"COMMAND=(?P<command>.+)$")
_GENERIC_FROM_IP_RE = re.compile(r"\bfrom\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,})\b")

_RFC5424_SEVERITY_NAMES: dict[int, str] = {
    0: "emergency",
    1: "alert",
    2: "critical",
    3: "error",
    4: "warning",
    5: "notice",
    6: "info",
    7: "debug",
}


class LinuxSyslogParser(BaseLogParser):
    """Parse Linux Syslog lines (RFC3164 and RFC5424) into common event structures."""

    parser_name = "linux_syslog_parser"
    source_type = "linux_syslog"

    def parse_line(self, raw_line: str, line_number: int) -> ParseOutcome:
        raw_record = strip_line_ending(raw_line)

        match_5424 = _RFC5424_RE.match(raw_record)
        if match_5424:
            return self._parse_rfc5424(match_5424, raw_record, line_number)

        match_3164 = _RFC3164_RE.match(raw_record)
        if match_3164:
            return self._parse_rfc3164(match_3164, raw_record, line_number)

        return ParseError(
            source_line_number=line_number,
            parser_name=self.parser_name,
            raw_record=raw_record,
            failure_reason="Line does not match supported Linux Syslog (RFC3164/RFC5424) format.",
        )

    def _parse_rfc3164(
        self,
        match: re.Match[str],
        raw_record: str,
        line_number: int,
    ) -> ParseOutcome:
        timestamp = match.group("timestamp")
        ts_error = validate_yearless_syslog_timestamp(timestamp)
        if ts_error is not None:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=ts_error,
            )

        hostname = match.group("hostname")
        process_name = match.group("process")
        pid_raw = match.group("pid")
        process_id = int(pid_raw) if pid_raw is not None else None
        message = match.group("message")

        event_type, severity, username, source_ip, extra = self._classify_message(
            process_name=process_name,
            message=message,
        )

        details: dict[str, Any] = {
            "syslog_format": "RFC3164",
            "process_name": process_name,
            "process_id": process_id,
            "timestamp_resolution": "year_and_timezone_pending",
            **extra,
        }

        return ParsedEventData(
            source_type=self.source_type,
            parser_name=self.parser_name,
            source_line_number=line_number,
            original_timestamp=timestamp,
            timezone=None,
            event_type=event_type,
            severity=severity,
            source_ip=source_ip,
            destination_ip=None,
            username=username,
            hostname=hostname,
            message=message,
            raw_record=raw_record,
            details=details,
        )

    def _parse_rfc5424(
        self,
        match: re.Match[str],
        raw_record: str,
        line_number: int,
    ) -> ParseOutcome:
        pri = int(match.group("pri"))
        if pri > 191:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=f"Invalid RFC5424 PRI value '{pri}'.",
            )

        timestamp_raw = match.group("timestamp")
        original_timestamp: Optional[str] = None if timestamp_raw == "-" else timestamp_raw
        timezone: Optional[str] = None
        if original_timestamp:
            tz_match = _RFC5424_TZ_RE.search(original_timestamp)
            if tz_match:
                timezone = tz_match.group(1)

        hostname_raw = match.group("hostname")
        hostname = None if hostname_raw == "-" else hostname_raw
        process_raw = match.group("process")
        process_name = None if process_raw == "-" else process_raw
        pid_raw = match.group("pid")
        process_id = int(pid_raw) if pid_raw.isdigit() else None
        message = match.group("message") or ""

        event_type, msg_severity, username, source_ip, extra = self._classify_message(
            process_name=process_name or "",
            message=message,
        )
        pri_severity = _RFC5424_SEVERITY_NAMES.get(pri % 8, "info")
        severity = msg_severity if event_type != "system_message" else pri_severity

        details: dict[str, Any] = {
            "syslog_format": "RFC5424",
            "priority": pri,
            "process_name": process_name,
            "process_id": process_id,
            "msg_id": None if match.group("msgid") == "-" else match.group("msgid"),
            "timestamp_resolution": (
                "utc_normalization_pending" if timezone else "timezone_pending"
            ),
            **extra,
        }

        return ParsedEventData(
            source_type=self.source_type,
            parser_name=self.parser_name,
            source_line_number=line_number,
            original_timestamp=original_timestamp,
            timezone=timezone,
            event_type=event_type,
            severity=severity,
            source_ip=source_ip,
            destination_ip=None,
            username=username,
            hostname=hostname,
            message=message,
            raw_record=raw_record,
            details=details,
        )

    def _classify_message(
        self,
        process_name: str,
        message: str,
    ) -> tuple[str, str, Optional[str], Optional[str], dict[str, Any]]:
        """Identify common authentication and system patterns neutrally."""
        extra: dict[str, Any] = {}
        proc_lower = process_name.lower()

        failed_match = _SSH_FAILED_RE.search(message)
        if failed_match:
            ip = validate_ip_address(failed_match.group("ip"))
            if failed_match.group("port"):
                extra["source_port"] = int(failed_match.group("port"))
            if failed_match.group("invalid"):
                extra["invalid_user"] = True
            return "ssh_failed_login", "warning", failed_match.group("user"), ip, extra

        accepted_match = _SSH_ACCEPTED_RE.search(message)
        if accepted_match:
            ip = validate_ip_address(accepted_match.group("ip"))
            extra["auth_method"] = accepted_match.group("method")
            if accepted_match.group("port"):
                extra["source_port"] = int(accepted_match.group("port"))
            return "ssh_accepted_login", "info", accepted_match.group("user"), ip, extra

        invalid_match = _SSH_INVALID_USER_RE.search(message)
        if invalid_match:
            ip = validate_ip_address(invalid_match.group("ip"))
            if invalid_match.group("port"):
                extra["source_port"] = int(invalid_match.group("port"))
            return "ssh_invalid_user", "warning", invalid_match.group("user"), ip, extra

        opened_match = _SESSION_OPENED_RE.search(message)
        if opened_match:
            return "session_opened", "info", opened_match.group("user"), None, extra

        closed_match = _SESSION_CLOSED_RE.search(message)
        if closed_match:
            return "session_closed", "info", closed_match.group("user"), None, extra

        if proc_lower == "sudo" or "USER=" in message and "COMMAND=" in message:
            username: Optional[str] = None
            sudo_match = _SUDO_RE.match(message)
            if sudo_match:
                username = sudo_match.group("user")
            target_match = _SUDO_TARGET_RE.search(message)
            if target_match:
                extra["target_user"] = target_match.group("target")
            command_match = _SUDO_COMMAND_RE.search(message)
            if command_match:
                extra["command"] = command_match.group("command").strip()
            return "sudo_activity", "notice", username, None, extra

        # Capture source IP if present on general SSH/system messages without over-classifying.
        generic_ip: Optional[str] = None
        ip_match = _GENERIC_FROM_IP_RE.search(message)
        if ip_match:
            generic_ip = validate_ip_address(ip_match.group("ip"))

        if "sshd" in proc_lower:
            return "ssh_event", "info", None, generic_ip, extra

        return "system_message", "info", None, generic_ip, extra
