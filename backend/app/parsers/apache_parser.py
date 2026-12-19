"""Apache Common and Combined Access Log parser."""

from __future__ import annotations

from datetime import datetime
import re
from typing import Any, Optional

from app.parsers.base import (
    BaseLogParser,
    MONTH_MAP,
    ParsedEventData,
    ParseError,
    ParseOutcome,
    strip_line_ending,
    validate_ip_address,
)

# Common Log Format (CLF) and optional Combined Log Format trailing referrer & user-agent.
_APACHE_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+(?P<ident>\S+)\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>-|\d+)'
    r'(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?\s*$'
)

# Example: "19/Dec/2026:16:02:15 +0530"
_APACHE_TS_RE = re.compile(
    r"^(?P<day>\d{2})/(?P<month>[A-Z][a-z]{2})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<tz>[+-]\d{4})$"
)

_LOGIN_PATH_RE = re.compile(r"/(?:login|signin|sign-in|auth|authenticate)(?:/|$|\?)", re.IGNORECASE)


def _validate_apache_timestamp(timestamp: str) -> tuple[Optional[str], Optional[str]]:
    """Validate Apache timestamp syntax and return (timezone_offset, error_reason)."""
    match = _APACHE_TS_RE.match(timestamp)
    if not match:
        return None, f"Malformed Apache timestamp '{timestamp}'."

    month = MONTH_MAP.get(match.group("month"))
    if month is None:
        return None, f"Unrecognized month abbreviation '{match.group('month')}'."

    try:
        datetime(
            year=int(match.group("year")),
            month=month,
            day=int(match.group("day")),
            hour=int(match.group("hour")),
            minute=int(match.group("minute")),
            second=int(match.group("second")),
        )
    except ValueError:
        return None, f"Out-of-range calendar date or time in '{timestamp}'."

    tz_offset = match.group("tz")
    tz_hours = int(tz_offset[1:3])
    tz_minutes = int(tz_offset[3:5])
    if tz_hours > 23 or tz_minutes > 59:
        return None, f"Invalid timezone offset '{tz_offset}'."

    return tz_offset, None


def _classify_http_event(
    status_code: int,
    request_path: Optional[str],
) -> tuple[str, str]:
    """Assign a neutral HTTP event type and severity (never assumes attack from status alone)."""
    if status_code == 401:
        return "http_auth_failure", "warning"
    if status_code == 403:
        return "http_forbidden", "warning"
    if status_code == 404:
        return "http_not_found", "notice"
    if 500 <= status_code <= 599:
        return "http_server_error", "error"
    if 200 <= status_code <= 399 and request_path and _LOGIN_PATH_RE.search(request_path):
        return "http_login_request", "info"
    if 400 <= status_code <= 499:
        return "http_client_error", "notice"
    return "http_request", "info"


class ApacheAccessLogParser(BaseLogParser):
    """Parse Apache Common and Combined Access Log entries."""

    parser_name = "apache_access_parser"
    source_type = "apache_access"

    def parse_line(self, raw_line: str, line_number: int) -> ParseOutcome:
        raw_record = strip_line_ending(raw_line)
        match = _APACHE_LOG_RE.match(raw_record)
        if not match:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason="Line does not match Apache Common or Combined Access Log format.",
            )

        ip_raw = match.group("ip")
        source_ip = validate_ip_address(ip_raw)
        if source_ip is None:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=f"Invalid client IP address '{ip_raw}'.",
            )

        timestamp = match.group("timestamp")
        tz_offset, ts_error = _validate_apache_timestamp(timestamp)
        if ts_error is not None:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=ts_error,
            )

        request_str = match.group("request").strip()
        if not request_str:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason="Empty HTTP request string.",
            )

        req_parts = request_str.split()
        if len(req_parts) >= 3:
            http_method = req_parts[0]
            request_path = req_parts[1]
            http_protocol: Optional[str] = req_parts[2]
        elif len(req_parts) == 2:
            http_method = req_parts[0]
            request_path = req_parts[1]
            http_protocol = None
        else:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=f"Malformed HTTP request line '{request_str}'.",
            )

        status_code = int(match.group("status"))
        size_raw = match.group("size")
        response_size = None if size_raw == "-" else int(size_raw)

        ident_raw = match.group("ident")
        ident = None if ident_raw == "-" else ident_raw
        user_raw = match.group("user")
        username = None if user_raw == "-" else user_raw

        referrer_raw = match.group("referrer")
        user_agent_raw = match.group("user_agent")
        is_combined = referrer_raw is not None or user_agent_raw is not None
        referrer = None if (referrer_raw is None or referrer_raw == "-") else referrer_raw
        user_agent = None if (user_agent_raw is None or user_agent_raw == "-") else user_agent_raw

        event_type, severity = _classify_http_event(status_code=status_code, request_path=request_path)
        message = f"{http_method} {request_path} -> HTTP {status_code}"

        details: dict[str, Any] = {
            "log_format": "combined" if is_combined else "common",
            "ident": ident,
            "http_method": http_method,
            "request_path": request_path,
            "http_protocol": http_protocol,
            "status_code": status_code,
            "response_size": response_size,
            "referrer": referrer,
            "user_agent": user_agent,
            "timestamp_resolution": "utc_normalization_pending",
        }

        return ParsedEventData(
            source_type=self.source_type,
            parser_name=self.parser_name,
            source_line_number=line_number,
            original_timestamp=timestamp,
            timezone=tz_offset,
            event_type=event_type,
            severity=severity,
            source_ip=source_ip,
            destination_ip=None,
            username=username,
            hostname=None,
            message=message,
            raw_record=raw_record,
            details=details,
        )
