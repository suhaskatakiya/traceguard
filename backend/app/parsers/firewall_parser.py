"""Firewall log parser for TraceGuard's documented synthetic firewall format.

Supported format:
    <Mon> <D|DD> <HH:MM:SS> <device> <ALLOW|BLOCK|DROP> SRC=<ip> DST=<ip> PROTO=<proto> DPT=<port> [KEY=VALUE ...]

Examples:
    Dec 19 10:33:10 firewall BLOCK SRC=192.168.1.50 DST=10.0.0.10 PROTO=TCP DPT=22
    Dec 19 10:34:12 firewall ALLOW SRC=10.0.0.15 DST=8.8.8.8 PROTO=UDP DPT=53
"""

from __future__ import annotations

import re
from typing import Any

from app.parsers.base import (
    BaseLogParser,
    ParsedEventData,
    ParseError,
    ParseOutcome,
    strip_line_ending,
    validate_ip_address,
    validate_yearless_syslog_timestamp,
)

_FIREWALL_HEADER_RE = re.compile(
    r"^(?P<timestamp>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<device>\S+)"
    r"\s+(?P<action>ALLOW|BLOCK|DROP)"
    r"\s+(?P<kv>.+)$"
)

_KV_TOKEN_RE = re.compile(r"^(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<value>\S+)$")
_REQUIRED_KEYS = ("SRC", "DST", "PROTO", "DPT")


class FirewallLogParser(BaseLogParser):
    """Parse TraceGuard's documented firewall log format."""

    parser_name = "firewall_log_parser"
    source_type = "firewall"

    def parse_line(self, raw_line: str, line_number: int) -> ParseOutcome:
        raw_record = strip_line_ending(raw_line)
        match = _FIREWALL_HEADER_RE.match(raw_record)
        if not match:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason="Line does not match documented firewall log format.",
            )

        timestamp = match.group("timestamp")
        ts_error = validate_yearless_syslog_timestamp(timestamp)
        if ts_error is not None:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=ts_error,
            )

        device = match.group("device")
        action = match.group("action").upper()
        kv_tokens = match.group("kv").split()

        fields: dict[str, str] = {}
        for token in kv_tokens:
            kv_match = _KV_TOKEN_RE.match(token)
            if not kv_match:
                return ParseError(
                    source_line_number=line_number,
                    parser_name=self.parser_name,
                    raw_record=raw_record,
                    failure_reason=f"Malformed key=value field '{token}'.",
                )
            fields[kv_match.group("key").upper()] = kv_match.group("value")

        missing = [key for key in _REQUIRED_KEYS if key not in fields]
        if missing:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=f"Missing required firewall field(s): {', '.join(missing)}.",
            )

        source_ip = validate_ip_address(fields["SRC"])
        if source_ip is None:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=f"Invalid SRC IP address '{fields['SRC']}'.",
            )

        destination_ip = validate_ip_address(fields["DST"])
        if destination_ip is None:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=f"Invalid DST IP address '{fields['DST']}'.",
            )

        protocol = fields["PROTO"].upper()
        if not protocol.isalnum():
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=f"Invalid protocol value '{fields['PROTO']}'.",
            )

        try:
            destination_port = int(fields["DPT"])
        except ValueError:
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=f"Invalid destination port '{fields['DPT']}'.",
            )

        if not (0 <= destination_port <= 65535):
            return ParseError(
                source_line_number=line_number,
                parser_name=self.parser_name,
                raw_record=raw_record,
                failure_reason=f"Destination port '{destination_port}' out of range (0-65535).",
            )

        event_type = f"firewall_{action.lower()}"
        severity = "info" if action == "ALLOW" else "warning"
        message = f"{action} {protocol} {source_ip} -> {destination_ip}:{destination_port}"

        extra_fields = {
            k.lower(): v for k, v in fields.items() if k not in _REQUIRED_KEYS
        }
        details: dict[str, Any] = {
            "action": action,
            "protocol": protocol,
            "destination_port": destination_port,
            "timestamp_resolution": "year_and_timezone_pending",
            **extra_fields,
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
            destination_ip=destination_ip,
            username=None,
            hostname=device,
            message=message,
            raw_record=raw_record,
            details=details,
        )
