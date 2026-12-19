"""Unit tests for the TraceGuard documented Firewall log parser."""

from app.parsers.base import ParsedEventData, ParseError
from app.parsers.firewall_parser import FirewallLogParser


parser = FirewallLogParser()


def test_parse_firewall_block_record() -> None:
    raw = "Dec 19 10:33:10 firewall BLOCK SRC=192.0.2.50 DST=203.0.113.10 PROTO=TCP DPT=22"
    result = parser.parse_line(raw + "\n", line_number=1)

    assert isinstance(result, ParsedEventData)
    assert result.source_type == "firewall"
    assert result.parser_name == "firewall_log_parser"
    assert result.source_line_number == 1
    assert result.original_timestamp == "Dec 19 10:33:10"
    assert result.timezone is None
    assert result.details["timestamp_resolution"] == "year_and_timezone_pending"
    assert result.hostname == "firewall"
    assert result.event_type == "firewall_block"
    assert result.severity == "warning"
    assert result.source_ip == "192.0.2.50"
    assert result.destination_ip == "203.0.113.10"
    assert result.details["action"] == "BLOCK"
    assert result.details["protocol"] == "TCP"
    assert result.details["destination_port"] == 22
    assert result.raw_record == raw


def test_parse_firewall_allow_and_drop_with_extra_kv() -> None:
    allow = parser.parse_line(
        "Dec 19 10:34:12 firewall ALLOW SRC=198.51.100.15 DST=203.0.113.53 PROTO=UDP DPT=53",
        line_number=4,
    )
    assert isinstance(allow, ParsedEventData)
    assert allow.event_type == "firewall_allow"
    assert allow.severity == "info"
    assert allow.details["protocol"] == "UDP"
    assert allow.details["destination_port"] == 53

    drop = parser.parse_line(
        "Dec 19 10:33:28 fw-edge DROP SRC=192.0.2.77 DST=203.0.113.15 PROTO=UDP DPT=161 RULE=SNMP_DENY",
        line_number=3,
    )
    assert isinstance(drop, ParsedEventData)
    assert drop.event_type == "firewall_drop"
    assert drop.severity == "warning"
    assert drop.details["rule"] == "SNMP_DENY"


def test_malformed_firewall_records_return_parse_error() -> None:
    bad_line = parser.parse_line("UNPARSEABLE FIREWALL RECORD", line_number=6)
    assert isinstance(bad_line, ParseError)
    assert bad_line.source_line_number == 6
    assert bad_line.parser_name == "firewall_log_parser"

    missing_kv = parser.parse_line(
        "Dec 19 10:33:10 firewall BLOCK SRC=192.0.2.50 DST=203.0.113.10 PROTO=TCP",
        line_number=7,
    )
    assert isinstance(missing_kv, ParseError)
    assert "DPT" in missing_kv.failure_reason

    bad_port = parser.parse_line(
        "Dec 19 10:33:10 firewall BLOCK SRC=192.0.2.50 DST=203.0.113.10 PROTO=TCP DPT=99999",
        line_number=8,
    )
    assert isinstance(bad_port, ParseError)
    assert "range" in bad_port.failure_reason.lower()
