"""Unit tests for the Apache Common and Combined Access Log parser."""

from app.parsers.apache_parser import ApacheAccessLogParser
from app.parsers.base import ParsedEventData, ParseError


parser = ApacheAccessLogParser()


def test_parse_apache_common_log_401_retains_timezone_offset() -> None:
    raw = '192.0.2.50 - admin [19/Dec/2026:16:02:15 +0530] "POST /login HTTP/1.1" 401 512'
    result = parser.parse_line(raw + "\r\n", line_number=3)

    assert isinstance(result, ParsedEventData)
    assert result.source_type == "apache_access"
    assert result.parser_name == "apache_access_parser"
    assert result.source_line_number == 3
    assert result.source_ip == "192.0.2.50"
    assert result.username == "admin"
    assert result.original_timestamp == "19/Dec/2026:16:02:15 +0530"
    assert result.timezone == "+0530"
    assert result.details["log_format"] == "common"
    assert result.details["http_method"] == "POST"
    assert result.details["request_path"] == "/login"
    assert result.details["http_protocol"] == "HTTP/1.1"
    assert result.details["status_code"] == 401
    assert result.details["response_size"] == 512
    assert result.details["referrer"] is None
    assert result.details["user_agent"] is None
    assert result.details["timestamp_resolution"] == "utc_normalization_pending"
    assert result.event_type == "http_auth_failure"
    assert result.severity == "warning"
    assert result.raw_record == raw


def test_parse_apache_combined_log_403_404_and_login_200() -> None:
    r403 = parser.parse_line(
        '192.0.2.50 - - [19/Dec/2026:16:02:45 +0530] "GET /admin/config HTTP/1.1" 403 289 "-" "curl/8.4.0"',
        line_number=5,
    )
    assert isinstance(r403, ParsedEventData)
    assert r403.details["log_format"] == "combined"
    assert r403.details["user_agent"] == "curl/8.4.0"
    assert r403.event_type == "http_forbidden"
    assert r403.severity == "warning"

    r404 = parser.parse_line(
        '192.0.2.50 - - [19/Dec/2026:16:03:02 +0530] "GET /backup.zip HTTP/1.1" 404 - "-" "curl/8.4.0"',
        line_number=6,
    )
    assert isinstance(r404, ParsedEventData)
    assert r404.details["response_size"] is None
    assert r404.event_type == "http_not_found"
    assert r404.severity == "notice"

    r200 = parser.parse_line(
        '198.51.100.14 - analyst_demo [19/Dec/2026:16:04:10 +0530] "POST /login HTTP/1.1" 200 720 "http://portal.example.test/login" "Mozilla/5.0"',
        line_number=8,
    )
    assert isinstance(r200, ParsedEventData)
    assert r200.event_type == "http_login_request"
    assert r200.severity == "info"
    assert r200.details["referrer"] == "http://portal.example.test/login"
    assert r200.username == "analyst_demo"


def test_malformed_apache_records_return_parse_error() -> None:
    bad_line = parser.parse_line("NOT AN APACHE ACCESS LINE", line_number=7)
    assert isinstance(bad_line, ParseError)
    assert bad_line.source_line_number == 7
    assert bad_line.parser_name == "apache_access_parser"

    bad_ip = parser.parse_line(
        '999.999.999.999 - - [19/Dec/2026:16:02:15 +0530] "GET / HTTP/1.1" 200 100',
        line_number=8,
    )
    assert isinstance(bad_ip, ParseError)
    assert "ip" in bad_ip.failure_reason.lower()

    bad_tz = parser.parse_line(
        '192.0.2.1 - - [19/Dec/2026:16:02:15 +9900] "GET / HTTP/1.1" 200 100',
        line_number=9,
    )
    assert isinstance(bad_tz, ParseError)
    assert "timezone" in bad_tz.failure_reason.lower()
