"""Unit tests for the Linux Syslog parser (RFC3164 and RFC5424)."""

from app.parsers.base import ParsedEventData, ParseError
from app.parsers.syslog_parser import LinuxSyslogParser


parser = LinuxSyslogParser()


def test_parse_failed_ssh_login_rfc3164_no_invented_year() -> None:
    raw = "Dec 19 10:30:12 server01 sshd[1234]: Failed password for admin from 192.0.2.50 port 52100 ssh2"
    result = parser.parse_line(raw + "\n", line_number=1)

    assert isinstance(result, ParsedEventData)
    assert result.source_type == "linux_syslog"
    assert result.parser_name == "linux_syslog_parser"
    assert result.source_line_number == 1
    assert result.original_timestamp == "Dec 19 10:30:12"
    assert result.timezone is None
    assert result.details["timestamp_resolution"] == "year_and_timezone_pending"
    assert "2026" not in (result.original_timestamp or "")
    assert result.hostname == "server01"
    assert result.details["process_name"] == "sshd"
    assert result.details["process_id"] == 1234
    assert result.event_type == "ssh_failed_login"
    assert result.severity == "warning"
    assert result.username == "admin"
    assert result.source_ip == "192.0.2.50"
    assert result.details["source_port"] == 52100
    assert result.raw_record == raw


def test_parse_accepted_ssh_login() -> None:
    raw = "Dec 19 10:31:04 server01 sshd[1240]: Accepted publickey for analyst_demo from 198.51.100.14 port 53200 ssh2"
    result = parser.parse_line(raw, line_number=5)

    assert isinstance(result, ParsedEventData)
    assert result.event_type == "ssh_accepted_login"
    assert result.severity == "info"
    assert result.username == "analyst_demo"
    assert result.source_ip == "198.51.100.14"
    assert result.details["auth_method"] == "publickey"


def test_parse_invalid_user_and_sessions_and_sudo() -> None:
    inv = parser.parse_line(
        "Dec 19 10:30:19 server01 sshd[1236]: Invalid user guest_ops from 192.0.2.50 port 52110",
        line_number=3,
    )
    assert isinstance(inv, ParsedEventData)
    assert inv.event_type == "ssh_invalid_user"
    assert inv.username == "guest_ops"
    assert inv.source_ip == "192.0.2.50"

    opened = parser.parse_line(
        "Dec 19 10:31:05 server01 sshd[1240]: pam_unix(sshd:session): session opened for user analyst_demo(uid=1002) by (uid=0)",
        line_number=6,
    )
    assert isinstance(opened, ParsedEventData)
    assert opened.event_type == "session_opened"
    assert opened.username == "analyst_demo"

    closed = parser.parse_line(
        "Dec 19 10:32:10 server01 sshd[1240]: pam_unix(sshd:session): session closed for user analyst_demo",
        line_number=9,
    )
    assert isinstance(closed, ParsedEventData)
    assert closed.event_type == "session_closed"
    assert closed.username == "analyst_demo"

    sudo = parser.parse_line(
        "Dec 19 10:31:40 server01 sudo: analyst_demo : TTY=pts/0 ; PWD=/home/analyst_demo ; USER=root ; COMMAND=/usr/bin/systemctl status sshd",
        line_number=7,
    )
    assert isinstance(sudo, ParsedEventData)
    assert sudo.event_type == "sudo_activity"
    assert sudo.username == "analyst_demo"
    assert sudo.details["target_user"] == "root"
    assert sudo.details["command"] == "/usr/bin/systemctl status sshd"


def test_parse_general_ssh_and_system_messages_neutral() -> None:
    ssh_disc = parser.parse_line(
        "Dec 19 10:32:20 server01 sshd[1240]: Disconnected from 198.51.100.14 port 53200",
        line_number=10,
    )
    assert isinstance(ssh_disc, ParsedEventData)
    assert ssh_disc.event_type == "ssh_event"
    assert ssh_disc.severity == "info"
    assert ssh_disc.source_ip == "198.51.100.14"

    cron_msg = parser.parse_line(
        "Dec 19 10:35:00 server01 CRON[900]: (root) CMD (/usr/local/bin/check_disk.sh)",
        line_number=11,
    )
    assert isinstance(cron_msg, ParsedEventData)
    assert cron_msg.event_type == "system_message"
    assert cron_msg.severity == "info"


def test_parse_rfc5424_retains_timezone_without_utc_conversion() -> None:
    raw = "<34>1 2026-12-19T16:00:12+05:30 server01 sshd 1234 - - Failed password for admin from 192.0.2.50 port 52100 ssh2"
    result = parser.parse_line(raw, line_number=2)

    assert isinstance(result, ParsedEventData)
    assert result.details["syslog_format"] == "RFC5424"
    assert result.original_timestamp == "2026-12-19T16:00:12+05:30"
    assert result.timezone == "+05:30"
    assert result.event_type == "ssh_failed_login"
    assert result.raw_record == raw


def test_malformed_syslog_and_invalid_date_return_parse_error() -> None:
    bad = parser.parse_line("MALFORMED SYSLOG ENTRY", line_number=8)
    assert isinstance(bad, ParseError)
    assert bad.source_line_number == 8
    assert bad.parser_name == "linux_syslog_parser"
    assert bad.raw_record == "MALFORMED SYSLOG ENTRY"

    bad_date = parser.parse_line("Feb 30 10:00:00 server01 sshd[1]: test", line_number=9)
    assert isinstance(bad_date, ParseError)
    assert "out of range" in bad_date.failure_reason.lower()
