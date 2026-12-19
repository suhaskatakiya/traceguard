"""Unit tests for TraceGuard's UTC timestamp normalizer and DST/skew rules."""

from datetime import datetime, timezone

from app.normalization.timestamp_normalizer import (
    InvalidTimezoneError,
    format_utc_iso_z,
    normalize_event_timestamp,
    validate_iana_timezone,
)
import pytest


def test_example_1_apache_ist_offset() -> None:
    res = normalize_event_timestamp(
        source_type="apache_access",
        original_timestamp="19/Dec/2026:16:02:15 +0530",
        # Configured timezone must NOT override Apache's embedded offset.
        configured_timezone="America/New_York",
    )
    assert res.resolved is True
    assert format_utc_iso_z(res.normalized_timestamp_utc) == "2026-12-19T10:32:15Z"
    assert format_utc_iso_z(res.corrected_timestamp_utc) == "2026-12-19T10:32:15Z"
    assert res.effective_timezone == "+0530"


def test_example_2_apache_utc_offset() -> None:
    res = normalize_event_timestamp(
        source_type="apache_access",
        original_timestamp="19/Dec/2026:10:00:00 +0000",
    )
    assert res.resolved is True
    assert format_utc_iso_z(res.normalized_timestamp_utc) == "2026-12-19T10:00:00Z"
    assert format_utc_iso_z(res.corrected_timestamp_utc) == "2026-12-19T10:00:00Z"


def test_example_3_syslog_rfc3164_asia_kolkata() -> None:
    res = normalize_event_timestamp(
        source_type="linux_syslog",
        original_timestamp="Dec 19 16:00:00",
        syslog_format="RFC3164",
        configured_timezone="Asia/Kolkata",
        reference_year=2026,
    )
    assert res.resolved is True
    assert format_utc_iso_z(res.normalized_timestamp_utc) == "2026-12-19T10:30:00Z"
    assert format_utc_iso_z(res.corrected_timestamp_utc) == "2026-12-19T10:30:00Z"
    assert res.effective_timezone == "Asia/Kolkata"


def test_example_4_firewall_positive_clock_skew() -> None:
    res = normalize_event_timestamp(
        source_type="firewall",
        original_timestamp="Dec 19 16:00:00",
        configured_timezone="Asia/Kolkata",
        reference_year=2026,
        clock_offset_seconds=120,
    )
    assert res.resolved is True
    assert format_utc_iso_z(res.normalized_timestamp_utc) == "2026-12-19T10:30:00Z"
    assert format_utc_iso_z(res.corrected_timestamp_utc) == "2026-12-19T10:28:00Z"
    assert res.assumption_metadata["skew_source"] == "investigator_supplied"


def test_example_5_negative_and_zero_clock_offset() -> None:
    neg = normalize_event_timestamp(
        source_type="firewall",
        original_timestamp="Dec 19 16:00:00",
        configured_timezone="Asia/Kolkata",
        reference_year=2026,
        clock_offset_seconds=-180,
    )
    assert neg.resolved is True
    assert format_utc_iso_z(neg.normalized_timestamp_utc) == "2026-12-19T10:30:00Z"
    assert format_utc_iso_z(neg.corrected_timestamp_utc) == "2026-12-19T10:33:00Z"

    zero = normalize_event_timestamp(
        source_type="firewall",
        original_timestamp="Dec 19 16:00:00",
        configured_timezone="Asia/Kolkata",
        reference_year=2026,
        clock_offset_seconds=0,
    )
    assert zero.resolved is True
    assert zero.normalized_timestamp_utc == zero.corrected_timestamp_utc
    assert zero.assumption_metadata["clock_skew_applied"] is False


def test_rfc5424_explicit_offset_and_missing_timestamp() -> None:
    res = normalize_event_timestamp(
        source_type="linux_syslog",
        original_timestamp="2026-12-19T16:00:00+05:30",
        extracted_timezone="+05:30",
        syslog_format="RFC5424",
    )
    assert res.resolved is True
    assert format_utc_iso_z(res.normalized_timestamp_utc) == "2026-12-19T10:30:00Z"

    missing = normalize_event_timestamp(
        source_type="linux_syslog",
        original_timestamp="-",
        syslog_format="RFC5424",
    )
    assert missing.resolved is False
    assert missing.failure_code == "missing_timestamp"


def test_example_6_7_8_missing_year_missing_tz_invalid_tz_and_invalid_date() -> None:
    no_year = normalize_event_timestamp(
        source_type="linux_syslog",
        original_timestamp="Dec 19 16:00:00",
        configured_timezone="Asia/Kolkata",
        reference_year=None,
    )
    assert no_year.resolved is False
    assert no_year.failure_code == "missing_reference_year"

    no_tz = normalize_event_timestamp(
        source_type="firewall",
        original_timestamp="Dec 19 16:00:00",
        configured_timezone=None,
        reference_year=2026,
    )
    assert no_tz.resolved is False
    assert no_tz.failure_code == "missing_timezone"

    bad_tz = normalize_event_timestamp(
        source_type="linux_syslog",
        original_timestamp="Dec 19 16:00:00",
        configured_timezone="Mars/Olympus_Mons",
        reference_year=2026,
    )
    assert bad_tz.resolved is False
    assert bad_tz.failure_code == "invalid_timezone"

    with pytest.raises(InvalidTimezoneError):
        validate_iana_timezone("Not/A_Zone")

    # Feb 29 in non-leap year 2026 is invalid.
    bad_date = normalize_event_timestamp(
        source_type="linux_syslog",
        original_timestamp="Feb 29 10:00:00",
        configured_timezone="UTC",
        reference_year=2026,
    )
    assert bad_date.resolved is False
    assert bad_date.failure_code == "invalid_calendar_date"


def test_example_9_dst_ambiguity_and_nonexistent_local_time() -> None:
    # America/New_York fall-back: 2026-11-01 01:30:00 occurs twice (EDT -04:00 and EST -05:00).
    ambig = normalize_event_timestamp(
        source_type="linux_syslog",
        original_timestamp="Nov  1 01:30:00",
        configured_timezone="America/New_York",
        reference_year=2026,
        dst_fold=None,
    )
    assert ambig.resolved is False
    assert ambig.failure_code == "ambiguous_dst_time"

    fold0 = normalize_event_timestamp(
        source_type="linux_syslog",
        original_timestamp="Nov  1 01:30:00",
        configured_timezone="America/New_York",
        reference_year=2026,
        dst_fold=0,
    )
    fold1 = normalize_event_timestamp(
        source_type="linux_syslog",
        original_timestamp="Nov  1 01:30:00",
        configured_timezone="America/New_York",
        reference_year=2026,
        dst_fold=1,
    )
    assert fold0.resolved is True and fold1.resolved is True
    assert format_utc_iso_z(fold0.normalized_timestamp_utc) == "2026-11-01T05:30:00Z"
    assert format_utc_iso_z(fold1.normalized_timestamp_utc) == "2026-11-01T06:30:00Z"

    # America/New_York spring-forward: 2026-03-08 02:30:00 does not exist.
    nonexistent = normalize_event_timestamp(
        source_type="linux_syslog",
        original_timestamp="Mar  8 02:30:00",
        configured_timezone="America/New_York",
        reference_year=2026,
    )
    assert nonexistent.resolved is False
    assert nonexistent.failure_code == "nonexistent_dst_time"


def test_format_utc_iso_z_naive_from_sqlite() -> None:
    naive = datetime(2026, 12, 19, 10, 30, 0)
    assert format_utc_iso_z(naive) == "2026-12-19T10:30:00Z"
    aware = datetime(2026, 12, 19, 10, 30, 0, tzinfo=timezone.utc)
    assert format_utc_iso_z(aware) == "2026-12-19T10:30:00Z"
