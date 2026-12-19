"""Reusable UTC timestamp normalization and investigator-supplied clock-skew correction."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import re
from typing import Any, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from app.config import MAX_CLOCK_OFFSET_SECONDS, MIN_CLOCK_OFFSET_SECONDS
from app.parsers.base import MONTH_MAP

_APACHE_TS_RE = re.compile(
    r"^(?P<day>\d{2})/(?P<month>[A-Z][a-z]{2})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<tz>[+-]\d{4})$"
)

_YEARLESS_TS_RE = re.compile(
    r"^(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})$"
)

_NUMERIC_OFFSET_RE = re.compile(r"^(?P<sign>[+-])(?P<hours>\d{2}):?(?P<minutes>\d{2})$")


class InvalidTimezoneError(ValueError):
    """Raised when an IANA timezone identifier or offset string is invalid."""


@dataclass(slots=True)
class TimestampNormalizationResult:
    """Structured result of normalizing one event timestamp into UTC."""

    resolved: bool
    normalized_timestamp_utc: Optional[datetime]
    corrected_timestamp_utc: Optional[datetime]
    effective_timezone: Optional[str]
    clock_offset_seconds: int
    failure_code: Optional[str] = None
    failure_reason: Optional[str] = None
    assumption_metadata: dict[str, Any] = field(default_factory=dict)


def format_utc_iso_z(dt: Optional[datetime]) -> Optional[str]:
    """Format a UTC datetime (aware or naive-from-SQLite) as ISO-8601 with trailing 'Z'."""
    if dt is None:
        return None
    aware = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    if aware.microsecond:
        return aware.isoformat().replace("+00:00", "Z")
    return aware.strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_iana_timezone(tz_name: str) -> ZoneInfo:
    """Validate and return a ZoneInfo instance for an IANA timezone identifier."""
    if not tz_name or not tz_name.strip():
        raise InvalidTimezoneError("Timezone identifier cannot be empty.")
    cleaned = tz_name.strip()
    try:
        return ZoneInfo(cleaned)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise InvalidTimezoneError(
            f"Invalid or unknown IANA timezone identifier '{cleaned}'."
        ) from exc


def parse_numeric_offset(offset_str: str) -> timezone:
    """Parse 'Z', '+HHMM', '-HHMM', '+HH:MM', or '-HH:MM' into a fixed datetime.timezone."""
    cleaned = offset_str.strip()
    if cleaned == "Z":
        return timezone.utc

    match = _NUMERIC_OFFSET_RE.match(cleaned)
    if not match:
        raise InvalidTimezoneError(f"Invalid numeric UTC offset '{cleaned}'.")

    hours = int(match.group("hours"))
    minutes = int(match.group("minutes"))
    if hours > 23 or minutes > 59:
        raise InvalidTimezoneError(f"UTC offset out of range: '{cleaned}'.")

    delta = timedelta(hours=hours, minutes=minutes)
    if match.group("sign") == "-":
        delta = -delta
    return timezone(delta)


def apply_clock_skew(normalized_utc: datetime, clock_offset_seconds: int) -> datetime:
    """Apply an explicit investigator-supplied clock offset.

    Definition:
      Positive offset means the source clock is AHEAD of the reference clock.
      Formula: corrected_timestamp_utc = normalized_timestamp_utc - clock_offset_seconds
    """
    if not (MIN_CLOCK_OFFSET_SECONDS <= clock_offset_seconds <= MAX_CLOCK_OFFSET_SECONDS):
        raise ValueError(
            f"clock_offset_seconds must be between {MIN_CLOCK_OFFSET_SECONDS} and "
            f"{MAX_CLOCK_OFFSET_SECONDS}."
        )
    utc_dt = normalized_utc.astimezone(timezone.utc)
    return utc_dt - timedelta(seconds=clock_offset_seconds)


def resolve_local_datetime_to_utc(
    naive_dt: datetime,
    tz: ZoneInfo,
    tz_label: str,
    dst_fold: Optional[int] = None,
) -> tuple[Optional[datetime], Optional[str], Optional[str]]:
    """Convert a naive local datetime to UTC while detecting DST ambiguity and gaps.

    Returns (utc_datetime, failure_code, failure_reason).
    """
    dt_fold0 = naive_dt.replace(tzinfo=tz, fold=0)
    dt_fold1 = naive_dt.replace(tzinfo=tz, fold=1)

    utc_fold0 = dt_fold0.astimezone(timezone.utc)
    utc_fold1 = dt_fold1.astimezone(timezone.utc)

    roundtrip_0 = utc_fold0.astimezone(tz).replace(tzinfo=None)
    roundtrip_1 = utc_fold1.astimezone(tz).replace(tzinfo=None)

    # Spring-forward gap: neither fold round-trips back to the original wall-clock time.
    if roundtrip_0 != naive_dt and roundtrip_1 != naive_dt:
        return (
            None,
            "nonexistent_dst_time",
            f"Local timestamp '{naive_dt.isoformat(sep=' ')}' does not exist in timezone "
            f"'{tz_label}' due to a daylight-saving transition.",
        )

    # Fall-back overlap: both folds map to the same wall-clock time but different UTC instants.
    if utc_fold0 != utc_fold1 and roundtrip_0 == naive_dt and roundtrip_1 == naive_dt:
        if dst_fold is None:
            return (
                None,
                "ambiguous_dst_time",
                f"Local timestamp '{naive_dt.isoformat(sep=' ')}' is ambiguous in timezone "
                f"'{tz_label}' due to a daylight-saving fall-back transition. "
                "Specify dst_fold=0 (first occurrence) or dst_fold=1 (second occurrence).",
            )
        if dst_fold not in (0, 1):
            return (
                None,
                "ambiguous_dst_time",
                f"Invalid dst_fold '{dst_fold}'. Must be 0 or 1.",
            )
        return (utc_fold0 if dst_fold == 0 else utc_fold1), None, None

    return utc_fold0, None, None


def _unresolved(
    clock_offset_seconds: int,
    failure_code: str,
    failure_reason: str,
    effective_timezone: Optional[str] = None,
    extra: Optional[dict[str, Any]] = None,
) -> TimestampNormalizationResult:
    meta: dict[str, Any] = {
        "stage": "timestamp_normalization",
        "status": "unresolved",
        "failure_code": failure_code,
        "failure_reason": failure_reason,
        "clock_offset_seconds": clock_offset_seconds,
        "skew_source": "investigator_supplied",
    }
    if extra:
        meta.update(extra)
    return TimestampNormalizationResult(
        resolved=False,
        normalized_timestamp_utc=None,
        corrected_timestamp_utc=None,
        effective_timezone=effective_timezone,
        clock_offset_seconds=clock_offset_seconds,
        failure_code=failure_code,
        failure_reason=failure_reason,
        assumption_metadata=meta,
    )


def _resolved(
    normalized_utc: datetime,
    clock_offset_seconds: int,
    effective_timezone: str,
    timestamp_source: str,
    assumption_note: str,
    reference_year: Optional[int] = None,
    dst_fold: Optional[int] = None,
) -> TimestampNormalizationResult:
    corrected_utc = apply_clock_skew(normalized_utc, clock_offset_seconds)
    meta: dict[str, Any] = {
        "stage": "timestamp_normalization",
        "status": "normalized",
        "timestamp_source": timestamp_source,
        "applied_timezone": effective_timezone,
        "reference_year": reference_year,
        "dst_fold": dst_fold,
        "clock_offset_seconds": clock_offset_seconds,
        "clock_skew_applied": clock_offset_seconds != 0,
        "skew_source": "investigator_supplied",
        "formula": "corrected_timestamp_utc = normalized_timestamp_utc - clock_offset_seconds",
        "normalized_timestamp_utc": format_utc_iso_z(normalized_utc),
        "corrected_timestamp_utc": format_utc_iso_z(corrected_utc),
        "assumption_note": assumption_note,
    }
    return TimestampNormalizationResult(
        resolved=True,
        normalized_timestamp_utc=normalized_utc,
        corrected_timestamp_utc=corrected_utc,
        effective_timezone=effective_timezone,
        clock_offset_seconds=clock_offset_seconds,
        assumption_metadata=meta,
    )


def normalize_event_timestamp(
    *,
    source_type: str,
    original_timestamp: Optional[str],
    extracted_timezone: Optional[str] = None,
    syslog_format: Optional[str] = None,
    configured_timezone: Optional[str] = None,
    reference_year: Optional[int] = None,
    clock_offset_seconds: int = 0,
    dst_fold: Optional[int] = None,
) -> TimestampNormalizationResult:
    """Normalize a parsed event's timestamp into UTC using explicit rules and assumptions."""
    if not original_timestamp or not original_timestamp.strip() or original_timestamp.strip() == "-":
        return _unresolved(
            clock_offset_seconds=clock_offset_seconds,
            failure_code="missing_timestamp",
            failure_reason="Event has no original timestamp value to normalize.",
        )

    ts_raw = original_timestamp.strip()

    # --- A. Apache Access Logs (always carry explicit numeric offset) ---
    if source_type == "apache_access":
        match = _APACHE_TS_RE.match(ts_raw)
        if not match:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="invalid_timestamp_format",
                failure_reason=f"Timestamp '{ts_raw}' does not match Apache format.",
            )
        month = MONTH_MAP.get(match.group("month"))
        if month is None:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="invalid_timestamp_format",
                failure_reason=f"Unrecognized month '{match.group('month')}' in Apache timestamp.",
            )
        try:
            tz_obj = parse_numeric_offset(match.group("tz"))
        except InvalidTimezoneError as exc:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="invalid_timezone",
                failure_reason=str(exc),
            )
        try:
            local_dt = datetime(
                year=int(match.group("year")),
                month=month,
                day=int(match.group("day")),
                hour=int(match.group("hour")),
                minute=int(match.group("minute")),
                second=int(match.group("second")),
                tzinfo=tz_obj,
            )
        except ValueError:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="invalid_calendar_date",
                failure_reason=f"Invalid calendar date or time in '{ts_raw}'.",
            )
        normalized_utc = local_dt.astimezone(timezone.utc)
        tz_label = match.group("tz")
        return _resolved(
            normalized_utc=normalized_utc,
            clock_offset_seconds=clock_offset_seconds,
            effective_timezone=tz_label,
            timestamp_source="explicit_offset",
            assumption_note=(
                f"Converted using embedded Apache offset '{tz_label}'. "
                "Clock-offset correction is an investigator-supplied assumption, not proof of actual clock time."
            ),
        )

    # --- B. RFC5424 Syslog (explicit ISO-8601 timestamp, optional offset) ---
    if source_type == "linux_syslog" and syslog_format == "RFC5424":
        try:
            parsed_dt = datetime.fromisoformat(ts_raw)
        except ValueError:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="invalid_timestamp_format",
                failure_reason=f"Invalid RFC5424 ISO-8601 timestamp '{ts_raw}'.",
            )
        if parsed_dt.tzinfo is not None:
            normalized_utc = parsed_dt.astimezone(timezone.utc)
            tz_label = extracted_timezone or parsed_dt.tzname() or "explicit_offset"
            return _resolved(
                normalized_utc=normalized_utc,
                clock_offset_seconds=clock_offset_seconds,
                effective_timezone=tz_label,
                timestamp_source="explicit_offset",
                assumption_note=(
                    f"Converted using embedded RFC5424 offset '{tz_label}'. "
                    "Clock-offset correction is an investigator-supplied assumption, not proof of actual clock time."
                ),
            )
        # Naive RFC5424 timestamp requires explicit investigator timezone.
        if not configured_timezone:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="missing_timezone",
                failure_reason=(
                    "RFC5424 timestamp omits timezone offset and no investigator timezone is configured."
                ),
            )
        try:
            tz_obj = validate_iana_timezone(configured_timezone)
        except InvalidTimezoneError as exc:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="invalid_timezone",
                failure_reason=str(exc),
                effective_timezone=configured_timezone,
            )
        normalized_utc, err_code, err_reason = resolve_local_datetime_to_utc(
            parsed_dt, tz_obj, configured_timezone, dst_fold=dst_fold
        )
        if normalized_utc is None:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code=err_code or "invalid_timestamp_format",
                failure_reason=err_reason or "Failed to resolve RFC5424 local timestamp.",
                effective_timezone=configured_timezone,
            )
        return _resolved(
            normalized_utc=normalized_utc,
            clock_offset_seconds=clock_offset_seconds,
            effective_timezone=configured_timezone,
            timestamp_source="investigator_timezone",
            dst_fold=dst_fold,
            assumption_note=(
                f"Converted using investigator-supplied timezone '{configured_timezone}'. "
                "Timestamp normalization and clock-offset correction are investigative assumptions, not proof of actual clock time."
            ),
        )

    # --- C. Yearless RFC3164 Syslog & Firewall logs ---
    if source_type in ("linux_syslog", "firewall"):
        match = _YEARLESS_TS_RE.match(ts_raw)
        if not match:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="invalid_timestamp_format",
                failure_reason=f"Timestamp '{ts_raw}' does not match expected yearless format 'Mon D HH:MM:SS'.",
            )
        if reference_year is None:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="missing_reference_year",
                failure_reason=(
                    f"Yearless {source_type} timestamp requires an explicit investigator-configured reference_year."
                ),
            )
        if not configured_timezone:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="missing_timezone",
                failure_reason=(
                    f"Yearless {source_type} timestamp requires an explicit investigator-configured IANA timezone."
                ),
            )
        try:
            tz_obj = validate_iana_timezone(configured_timezone)
        except InvalidTimezoneError as exc:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="invalid_timezone",
                failure_reason=str(exc),
                effective_timezone=configured_timezone,
            )

        month = MONTH_MAP[match.group("month")]
        try:
            naive_dt = datetime(
                year=reference_year,
                month=month,
                day=int(match.group("day")),
                hour=int(match.group("hour")),
                minute=int(match.group("minute")),
                second=int(match.group("second")),
            )
        except ValueError:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code="invalid_calendar_date",
                failure_reason=(
                    f"Invalid calendar date/time '{ts_raw}' for reference year {reference_year}."
                ),
                effective_timezone=configured_timezone,
            )

        normalized_utc, err_code, err_reason = resolve_local_datetime_to_utc(
            naive_dt, tz_obj, configured_timezone, dst_fold=dst_fold
        )
        if normalized_utc is None:
            return _unresolved(
                clock_offset_seconds=clock_offset_seconds,
                failure_code=err_code or "invalid_timestamp_format",
                failure_reason=err_reason or "Failed to resolve local timestamp.",
                effective_timezone=configured_timezone,
            )
        return _resolved(
            normalized_utc=normalized_utc,
            clock_offset_seconds=clock_offset_seconds,
            effective_timezone=configured_timezone,
            timestamp_source="investigator_year_and_timezone",
            reference_year=reference_year,
            dst_fold=dst_fold,
            assumption_note=(
                f"Resolved using investigator-supplied reference_year={reference_year}, "
                f"timezone='{configured_timezone}', dst_fold={dst_fold}, "
                f"clock_offset_seconds={clock_offset_seconds}. "
                "Timestamp normalization and clock-offset correction are investigative assumptions, not proof of actual clock time."
            ),
        )

    return _unresolved(
        clock_offset_seconds=clock_offset_seconds,
        failure_code="invalid_timestamp_format",
        failure_reason=f"Timestamp normalization is not configured for source_type '{source_type}'.",
    )
