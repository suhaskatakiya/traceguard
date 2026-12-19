"""Common parser contracts and helpers for TraceGuard log parsers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import ipaddress
from typing import Any, Optional, Union


MONTH_MAP: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# Maximum valid day per month allowing Feb 29 because yearless syslog timestamps omit the year.
MONTH_MAX_DAYS_UNKNOWN_YEAR: dict[int, int] = {
    1: 31,
    2: 29,
    3: 31,
    4: 30,
    5: 31,
    6: 30,
    7: 31,
    8: 31,
    9: 30,
    10: 31,
    11: 30,
    12: 31,
}


@dataclass(slots=True)
class ParsedEventData:
    """Common structured representation produced by all TraceGuard log parsers."""

    source_type: str
    parser_name: str
    source_line_number: int
    original_timestamp: Optional[str]
    timezone: Optional[str]
    event_type: str
    severity: str
    source_ip: Optional[str]
    destination_ip: Optional[str]
    username: Optional[str]
    hostname: Optional[str]
    message: str
    raw_record: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ParseError:
    """Structured representation of a malformed or unsupported log line."""

    source_line_number: int
    parser_name: str
    raw_record: str
    failure_reason: str


ParseOutcome = Union[ParsedEventData, ParseError]


def strip_line_ending(raw_line: str) -> str:
    """Remove trailing CR/LF line terminators while preserving all line content."""
    return raw_line.rstrip("\r\n")


def validate_ip_address(value: str) -> Optional[str]:
    """Return canonical IPv4/IPv6 string if valid, otherwise None."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def validate_yearless_syslog_timestamp(timestamp: str) -> Optional[str]:
    """Validate 'Mon D[D] HH:MM:SS' calendar bounds without inventing a year."""
    parts = timestamp.split()
    if len(parts) != 3:
        return "Malformed syslog timestamp structure."

    month_abbr, day_str, time_str = parts
    month = MONTH_MAP.get(month_abbr)
    if month is None:
        return f"Unrecognized month abbreviation '{month_abbr}'."

    try:
        day = int(day_str)
    except ValueError:
        return f"Invalid day value '{day_str}'."

    if day < 1 or day > MONTH_MAX_DAYS_UNKNOWN_YEAR[month]:
        return f"Day '{day}' is out of range for month '{month_abbr}'."

    time_parts = time_str.split(":")
    if len(time_parts) != 3:
        return f"Invalid time format '{time_str}'."

    try:
        hour, minute, second = (int(part) for part in time_parts)
    except ValueError:
        return f"Non-numeric time component in '{time_str}'."

    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        return f"Time '{time_str}' is out of valid 24-hour range."

    return None


class BaseLogParser(ABC):
    """Abstract base class implemented by every TraceGuard log parser."""

    parser_name: str
    source_type: str

    @abstractmethod
    def parse_line(self, raw_line: str, line_number: int) -> ParseOutcome:
        """Parse a single physical log line and retain its 1-based line number."""
