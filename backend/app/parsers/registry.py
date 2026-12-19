"""Parser registry mapping supported source_type values to parser instances."""

from __future__ import annotations

from app.parsers.apache_parser import ApacheAccessLogParser
from app.parsers.base import BaseLogParser
from app.parsers.firewall_parser import FirewallLogParser
from app.parsers.syslog_parser import LinuxSyslogParser

_PARSER_FACTORIES: dict[str, type[BaseLogParser]] = {
    "linux_syslog": LinuxSyslogParser,
    "apache_access": ApacheAccessLogParser,
    "firewall": FirewallLogParser,
}


class UnsupportedSourceTypeError(ValueError):
    """Raised when an evidence source_type has no registered parser."""


def list_supported_parser_source_types() -> tuple[str, ...]:
    """Return all source_type values with explicit parser support."""
    return tuple(_PARSER_FACTORIES.keys())


def get_parser_for_source_type(source_type: str) -> BaseLogParser:
    """Select the parser registered for source_type; never guess for generic/unknown types."""
    normalized = (source_type or "").strip().lower()
    parser_cls = _PARSER_FACTORIES.get(normalized)
    if parser_cls is None:
        supported = ", ".join(list_supported_parser_source_types())
        raise UnsupportedSourceTypeError(
            f"No parser registered for source_type '{source_type}'. "
            f"Supported parseable source types: {supported}. "
            "Upload with an explicit supported source_type; TraceGuard does not guess formats."
        )
    return parser_cls()
