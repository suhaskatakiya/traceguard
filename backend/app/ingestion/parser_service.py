"""Parsing orchestration service linking preserved evidence files to SQLite tables."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import ORIGINALS_DIR
from app.integrity.verification import (
    EvidenceFileUnavailableError,
    EvidenceNotFoundError,
    _resolve_within_originals,
)
from app.models import EvidenceRecord, NormalizationGap, NormalizedEvent, ParsingGap
from app.parsers.base import ParsedEventData, ParseError
from app.parsers.registry import get_parser_for_source_type

UTF8_BOM = b"\xef\xbb\xbf"


class ParsingServiceError(RuntimeError):
    """Raised when parsing fails due to I/O or database persistence errors."""


def _make_event_id(evidence_id: str, line_number: int) -> str:
    """Build a deterministic, unique event identifier per evidence record and line number."""
    return f"EVT-{evidence_id}-L{line_number:06d}"


def parse_evidence_record(
    db: Session,
    evidence_id: str,
    originals_dir: Path = ORIGINALS_DIR,
) -> dict[str, object]:
    """Read an evidence file read-only, parse lines, and atomically store events and gaps.

    Reprocessing strategy (repeat-safe):
      1. Validate evidence existence, file accessibility, and parser support before writing.
      2. Parse all physical lines in memory while preserving 1-based line numbers.
      3. Within a single database transaction, delete existing NormalizedEvent and ParsingGap
         rows for this evidence_id and insert the fresh parse output.
      4. Never modify the original evidence file, its SHA-256 hash, or its custody history.

    Decoding strategy:
      - Reads bytes in read-only binary mode ('rb').
      - Supports UTF-8 and UTF-8 with BOM (strips leading BOM in memory only on line 1).
      - Lines containing invalid UTF-8 bytes are not dropped or silently guessed; they are
        recorded in parsing_gaps using a latin-1 representation for safe inspection.
    """
    record = db.query(EvidenceRecord).filter_by(evidence_id=evidence_id).first()
    if record is None:
        raise EvidenceNotFoundError("Evidence record not found.")

    # Fail fast for generic/unsupported source types before touching DB or files.
    parser = get_parser_for_source_type(record.source_type)

    target_path = _resolve_within_originals(Path(record.original_file_path), originals_dir)
    if not target_path.exists() or not target_path.is_file():
        raise EvidenceFileUnavailableError(
            "Original evidence file is missing or inaccessible."
        )

    parsed_events: list[ParsedEventData] = []
    parsing_gaps: list[ParseError] = []
    total_lines = 0
    blank_lines_skipped = 0
    saw_bom = False
    saw_decode_gap = False

    try:
        with target_path.open("rb") as handle:
            for line_number, raw_bytes in enumerate(handle, start=1):
                total_lines += 1

                if line_number == 1 and raw_bytes.startswith(UTF8_BOM):
                    saw_bom = True
                    decode_bytes = raw_bytes[len(UTF8_BOM):]
                else:
                    decode_bytes = raw_bytes

                try:
                    decoded_line = decode_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    saw_decode_gap = True
                    raw_repr = decode_bytes.rstrip(b"\r\n").decode("latin-1")
                    parsing_gaps.append(
                        ParseError(
                            source_line_number=line_number,
                            parser_name=parser.parser_name,
                            raw_record=raw_repr,
                            failure_reason=(
                                "Invalid UTF-8 byte sequence; raw bytes represented via "
                                "latin-1 for inspection."
                            ),
                        )
                    )
                    continue

                if not decoded_line.strip():
                    blank_lines_skipped += 1
                    continue

                outcome = parser.parse_line(decoded_line, line_number)
                if isinstance(outcome, ParsedEventData):
                    parsed_events.append(outcome)
                else:
                    parsing_gaps.append(outcome)
    except OSError as exc:
        raise ParsingServiceError("Failed to read original evidence file for parsing.") from exc

    # Neutral per-file path frequency summary for Apache logs (no attack conclusions).
    repeated_paths: dict[str, int] | None = None
    if record.source_type == "apache_access" and parsed_events:
        path_counts = Counter(
            event.details["request_path"]
            for event in parsed_events
            if isinstance(event.details.get("request_path"), str)
        )
        duplicates = {path: count for path, count in path_counts.items() if count > 1}
        if duplicates:
            repeated_paths = dict(sorted(duplicates.items(), key=lambda item: (-item[1], item[0])))

    if saw_decode_gap:
        encoding_used = "utf-8 (with decode gaps)"
    elif saw_bom:
        encoding_used = "utf-8-sig"
    else:
        encoding_used = "utf-8"

    try:
        had_existing_events = (
            db.query(NormalizedEvent.id).filter_by(evidence_id=record.evidence_id).first()
            is not None
        )
        had_existing_gaps = (
            db.query(ParsingGap.id).filter_by(evidence_id=record.evidence_id).first()
            is not None
        )
        reprocessed = had_existing_events or had_existing_gaps

        # Clear previous parse and normalization gap outputs for this evidence record atomically.
        db.query(NormalizationGap).filter_by(evidence_id=record.evidence_id).delete(
            synchronize_session=False
        )
        db.query(NormalizedEvent).filter_by(evidence_id=record.evidence_id).delete(
            synchronize_session=False
        )
        db.query(ParsingGap).filter_by(evidence_id=record.evidence_id).delete(
            synchronize_session=False
        )

        event_rows = [
            NormalizedEvent(
                event_id=_make_event_id(record.evidence_id, event.source_line_number),
                evidence_id=record.evidence_id,
                source_type=event.source_type,
                parser_name=event.parser_name,
                original_timestamp=event.original_timestamp,
                timezone=event.timezone,
                # Explicitly leave UTC normalization & skew correction unset until Phase 5.
                normalized_timestamp_utc=None,
                clock_offset_seconds=0,
                corrected_timestamp_utc=None,
                event_type=event.event_type,
                severity=event.severity,
                source_ip=event.source_ip,
                destination_ip=event.destination_ip,
                username=event.username,
                hostname=event.hostname,
                message=event.message,
                raw_record=event.raw_record,
                metadata_json=json.dumps(event.details, sort_keys=True) if event.details else None,
                source_line_number=event.source_line_number,
            )
            for event in parsed_events
        ]

        gap_rows = [
            ParsingGap(
                evidence_id=record.evidence_id,
                source_line_number=gap.source_line_number,
                raw_record=gap.raw_record,
                failure_reason=gap.failure_reason,
                parser_name=gap.parser_name,
            )
            for gap in parsing_gaps
        ]

        if event_rows:
            db.add_all(event_rows)
        if gap_rows:
            db.add_all(gap_rows)

        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise ParsingServiceError("Failed to persist parsed events and parsing gaps.") from exc

    status = "COMPLETED_WITH_GAPS" if parsing_gaps else "COMPLETED"
    return {
        "evidence_id": record.evidence_id,
        "source_type": record.source_type,
        "parser_name": parser.parser_name,
        "status": status,
        "total_lines": total_lines,
        "blank_lines_skipped": blank_lines_skipped,
        "parsed_events_count": len(parsed_events),
        "parsing_gaps_count": len(parsing_gaps),
        "reprocessed": reprocessed,
        "encoding_used": encoding_used,
        "repeated_paths": repeated_paths,
    }
