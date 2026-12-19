"""Unified chronological timeline query, filtering, unresolved-events, and summary service."""

from __future__ import annotations

from datetime import datetime, timezone
import math
from typing import Optional

from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session

from app.models import EvidenceRecord, NormalizationGap, NormalizedEvent
from app.normalization.timestamp_normalizer import format_utc_iso_z


class TimelineQueryError(ValueError):
    """Raised when timeline filter parameters are invalid."""


def parse_utc_query_timestamp(raw_value: str, field_name: str) -> datetime:
    """Parse an ISO-8601 query timestamp containing an explicit timezone into naive UTC for SQLite."""
    cleaned = raw_value.strip()
    if not cleaned:
        raise TimelineQueryError(f"{field_name} cannot be empty.")
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise TimelineQueryError(
            f"Invalid ISO-8601 timestamp for {field_name}: '{cleaned}'."
        ) from exc
    if parsed.tzinfo is None:
        raise TimelineQueryError(
            f"{field_name} must include an explicit timezone offset or 'Z' (e.g., 2026-12-19T10:30:00Z)."
        )
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def serialize_timeline_event(
    event: NormalizedEvent,
    original_filename: Optional[str],
) -> dict[str, object]:
    """Build a safe timeline event dictionary without exposing internal filesystem paths."""
    if event.corrected_timestamp_utc is not None:
        ordering_dt = event.corrected_timestamp_utc
        timestamp_used = "corrected_timestamp_utc"
    elif event.normalized_timestamp_utc is not None:
        ordering_dt = event.normalized_timestamp_utc
        timestamp_used = "normalized_timestamp_utc"
    else:
        ordering_dt = None
        timestamp_used = None

    return {
        "event_id": event.event_id,
        "evidence_id": event.evidence_id,
        "original_filename": original_filename,
        "source_type": event.source_type,
        "parser_name": event.parser_name,
        "source_line_number": event.source_line_number,
        "original_timestamp": event.original_timestamp,
        "timezone": event.timezone,
        "normalized_timestamp_utc": format_utc_iso_z(event.normalized_timestamp_utc),
        "corrected_timestamp_utc": format_utc_iso_z(event.corrected_timestamp_utc),
        "ordering_timestamp_utc": format_utc_iso_z(ordering_dt),
        "timestamp_used": timestamp_used,
        "clock_offset_seconds": event.clock_offset_seconds,
        "event_type": event.event_type,
        "severity": event.severity,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "username": event.username,
        "hostname": event.hostname,
        "message": event.message,
        "raw_record": event.raw_record,
    }


def query_timeline(
    db: Session,
    *,
    start_utc: Optional[str] = None,
    end_utc: Optional[str] = None,
    evidence_id: Optional[str] = None,
    source_type: Optional[str] = None,
    event_type: Optional[str] = None,
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    ip: Optional[str] = None,
    username: Optional[str] = None,
    hostname: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, object]:
    """Return a paginated, database-filtered chronological timeline of resolved UTC events.

    Ordering timestamp priority:
      1. corrected_timestamp_utc (when available)
      2. normalized_timestamp_utc

    Events without either resolved UTC timestamp are excluded from chronological ordering.
    """
    start_dt = parse_utc_query_timestamp(start_utc, "start_utc") if start_utc else None
    end_dt = parse_utc_query_timestamp(end_utc, "end_utc") if end_utc else None
    if start_dt is not None and end_dt is not None and start_dt > end_dt:
        raise TimelineQueryError("start_utc must be earlier than or equal to end_utc.")

    effective_ts = func.coalesce(
        NormalizedEvent.corrected_timestamp_utc,
        NormalizedEvent.normalized_timestamp_utc,
    )

    query = (
        db.query(NormalizedEvent, EvidenceRecord.original_filename)
        .join(EvidenceRecord, EvidenceRecord.evidence_id == NormalizedEvent.evidence_id)
        .filter(effective_ts.is_not(None))
    )

    if start_dt is not None:
        query = query.filter(effective_ts >= start_dt)
    if end_dt is not None:
        query = query.filter(effective_ts <= end_dt)
    if evidence_id and evidence_id.strip():
        query = query.filter(NormalizedEvent.evidence_id == evidence_id.strip())
    if source_type and source_type.strip():
        query = query.filter(NormalizedEvent.source_type == source_type.strip().lower())
    if event_type and event_type.strip():
        query = query.filter(NormalizedEvent.event_type == event_type.strip().lower())
    if severity and severity.strip():
        query = query.filter(NormalizedEvent.severity == severity.strip().lower())
    if source_ip and source_ip.strip():
        query = query.filter(NormalizedEvent.source_ip == source_ip.strip())
    if destination_ip and destination_ip.strip():
        query = query.filter(NormalizedEvent.destination_ip == destination_ip.strip())
    if ip and ip.strip():
        target_ip = ip.strip()
        query = query.filter(
            or_(
                NormalizedEvent.source_ip == target_ip,
                NormalizedEvent.destination_ip == target_ip,
            )
        )
    if username and username.strip():
        query = query.filter(NormalizedEvent.username == username.strip())
    if hostname and hostname.strip():
        query = query.filter(NormalizedEvent.hostname == hostname.strip())
    if search and search.strip():
        pattern = f"%{_escape_like(search.strip())}%"
        query = query.filter(
            or_(
                NormalizedEvent.message.ilike(pattern, escape="\\"),
                NormalizedEvent.raw_record.ilike(pattern, escape="\\"),
                NormalizedEvent.event_type.ilike(pattern, escape="\\"),
                NormalizedEvent.username.ilike(pattern, escape="\\"),
                NormalizedEvent.source_ip.ilike(pattern, escape="\\"),
                NormalizedEvent.destination_ip.ilike(pattern, escape="\\"),
                NormalizedEvent.hostname.ilike(pattern, escape="\\"),
            )
        )

    total = query.count()
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = (
        query.order_by(
            effective_ts.asc(),
            NormalizedEvent.evidence_id.asc(),
            NormalizedEvent.source_line_number.asc(),
            NormalizedEvent.id.asc(),
        )
        .offset(offset)
        .limit(page_size)
        .all()
    )

    items = [serialize_timeline_event(event, filename) for event, filename in rows]
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


def query_unresolved_events(
    db: Session,
    *,
    evidence_id: Optional[str] = None,
    source_type: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, object]:
    """Return events that lack a usable resolved UTC timestamp, separated from the timeline."""
    query = (
        db.query(NormalizedEvent, EvidenceRecord.original_filename, NormalizationGap)
        .join(EvidenceRecord, EvidenceRecord.evidence_id == NormalizedEvent.evidence_id)
        .outerjoin(
            NormalizationGap,
            (NormalizationGap.evidence_id == NormalizedEvent.evidence_id)
            & (NormalizationGap.event_id == NormalizedEvent.event_id),
        )
        .filter(
            NormalizedEvent.corrected_timestamp_utc.is_(None),
            NormalizedEvent.normalized_timestamp_utc.is_(None),
        )
    )

    if evidence_id and evidence_id.strip():
        query = query.filter(NormalizedEvent.evidence_id == evidence_id.strip())
    if source_type and source_type.strip():
        query = query.filter(NormalizedEvent.source_type == source_type.strip().lower())

    total = query.count()
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = (
        query.order_by(
            NormalizedEvent.evidence_id.asc(),
            NormalizedEvent.source_line_number.asc(),
            NormalizedEvent.id.asc(),
        )
        .offset(offset)
        .limit(page_size)
        .all()
    )

    items = []
    for event, filename, gap in rows:
        items.append(
            {
                "event_id": event.event_id,
                "evidence_id": event.evidence_id,
                "original_filename": filename,
                "source_type": event.source_type,
                "source_line_number": event.source_line_number,
                "event_type": event.event_type,
                "severity": event.severity,
                "original_timestamp": event.original_timestamp,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
                "username": event.username,
                "hostname": event.hostname,
                "message": event.message,
                "raw_record": event.raw_record,
                "unresolved_code": gap.failure_code if gap is not None else "pending_normalization",
                "unresolved_reason": (
                    gap.failure_reason
                    if gap is not None
                    else "Timestamp normalization has not yet been executed for this event."
                ),
            }
        )

    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


def get_timeline_summary(db: Session) -> dict[str, object]:
    """Compute descriptive, non-duplicative summary statistics across all collected evidence."""
    effective_ts = func.coalesce(
        NormalizedEvent.corrected_timestamp_utc,
        NormalizedEvent.normalized_timestamp_utc,
    )

    total_evidence_files = db.query(func.count(EvidenceRecord.id)).scalar() or 0

    agg = db.query(
        func.count(NormalizedEvent.id),
        func.sum(case((effective_ts.is_not(None), 1), else_=0)),
        func.sum(case((effective_ts.is_(None), 1), else_=0)),
        func.sum(case((NormalizedEvent.source_type == "linux_syslog", 1), else_=0)),
        func.sum(case((NormalizedEvent.source_type == "apache_access", 1), else_=0)),
        func.sum(case((NormalizedEvent.source_type == "firewall", 1), else_=0)),
        func.sum(case((NormalizedEvent.event_type == "ssh_failed_login", 1), else_=0)),
        func.sum(case((NormalizedEvent.event_type == "http_auth_failure", 1), else_=0)),
        func.sum(case((NormalizedEvent.event_type == "http_forbidden", 1), else_=0)),
        func.sum(
            case(
                (NormalizedEvent.event_type.in_(("firewall_block", "firewall_drop")), 1),
                else_=0,
            )
        ),
        func.min(effective_ts),
        func.max(effective_ts),
    ).one()

    return {
        "total_evidence_files": int(total_evidence_files),
        "total_parsed_events": int(agg[0] or 0),
        "total_normalized_events": int(agg[1] or 0),
        "total_unresolved_events": int(agg[2] or 0),
        "linux_syslog_events": int(agg[3] or 0),
        "apache_access_events": int(agg[4] or 0),
        "firewall_events": int(agg[5] or 0),
        "failed_ssh_login_events": int(agg[6] or 0),
        "http_401_events": int(agg[7] or 0),
        "http_403_events": int(agg[8] or 0),
        "firewall_block_drop_events": int(agg[9] or 0),
        "earliest_resolved_timestamp_utc": format_utc_iso_z(agg[10]),
        "latest_resolved_timestamp_utc": format_utc_iso_z(agg[11]),
        "note": (
            "Descriptive statistics across collected evidence. "
            "Counts alone do not constitute attack verdicts or compromise conclusions."
        ),
    }
