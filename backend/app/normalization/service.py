"""Database orchestration service for per-evidence timestamp normalization."""

from __future__ import annotations

import json
import math
from typing import Any, Optional

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import (
    MAX_CLOCK_OFFSET_SECONDS,
    MAX_REFERENCE_YEAR,
    MIN_CLOCK_OFFSET_SECONDS,
    MIN_REFERENCE_YEAR,
)
from app.integrity.verification import EvidenceNotFoundError
from app.models import EvidenceRecord, NormalizationGap, NormalizedEvent, SourceConfiguration
from app.normalization.timestamp_normalizer import (
    InvalidTimezoneError,
    format_utc_iso_z,
    normalize_event_timestamp,
    validate_iana_timezone,
)


class InvalidNormalizationConfigError(ValueError):
    """Raised when investigator-supplied normalization settings fail validation."""


class NormalizationServiceError(RuntimeError):
    """Raised when persisting normalization updates fails."""


def _build_assumptions_text(
    source_type: str,
    timezone_name: Optional[str],
    reference_year: Optional[int],
    clock_offset_seconds: int,
    dst_fold: Optional[int],
) -> str:
    parts = [
        f"Investigator-supplied configuration for source_type='{source_type}':",
        f"timezone={timezone_name or 'unset'}",
        f"reference_year={reference_year if reference_year is not None else 'unset'}",
        f"clock_offset_seconds={clock_offset_seconds} "
        "(positive = source clock ahead of reference; corrected = normalized - offset)",
        f"dst_fold={dst_fold if dst_fold is not None else 'unset'}",
    ]
    if source_type == "apache_access":
        parts.append("Note: Apache embedded timezone offsets always take precedence over configured timezone.")
    parts.append(
        "Timestamp correction is an investigative assumption, not proof of actual clock time."
    )
    return " | ".join(parts)


def configure_evidence_normalization(
    db: Session,
    evidence_id: str,
    *,
    timezone_name: Optional[str] = None,
    reference_year: Optional[int] = None,
    clock_offset_seconds: int = 0,
    dst_fold: Optional[int] = None,
    description: Optional[str] = None,
) -> dict[str, object]:
    """Create or update explicit normalization configuration scoped strictly to one evidence_id."""
    record = db.query(EvidenceRecord).filter_by(evidence_id=evidence_id).first()
    if record is None:
        raise EvidenceNotFoundError("Evidence record not found.")

    validated_tz: Optional[str] = None
    if timezone_name is not None and timezone_name.strip():
        try:
            validate_iana_timezone(timezone_name)
        except InvalidTimezoneError as exc:
            raise InvalidNormalizationConfigError(str(exc)) from exc
        validated_tz = timezone_name.strip()

    if reference_year is not None and not (MIN_REFERENCE_YEAR <= reference_year <= MAX_REFERENCE_YEAR):
        raise InvalidNormalizationConfigError(
            f"reference_year must be between {MIN_REFERENCE_YEAR} and {MAX_REFERENCE_YEAR}."
        )

    if not (MIN_CLOCK_OFFSET_SECONDS <= clock_offset_seconds <= MAX_CLOCK_OFFSET_SECONDS):
        raise InvalidNormalizationConfigError(
            f"clock_offset_seconds must be between {MIN_CLOCK_OFFSET_SECONDS} and {MAX_CLOCK_OFFSET_SECONDS}."
        )

    if dst_fold is not None and dst_fold not in (0, 1):
        raise InvalidNormalizationConfigError("dst_fold must be 0, 1, or null.")

    cfg = db.query(SourceConfiguration).filter_by(evidence_id=evidence_id).first()
    if cfg is None:
        cfg = SourceConfiguration(
            evidence_id=evidence_id,
            source_name=f"evidence:{evidence_id}",
            source_type=record.source_type,
            timezone=validated_tz,
            reference_year=reference_year,
            clock_offset_seconds=clock_offset_seconds,
            dst_fold=dst_fold,
            description=description,
        )
        db.add(cfg)
    else:
        cfg.source_type = record.source_type
        cfg.timezone = validated_tz
        cfg.reference_year = reference_year
        cfg.clock_offset_seconds = clock_offset_seconds
        cfg.dst_fold = dst_fold
        cfg.description = description

    try:
        db.commit()
        db.refresh(cfg)
    except SQLAlchemyError as exc:
        db.rollback()
        raise NormalizationServiceError("Failed to save normalization configuration.") from exc

    return {
        "evidence_id": evidence_id,
        "source_type": cfg.source_type,
        "timezone": cfg.timezone,
        "reference_year": cfg.reference_year,
        "clock_offset_seconds": cfg.clock_offset_seconds,
        "dst_fold": cfg.dst_fold,
        "description": cfg.description,
        "assumptions": _build_assumptions_text(
            source_type=cfg.source_type,
            timezone_name=cfg.timezone,
            reference_year=cfg.reference_year,
            clock_offset_seconds=cfg.clock_offset_seconds,
            dst_fold=cfg.dst_fold,
        ),
        "created_at": cfg.created_at,
        "updated_at": cfg.updated_at,
    }


def _load_metadata(raw_json: Optional[str]) -> dict[str, Any]:
    if not raw_json:
        return {}
    try:
        data = json.loads(raw_json)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


def normalize_evidence_events(db: Session, evidence_id: str) -> dict[str, object]:
    """Normalize all parsed events for one evidence record without altering original evidence.

    Repeat-safe: replaces normalization_gaps for this evidence_id and recomputes
    normalized_timestamp_utc / corrected_timestamp_utc inside a single DB transaction.
    Never modifies original_timestamp, raw_record, EvidenceRecord.sha256_hash, or files on disk.
    """
    record = db.query(EvidenceRecord).filter_by(evidence_id=evidence_id).first()
    if record is None:
        raise EvidenceNotFoundError("Evidence record not found.")

    cfg = db.query(SourceConfiguration).filter_by(evidence_id=evidence_id).first()
    configured_tz = cfg.timezone if cfg is not None else None
    reference_year = cfg.reference_year if cfg is not None else None
    clock_offset_seconds = cfg.clock_offset_seconds if cfg is not None else 0
    dst_fold = cfg.dst_fold if cfg is not None else None

    events = (
        db.query(NormalizedEvent)
        .filter_by(evidence_id=evidence_id)
        .order_by(NormalizedEvent.source_line_number.asc())
        .all()
    )

    if not events:
        try:
            db.query(NormalizationGap).filter_by(evidence_id=evidence_id).delete(
                synchronize_session=False
            )
            db.commit()
        except SQLAlchemyError as exc:
            db.rollback()
            raise NormalizationServiceError("Failed to clear stale normalization gaps.") from exc

        return {
            "evidence_id": evidence_id,
            "source_type": record.source_type,
            "status": "NO_EVENTS",
            "total_events": 0,
            "normalized_events_count": 0,
            "unresolved_events_count": 0,
            "clock_skew_applied_count": 0,
            "configured_timezone": configured_tz,
            "reference_year": reference_year,
            "clock_offset_seconds": clock_offset_seconds,
            "dst_fold": dst_fold,
            "note": (
                "No parsed events found for this evidence record. "
                "Timestamp correction is an investigative assumption, not proof of actual clock time."
            ),
        }

    normalized_count = 0
    unresolved_count = 0
    skew_applied_count = 0
    new_gaps: list[NormalizationGap] = []

    for event in events:
        meta = _load_metadata(event.metadata_json)
        syslog_format = meta.get("syslog_format")
        # Preserve any parser-extracted timezone offset verbatim; never overwrite it.
        original_extracted_tz = meta.get("original_extracted_timezone", event.timezone)

        result = normalize_event_timestamp(
            source_type=event.source_type,
            original_timestamp=event.original_timestamp,
            extracted_timezone=original_extracted_tz,
            syslog_format=syslog_format,
            configured_timezone=configured_tz,
            reference_year=reference_year,
            clock_offset_seconds=clock_offset_seconds,
            dst_fold=dst_fold,
        )

        event.clock_offset_seconds = clock_offset_seconds
        event.normalized_timestamp_utc = result.normalized_timestamp_utc
        event.corrected_timestamp_utc = result.corrected_timestamp_utc
        # Keep parser-extracted timezone untouched; populate only when originally absent.
        if original_extracted_tz is None and result.resolved:
            event.timezone = result.effective_timezone

        norm_meta = dict(result.assumption_metadata)
        norm_meta["original_extracted_timezone"] = original_extracted_tz
        meta["original_extracted_timezone"] = original_extracted_tz
        meta["normalization"] = norm_meta
        event.metadata_json = json.dumps(meta, sort_keys=True)

        if result.resolved:
            normalized_count += 1
            if clock_offset_seconds != 0:
                skew_applied_count += 1
        else:
            unresolved_count += 1
            new_gaps.append(
                NormalizationGap(
                    evidence_id=evidence_id,
                    event_id=event.event_id,
                    source_line_number=event.source_line_number,
                    original_timestamp=event.original_timestamp,
                    stage="timestamp_normalization",
                    failure_code=result.failure_code or "unresolved",
                    failure_reason=result.failure_reason or "Timestamp could not be normalized.",
                )
            )

    try:
        db.query(NormalizationGap).filter_by(evidence_id=evidence_id).delete(
            synchronize_session=False
        )
        if new_gaps:
            db.add_all(new_gaps)
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise NormalizationServiceError("Failed to persist normalized timestamps.") from exc

    status = "COMPLETED_WITH_GAPS" if unresolved_count > 0 else "COMPLETED"
    return {
        "evidence_id": evidence_id,
        "source_type": record.source_type,
        "status": status,
        "total_events": len(events),
        "normalized_events_count": normalized_count,
        "unresolved_events_count": unresolved_count,
        "clock_skew_applied_count": skew_applied_count,
        "configured_timezone": configured_tz,
        "reference_year": reference_year,
        "clock_offset_seconds": clock_offset_seconds,
        "dst_fold": dst_fold,
        "note": (
            "Normalized timestamps and clock-skew adjustments are investigative assumptions, "
            "not proof of actual clock time. Original timestamps and evidence hashes are preserved."
        ),
    }


def get_normalization_status(db: Session, evidence_id: str) -> dict[str, object]:
    """Return current normalization metrics and configuration snapshot for one evidence record."""
    record = db.query(EvidenceRecord).filter_by(evidence_id=evidence_id).first()
    if record is None:
        raise EvidenceNotFoundError("Evidence record not found.")

    cfg = db.query(SourceConfiguration).filter_by(evidence_id=evidence_id).first()
    total_events = db.query(NormalizedEvent).filter_by(evidence_id=evidence_id).count()
    normalized_count = (
        db.query(NormalizedEvent)
        .filter(
            NormalizedEvent.evidence_id == evidence_id,
            NormalizedEvent.normalized_timestamp_utc.is_not(None),
        )
        .count()
    )
    unresolved_count = db.query(NormalizationGap).filter_by(evidence_id=evidence_id).count()
    skew_applied_count = (
        db.query(NormalizedEvent)
        .filter(
            NormalizedEvent.evidence_id == evidence_id,
            NormalizedEvent.normalized_timestamp_utc.is_not(None),
            NormalizedEvent.clock_offset_seconds != 0,
        )
        .count()
    )

    if total_events == 0:
        norm_status = "NO_EVENTS"
    elif normalized_count == 0 and unresolved_count == 0:
        norm_status = "PENDING"
    elif unresolved_count > 0:
        norm_status = "COMPLETED_WITH_GAPS"
    elif normalized_count == total_events:
        norm_status = "COMPLETED"
    else:
        norm_status = "PARTIAL"

    return {
        "evidence_id": evidence_id,
        "source_type": record.source_type,
        "total_events": total_events,
        "normalized_events_count": normalized_count,
        "unresolved_events_count": unresolved_count,
        "clock_skew_applied_count": skew_applied_count,
        "configured_timezone": cfg.timezone if cfg is not None else None,
        "reference_year": cfg.reference_year if cfg is not None else None,
        "clock_offset_seconds": cfg.clock_offset_seconds if cfg is not None else 0,
        "dst_fold": cfg.dst_fold if cfg is not None else None,
        "normalization_status": norm_status,
    }


def get_normalized_events_page(
    db: Session,
    evidence_id: str,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, object]:
    """Return paginated normalized event timestamp views with any unresolved reasons."""
    exists = db.query(EvidenceRecord.id).filter_by(evidence_id=evidence_id).first()
    if exists is None:
        raise EvidenceNotFoundError("Evidence record not found.")

    query = db.query(NormalizedEvent).filter_by(evidence_id=evidence_id)
    total = query.count()
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = (
        query.order_by(NormalizedEvent.source_line_number.asc())
        .offset(offset)
        .limit(page_size)
        .all()
    )

    event_ids = [row.event_id for row in rows]
    gap_map: dict[str, NormalizationGap] = {}
    if event_ids:
        gaps = (
            db.query(NormalizationGap)
            .filter(
                NormalizationGap.evidence_id == evidence_id,
                NormalizationGap.event_id.in_(event_ids),
            )
            .all()
        )
        gap_map = {gap.event_id: gap for gap in gaps}

    items = []
    for row in rows:
        gap = gap_map.get(row.event_id)
        if row.normalized_timestamp_utc is not None:
            resolution_status = "normalized"
        elif gap is not None:
            resolution_status = "unresolved"
        else:
            resolution_status = "pending"

        items.append(
            {
                "event_id": row.event_id,
                "evidence_id": row.evidence_id,
                "source_type": row.source_type,
                "source_line_number": row.source_line_number,
                "event_type": row.event_type,
                "original_timestamp": row.original_timestamp,
                "timezone": row.timezone,
                "normalized_timestamp_utc": format_utc_iso_z(row.normalized_timestamp_utc),
                "corrected_timestamp_utc": format_utc_iso_z(row.corrected_timestamp_utc),
                "clock_offset_seconds": row.clock_offset_seconds,
                "resolution_status": resolution_status,
                "unresolved_code": gap.failure_code if gap is not None else None,
                "unresolved_reason": gap.failure_reason if gap is not None else None,
            }
        )

    return {
        "evidence_id": evidence_id,
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }
