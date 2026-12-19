"""Parsing-gap and normalization-gap analytics service using SQLite SQL aggregates."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import math
from typing import Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import (
    EvidenceRecord,
    NormalizationGap,
    NormalizedEvent,
    ParsingGap,
    ScenarioRun,
)
from app.normalization.timestamp_normalizer import format_utc_iso_z


class GapAnalyticsQueryError(ValueError):
    """Raised when analytics filter parameters are invalid."""


def _parse_utc_bound(raw_value: str, field_name: str) -> datetime:
    cleaned = raw_value.strip()
    if not cleaned:
        raise GapAnalyticsQueryError(f"{field_name} cannot be empty.")
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise GapAnalyticsQueryError(f"Invalid ISO-8601 timestamp for {field_name}.") from exc
    if parsed.tzinfo is None:
        raise GapAnalyticsQueryError(
            f"{field_name} must include an explicit timezone offset or 'Z'."
        )
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


def _safe_pct(numerator: int, denominator: int) -> Optional[float]:
    if denominator <= 0:
        return None
    return round((numerator / denominator) * 100.0, 2)


def classify_parsing_gap(failure_reason: str) -> tuple[str, str]:
    """Map a ParsingGap failure_reason to (category, error_code)."""
    lowered = (failure_reason or "").lower()
    if "utf-8" in lowered or "encoding" in lowered or "decode" in lowered:
        return "INVALID_ENCODING", "invalid_encoding"
    if "unsupported" in lowered or "no parser" in lowered:
        return "UNSUPPORTED_FORMAT", "unsupported_format"
    if any(token in lowered for token in ("timestamp", "date", "month", "out of valid 24-hour")):
        return "INVALID_TIMESTAMP", "invalid_timestamp"
    if any(
        token in lowered
        for token in (
            "does not match",
            "malformed",
            "missing required",
            "invalid src",
            "invalid dst",
            "port",
            "ip address",
            "empty http request",
        )
    ):
        return "MALFORMED_RECORD", "malformed_record"
    return "OTHER", "parsing_other"


def classify_normalization_gap(failure_code: str) -> str:
    """Map an existing Phase 5 NormalizationGap failure_code to a gap category."""
    mapping = {
        "missing_timestamp": "MISSING_TIMESTAMP",
        "invalid_timestamp_format": "INVALID_TIMESTAMP",
        "invalid_calendar_date": "INVALID_TIMESTAMP",
        "missing_timezone": "MISSING_TIMEZONE",
        "invalid_timezone": "MISSING_TIMEZONE",
        "missing_reference_year": "MISSING_TIMEZONE",
        "ambiguous_dst_time": "AMBIGUOUS_TIMESTAMP",
        "nonexistent_dst_time": "NONEXISTENT_LOCAL_TIME",
    }
    return mapping.get((failure_code or "").lower(), "OTHER")


def _resolve_scope_evidence_ids(
    db: Session,
    *,
    evidence_id: Optional[str] = None,
    scenario_id: Optional[str] = None,
    scenario_run_id: Optional[str] = None,
) -> Optional[list[str]]:
    """Return scoped evidence IDs when scenario/run/evidence filters are supplied."""
    sets: list[set[str]] = []

    if evidence_id and evidence_id.strip():
        sets.append({evidence_id.strip()})

    if scenario_run_id and scenario_run_id.strip():
        run = db.query(ScenarioRun).filter_by(run_id=scenario_run_id.strip()).first()
        if run is None:
            return []
        try:
            ids = json.loads(run.evidence_ids_json)
            sets.append(set(ids) if isinstance(ids, list) else set())
        except json.JSONDecodeError:
            sets.append(set())

    if scenario_id and scenario_id.strip():
        runs = db.query(ScenarioRun).filter_by(scenario_id=scenario_id.strip().lower()).all()
        ids_union: set[str] = set()
        for run in runs:
            try:
                ids = json.loads(run.evidence_ids_json)
                if isinstance(ids, list):
                    ids_union.update(ids)
            except json.JSONDecodeError:
                continue
        sets.append(ids_union)

    if not sets:
        return None
    intersection = set.intersection(*sets)
    return sorted(intersection)


def _apply_common_filters(
    *,
    ev_query,
    event_query,
    pgap_query,
    ngap_query,
    scoped_ids: Optional[list[str]],
    source_type: Optional[str],
    parser_name: Optional[str],
    start_dt: Optional[datetime],
    end_dt: Optional[datetime],
):
    if scoped_ids is not None:
        ev_query = ev_query.filter(EvidenceRecord.evidence_id.in_(scoped_ids))
        event_query = event_query.filter(NormalizedEvent.evidence_id.in_(scoped_ids))
        pgap_query = pgap_query.filter(ParsingGap.evidence_id.in_(scoped_ids))
        ngap_query = ngap_query.filter(NormalizationGap.evidence_id.in_(scoped_ids))

    if source_type and source_type.strip():
        st = source_type.strip().lower()
        ev_query = ev_query.filter(EvidenceRecord.source_type == st)
        event_query = event_query.filter(NormalizedEvent.source_type == st)
        pgap_query = pgap_query.filter(EvidenceRecord.source_type == st)
        ngap_query = ngap_query.filter(EvidenceRecord.source_type == st)

    if parser_name and parser_name.strip():
        pn = parser_name.strip().lower()
        event_query = event_query.filter(NormalizedEvent.parser_name == pn)
        pgap_query = pgap_query.filter(ParsingGap.parser_name == pn)
        ngap_query = ngap_query.filter(NormalizedEvent.parser_name == pn)

    if start_dt is not None:
        pgap_query = pgap_query.filter(ParsingGap.detected_at_utc >= start_dt)
        ngap_query = ngap_query.filter(NormalizationGap.detected_at_utc >= start_dt)
        event_query = event_query.filter(NormalizedEvent.created_at >= start_dt)

    if end_dt is not None:
        pgap_query = pgap_query.filter(ParsingGap.detected_at_utc <= end_dt)
        ngap_query = ngap_query.filter(NormalizationGap.detected_at_utc <= end_dt)
        event_query = event_query.filter(NormalizedEvent.created_at <= end_dt)

    return ev_query, event_query, pgap_query, ngap_query


def _prepare_filters(
    db: Session,
    *,
    evidence_id: Optional[str],
    source_type: Optional[str],
    parser_name: Optional[str],
    scenario_id: Optional[str],
    scenario_run_id: Optional[str],
    start_utc: Optional[str],
    end_utc: Optional[str],
):
    start_dt = _parse_utc_bound(start_utc, "start_utc") if start_utc else None
    end_dt = _parse_utc_bound(end_utc, "end_utc") if end_utc else None
    if start_dt is not None and end_dt is not None and start_dt > end_dt:
        raise GapAnalyticsQueryError("start_utc must be earlier than or equal to end_utc.")

    scoped_ids = _resolve_scope_evidence_ids(
        db,
        evidence_id=evidence_id,
        scenario_id=scenario_id,
        scenario_run_id=scenario_run_id,
    )
    return scoped_ids, start_dt, end_dt


def get_gap_summary(
    db: Session,
    *,
    evidence_id: Optional[str] = None,
    source_type: Optional[str] = None,
    parser_name: Optional[str] = None,
    scenario_id: Optional[str] = None,
    scenario_run_id: Optional[str] = None,
    start_utc: Optional[str] = None,
    end_utc: Optional[str] = None,
) -> dict[str, object]:
    """Calculate parsing and normalization gap summary counts and safe percentages."""
    scoped_ids, start_dt, end_dt = _prepare_filters(
        db,
        evidence_id=evidence_id,
        source_type=source_type,
        parser_name=parser_name,
        scenario_id=scenario_id,
        scenario_run_id=scenario_run_id,
        start_utc=start_utc,
        end_utc=end_utc,
    )

    if scoped_ids == []:
        return {
            "total_evidence_files": 0,
            "total_attempted_records": 0,
            "total_parsed_events": 0,
            "total_resolved_events": 0,
            "total_parsing_gaps": 0,
            "total_normalization_gaps": 0,
            "parsing_success_percentage": None,
            "gap_percentage": None,
            "normalization_success_percentage": None,
            "highest_gap_evidence": [],
            "note": (
                "No records matched the selected filters. Percentages are null when denominator is zero. "
                "Parsing gaps and normalization gaps are tracked separately."
            ),
        }

    ev_q = db.query(func.count(EvidenceRecord.id))
    event_q = db.query(func.count(NormalizedEvent.id))
    pgap_q = (
        db.query(func.count(ParsingGap.id))
        .join(EvidenceRecord, EvidenceRecord.evidence_id == ParsingGap.evidence_id)
    )
    ngap_q = (
        db.query(func.count(NormalizationGap.id))
        .join(EvidenceRecord, EvidenceRecord.evidence_id == NormalizationGap.evidence_id)
        .join(NormalizedEvent, NormalizedEvent.event_id == NormalizationGap.event_id)
    )

    ev_q, event_q, pgap_q, ngap_q = _apply_common_filters(
        ev_query=ev_q,
        event_query=event_q,
        pgap_query=pgap_q,
        ngap_query=ngap_q,
        scoped_ids=scoped_ids,
        source_type=source_type,
        parser_name=parser_name,
        start_dt=start_dt,
        end_dt=end_dt,
    )

    total_evidence = int(ev_q.scalar() or 0)
    total_parsed = int(event_q.scalar() or 0)
    total_parsing_gaps = int(pgap_q.scalar() or 0)
    total_norm_gaps = int(ngap_q.scalar() or 0)

    resolved_q = db.query(func.count(NormalizedEvent.id)).filter(
        NormalizedEvent.normalized_timestamp_utc.is_not(None)
    )
    if scoped_ids is not None:
        resolved_q = resolved_q.filter(NormalizedEvent.evidence_id.in_(scoped_ids))
    if source_type and source_type.strip():
        resolved_q = resolved_q.filter(NormalizedEvent.source_type == source_type.strip().lower())
    if parser_name and parser_name.strip():
        resolved_q = resolved_q.filter(NormalizedEvent.parser_name == parser_name.strip().lower())
    if start_dt is not None:
        resolved_q = resolved_q.filter(NormalizedEvent.created_at >= start_dt)
    if end_dt is not None:
        resolved_q = resolved_q.filter(NormalizedEvent.created_at <= end_dt)
    total_resolved = int(resolved_q.scalar() or 0)

    total_attempted = total_parsed + total_parsing_gaps

    # Highest-gap evidence files via SQL GROUP BY.
    ev_pgaps_q = (
        db.query(
            EvidenceRecord.evidence_id,
            EvidenceRecord.original_filename,
            EvidenceRecord.source_type,
            func.count(ParsingGap.id),
        )
        .join(ParsingGap, ParsingGap.evidence_id == EvidenceRecord.evidence_id)
    )
    ev_ngaps_q = (
        db.query(
            EvidenceRecord.evidence_id,
            EvidenceRecord.original_filename,
            EvidenceRecord.source_type,
            func.count(NormalizationGap.id),
        )
        .join(NormalizationGap, NormalizationGap.evidence_id == EvidenceRecord.evidence_id)
        .join(NormalizedEvent, NormalizedEvent.event_id == NormalizationGap.event_id)
    )
    if scoped_ids is not None:
        ev_pgaps_q = ev_pgaps_q.filter(EvidenceRecord.evidence_id.in_(scoped_ids))
        ev_ngaps_q = ev_ngaps_q.filter(EvidenceRecord.evidence_id.in_(scoped_ids))
    if source_type and source_type.strip():
        st = source_type.strip().lower()
        ev_pgaps_q = ev_pgaps_q.filter(EvidenceRecord.source_type == st)
        ev_ngaps_q = ev_ngaps_q.filter(EvidenceRecord.source_type == st)
    if parser_name and parser_name.strip():
        pn = parser_name.strip().lower()
        ev_pgaps_q = ev_pgaps_q.filter(ParsingGap.parser_name == pn)
        ev_ngaps_q = ev_ngaps_q.filter(NormalizedEvent.parser_name == pn)
    if start_dt is not None:
        ev_pgaps_q = ev_pgaps_q.filter(ParsingGap.detected_at_utc >= start_dt)
        ev_ngaps_q = ev_ngaps_q.filter(NormalizationGap.detected_at_utc >= start_dt)
    if end_dt is not None:
        ev_pgaps_q = ev_pgaps_q.filter(ParsingGap.detected_at_utc <= end_dt)
        ev_ngaps_q = ev_ngaps_q.filter(NormalizationGap.detected_at_utc <= end_dt)

    merged_ev: dict[str, dict[str, object]] = {}
    for eid, fname, stype, cnt in ev_pgaps_q.group_by(
        EvidenceRecord.evidence_id, EvidenceRecord.original_filename, EvidenceRecord.source_type
    ).all():
        merged_ev[eid] = {
            "evidence_id": eid,
            "original_filename": fname,
            "source_type": stype,
            "parsing_gaps": int(cnt),
            "normalization_gaps": 0,
            "total_gaps": int(cnt),
        }
    for eid, fname, stype, cnt in ev_ngaps_q.group_by(
        EvidenceRecord.evidence_id, EvidenceRecord.original_filename, EvidenceRecord.source_type
    ).all():
        entry = merged_ev.setdefault(
            eid,
            {
                "evidence_id": eid,
                "original_filename": fname,
                "source_type": stype,
                "parsing_gaps": 0,
                "normalization_gaps": 0,
                "total_gaps": 0,
            },
        )
        entry["normalization_gaps"] = int(cnt)
        entry["total_gaps"] = int(entry["parsing_gaps"]) + int(cnt)

    highest = sorted(
        merged_ev.values(),
        key=lambda x: (-int(x["total_gaps"]), str(x["evidence_id"])),
    )[:10]

    return {
        "total_evidence_files": total_evidence,
        "total_attempted_records": total_attempted,
        "total_parsed_events": total_parsed,
        "total_resolved_events": total_resolved,
        "total_parsing_gaps": total_parsing_gaps,
        "total_normalization_gaps": total_norm_gaps,
        "parsing_success_percentage": _safe_pct(total_parsed, total_attempted),
        "gap_percentage": _safe_pct(total_parsing_gaps, total_attempted),
        "normalization_success_percentage": _safe_pct(total_resolved, total_parsed),
        "highest_gap_evidence": highest,
        "note": (
            "Parsing success rate = parsed_events / (parsed_events + parsing_gaps) * 100. "
            "Normalization gaps are tracked separately from parsing gaps. "
            "Percentages are null when denominator is zero."
        ),
    }


def get_gaps_by_source(
    db: Session,
    *,
    evidence_id: Optional[str] = None,
    source_type: Optional[str] = None,
    parser_name: Optional[str] = None,
    scenario_id: Optional[str] = None,
    scenario_run_id: Optional[str] = None,
    start_utc: Optional[str] = None,
    end_utc: Optional[str] = None,
) -> dict[str, object]:
    """Aggregate parsed events, parsing gaps, and normalization gaps by source_type and parser."""
    scoped_ids, start_dt, end_dt = _prepare_filters(
        db,
        evidence_id=evidence_id,
        source_type=source_type,
        parser_name=parser_name,
        scenario_id=scenario_id,
        scenario_run_id=scenario_run_id,
        start_utc=start_utc,
        end_utc=end_utc,
    )
    if scoped_ids == []:
        return {"by_source_type": [], "by_parser": []}

    ev_src_q = db.query(NormalizedEvent.source_type, func.count(NormalizedEvent.id))
    pg_src_q = db.query(EvidenceRecord.source_type, func.count(ParsingGap.id)).join(
        EvidenceRecord, EvidenceRecord.evidence_id == ParsingGap.evidence_id
    )
    ng_src_q = (
        db.query(EvidenceRecord.source_type, func.count(NormalizationGap.id))
        .join(EvidenceRecord, EvidenceRecord.evidence_id == NormalizationGap.evidence_id)
        .join(NormalizedEvent, NormalizedEvent.event_id == NormalizationGap.event_id)
    )

    ev_pr_q = db.query(
        NormalizedEvent.source_type, NormalizedEvent.parser_name, func.count(NormalizedEvent.id)
    )
    pg_pr_q = db.query(
        EvidenceRecord.source_type, ParsingGap.parser_name, func.count(ParsingGap.id)
    ).join(EvidenceRecord, EvidenceRecord.evidence_id == ParsingGap.evidence_id)
    ng_pr_q = (
        db.query(
            EvidenceRecord.source_type, NormalizedEvent.parser_name, func.count(NormalizationGap.id)
        )
        .join(EvidenceRecord, EvidenceRecord.evidence_id == NormalizationGap.evidence_id)
        .join(NormalizedEvent, NormalizedEvent.event_id == NormalizationGap.event_id)
    )

    def apply(q, ev_col, st_col, pn_col, dt_col):
        if scoped_ids is not None:
            q = q.filter(ev_col.in_(scoped_ids))
        if source_type and source_type.strip():
            q = q.filter(st_col == source_type.strip().lower())
        if parser_name and parser_name.strip():
            q = q.filter(pn_col == parser_name.strip().lower())
        if start_dt is not None:
            q = q.filter(dt_col >= start_dt)
        if end_dt is not None:
            q = q.filter(dt_col <= end_dt)
        return q

    ev_src_q = apply(ev_src_q, NormalizedEvent.evidence_id, NormalizedEvent.source_type, NormalizedEvent.parser_name, NormalizedEvent.created_at)
    pg_src_q = apply(pg_src_q, ParsingGap.evidence_id, EvidenceRecord.source_type, ParsingGap.parser_name, ParsingGap.detected_at_utc)
    ng_src_q = apply(ng_src_q, NormalizationGap.evidence_id, EvidenceRecord.source_type, NormalizedEvent.parser_name, NormalizationGap.detected_at_utc)

    ev_pr_q = apply(ev_pr_q, NormalizedEvent.evidence_id, NormalizedEvent.source_type, NormalizedEvent.parser_name, NormalizedEvent.created_at)
    pg_pr_q = apply(pg_pr_q, ParsingGap.evidence_id, EvidenceRecord.source_type, ParsingGap.parser_name, ParsingGap.detected_at_utc)
    ng_pr_q = apply(ng_pr_q, NormalizationGap.evidence_id, EvidenceRecord.source_type, NormalizedEvent.parser_name, NormalizationGap.detected_at_utc)

    src_map: dict[str, dict[str, int]] = defaultdict(lambda: {"parsed": 0, "pgaps": 0, "ngaps": 0})
    for st, cnt in ev_src_q.group_by(NormalizedEvent.source_type).all():
        src_map[st]["parsed"] += int(cnt)
    for st, cnt in pg_src_q.group_by(EvidenceRecord.source_type).all():
        src_map[st]["pgaps"] += int(cnt)
    for st, cnt in ng_src_q.group_by(EvidenceRecord.source_type).all():
        src_map[st]["ngaps"] += int(cnt)

    by_source_type = []
    for st in sorted(src_map.keys()):
        d = src_map[st]
        attempted = d["parsed"] + d["pgaps"]
        by_source_type.append(
            {
                "source_type": st,
                "parser_name": None,
                "parsed_events": d["parsed"],
                "parsing_gaps": d["pgaps"],
                "normalization_gaps": d["ngaps"],
                "attempted_records": attempted,
                "parsing_success_percentage": _safe_pct(d["parsed"], attempted),
                "gap_percentage": _safe_pct(d["pgaps"], attempted),
            }
        )

    pr_map: dict[tuple[str, str], dict[str, int]] = defaultdict(
        lambda: {"parsed": 0, "pgaps": 0, "ngaps": 0}
    )
    for st, pn, cnt in ev_pr_q.group_by(NormalizedEvent.source_type, NormalizedEvent.parser_name).all():
        pr_map[(st, pn or "unknown")]["parsed"] += int(cnt)
    for st, pn, cnt in pg_pr_q.group_by(EvidenceRecord.source_type, ParsingGap.parser_name).all():
        pr_map[(st, pn or "unknown")]["pgaps"] += int(cnt)
    for st, pn, cnt in ng_pr_q.group_by(EvidenceRecord.source_type, NormalizedEvent.parser_name).all():
        pr_map[(st, pn or "unknown")]["ngaps"] += int(cnt)

    by_parser = []
    for (st, pn) in sorted(pr_map.keys()):
        d = pr_map[(st, pn)]
        attempted = d["parsed"] + d["pgaps"]
        by_parser.append(
            {
                "source_type": st,
                "parser_name": pn,
                "parsed_events": d["parsed"],
                "parsing_gaps": d["pgaps"],
                "normalization_gaps": d["ngaps"],
                "attempted_records": attempted,
                "parsing_success_percentage": _safe_pct(d["parsed"], attempted),
                "gap_percentage": _safe_pct(d["pgaps"], attempted),
            }
        )

    return {"by_source_type": by_source_type, "by_parser": by_parser}


def get_gaps_by_category(
    db: Session,
    *,
    evidence_id: Optional[str] = None,
    source_type: Optional[str] = None,
    parser_name: Optional[str] = None,
    scenario_id: Optional[str] = None,
    scenario_run_id: Optional[str] = None,
    start_utc: Optional[str] = None,
    end_utc: Optional[str] = None,
) -> dict[str, object]:
    """Return parsing and normalization gap breakdowns by category and error code."""
    scoped_ids, start_dt, end_dt = _prepare_filters(
        db,
        evidence_id=evidence_id,
        source_type=source_type,
        parser_name=parser_name,
        scenario_id=scenario_id,
        scenario_run_id=scenario_run_id,
        start_utc=start_utc,
        end_utc=end_utc,
    )
    if scoped_ids == []:
        return {
            "parsing_gap_categories": [],
            "normalization_gap_categories": [],
            "normalization_failure_reasons": [],
        }

    pg_q = db.query(ParsingGap.failure_reason).join(
        EvidenceRecord, EvidenceRecord.evidence_id == ParsingGap.evidence_id
    )
    ng_q = (
        db.query(NormalizationGap.failure_code, NormalizationGap.failure_reason)
        .join(EvidenceRecord, EvidenceRecord.evidence_id == NormalizationGap.evidence_id)
        .join(NormalizedEvent, NormalizedEvent.event_id == NormalizationGap.event_id)
    )
    if scoped_ids is not None:
        pg_q = pg_q.filter(ParsingGap.evidence_id.in_(scoped_ids))
        ng_q = ng_q.filter(NormalizationGap.evidence_id.in_(scoped_ids))
    if source_type and source_type.strip():
        st = source_type.strip().lower()
        pg_q = pg_q.filter(EvidenceRecord.source_type == st)
        ng_q = ng_q.filter(EvidenceRecord.source_type == st)
    if parser_name and parser_name.strip():
        pn = parser_name.strip().lower()
        pg_q = pg_q.filter(ParsingGap.parser_name == pn)
        ng_q = ng_q.filter(NormalizedEvent.parser_name == pn)
    if start_dt is not None:
        pg_q = pg_q.filter(ParsingGap.detected_at_utc >= start_dt)
        ng_q = ng_q.filter(NormalizationGap.detected_at_utc >= start_dt)
    if end_dt is not None:
        pg_q = pg_q.filter(ParsingGap.detected_at_utc <= end_dt)
        ng_q = ng_q.filter(NormalizationGap.detected_at_utc <= end_dt)

    pg_counts: Counter[tuple[str, str]] = Counter()
    for (reason,) in pg_q.all():
        cat, code = classify_parsing_gap(reason)
        pg_counts[(cat, code)] += 1

    ng_counts: Counter[tuple[str, str]] = Counter()
    ng_reasons: Counter[tuple[str, str]] = Counter()
    for code, reason in ng_q.all():
        cat = classify_normalization_gap(code)
        ng_counts[(cat, code)] += 1
        ng_reasons[(code, reason)] += 1

    return {
        "parsing_gap_categories": [
            {"gap_type": "parsing", "category": cat, "error_code": code, "count": cnt}
            for (cat, code), cnt in sorted(pg_counts.items(), key=lambda x: (-x[1], x[0][0]))
        ],
        "normalization_gap_categories": [
            {"gap_type": "normalization", "category": cat, "error_code": code, "count": cnt}
            for (cat, code), cnt in sorted(ng_counts.items(), key=lambda x: (-x[1], x[0][0]))
        ],
        "normalization_failure_reasons": [
            {"error_code": code, "reason": reason, "count": cnt}
            for (code, reason), cnt in sorted(ng_reasons.items(), key=lambda x: (-x[1], x[0][0]))
        ],
    }


def get_gap_details(
    db: Session,
    *,
    gap_type: Optional[str] = None,
    category: Optional[str] = None,
    evidence_id: Optional[str] = None,
    source_type: Optional[str] = None,
    parser_name: Optional[str] = None,
    scenario_id: Optional[str] = None,
    scenario_run_id: Optional[str] = None,
    start_utc: Optional[str] = None,
    end_utc: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, object]:
    """Return searchable, paginated individual parsing and normalization gap details."""
    normalized_type: Optional[str] = None
    if gap_type and gap_type.strip():
        gt = gap_type.strip().lower()
        if gt not in ("parsing", "normalization"):
            raise GapAnalyticsQueryError("gap_type must be 'parsing' or 'normalization'.")
        normalized_type = gt

    scoped_ids, start_dt, end_dt = _prepare_filters(
        db,
        evidence_id=evidence_id,
        source_type=source_type,
        parser_name=parser_name,
        scenario_id=scenario_id,
        scenario_run_id=scenario_run_id,
        start_utc=start_utc,
        end_utc=end_utc,
    )
    if scoped_ids == []:
        return {"items": [], "total": 0, "page": page, "page_size": page_size, "total_pages": 0}

    cat_filter = category.strip().upper() if category and category.strip() else None
    search_lower = search.strip().lower() if search and search.strip() else None

    combined: list[dict[str, object]] = []

    if normalized_type in (None, "parsing"):
        pg_q = db.query(ParsingGap, EvidenceRecord.original_filename, EvidenceRecord.source_type).join(
            EvidenceRecord, EvidenceRecord.evidence_id == ParsingGap.evidence_id
        )
        if scoped_ids is not None:
            pg_q = pg_q.filter(ParsingGap.evidence_id.in_(scoped_ids))
        if source_type and source_type.strip():
            pg_q = pg_q.filter(EvidenceRecord.source_type == source_type.strip().lower())
        if parser_name and parser_name.strip():
            pg_q = pg_q.filter(ParsingGap.parser_name == parser_name.strip().lower())
        if start_dt is not None:
            pg_q = pg_q.filter(ParsingGap.detected_at_utc >= start_dt)
        if end_dt is not None:
            pg_q = pg_q.filter(ParsingGap.detected_at_utc <= end_dt)

        for gap, fname, stype in pg_q.all():
            cat, code = classify_parsing_gap(gap.failure_reason)
            if cat_filter and cat != cat_filter:
                continue
            if search_lower and not (
                search_lower in (gap.raw_record or "").lower()
                or search_lower in (gap.failure_reason or "").lower()
                or search_lower in code.lower()
                or search_lower in fname.lower()
            ):
                continue
            combined.append(
                {
                    "gap_id": gap.id,
                    "gap_type": "parsing",
                    "evidence_id": gap.evidence_id,
                    "original_filename": fname,
                    "source_type": stype,
                    "parser_name": gap.parser_name,
                    "source_line_number": gap.source_line_number,
                    "raw_record": gap.raw_record,
                    "original_timestamp": None,
                    "error_code": code,
                    "category": cat,
                    "reason": gap.failure_reason,
                    "detected_at_utc": format_utc_iso_z(gap.detected_at_utc),
                }
            )

    if normalized_type in (None, "normalization"):
        ng_q = (
            db.query(
                NormalizationGap,
                EvidenceRecord.original_filename,
                EvidenceRecord.source_type,
                NormalizedEvent.parser_name,
                NormalizedEvent.raw_record,
            )
            .join(EvidenceRecord, EvidenceRecord.evidence_id == NormalizationGap.evidence_id)
            .join(NormalizedEvent, NormalizedEvent.event_id == NormalizationGap.event_id)
        )
        if scoped_ids is not None:
            ng_q = ng_q.filter(NormalizationGap.evidence_id.in_(scoped_ids))
        if source_type and source_type.strip():
            ng_q = ng_q.filter(EvidenceRecord.source_type == source_type.strip().lower())
        if parser_name and parser_name.strip():
            ng_q = ng_q.filter(NormalizedEvent.parser_name == parser_name.strip().lower())
        if start_dt is not None:
            ng_q = ng_q.filter(NormalizationGap.detected_at_utc >= start_dt)
        if end_dt is not None:
            ng_q = ng_q.filter(NormalizationGap.detected_at_utc <= end_dt)

        for gap, fname, stype, pname, raw_rec in ng_q.all():
            cat = classify_normalization_gap(gap.failure_code)
            if cat_filter and cat != cat_filter:
                continue
            if search_lower and not (
                search_lower in (raw_rec or "").lower()
                or search_lower in (gap.failure_reason or "").lower()
                or search_lower in (gap.failure_code or "").lower()
                or search_lower in fname.lower()
            ):
                continue
            combined.append(
                {
                    "gap_id": gap.id,
                    "gap_type": "normalization",
                    "evidence_id": gap.evidence_id,
                    "original_filename": fname,
                    "source_type": stype,
                    "parser_name": pname,
                    "source_line_number": gap.source_line_number,
                    "raw_record": raw_rec,
                    "original_timestamp": gap.original_timestamp,
                    "error_code": gap.failure_code,
                    "category": cat,
                    "reason": gap.failure_reason,
                    "detected_at_utc": format_utc_iso_z(gap.detected_at_utc),
                }
            )

    combined.sort(
        key=lambda item: (
            str(item["evidence_id"]),
            int(item["source_line_number"]),
            str(item["gap_type"]),
            int(item["gap_id"]),
        )
    )
    total = len(combined)
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size
    page_items = combined[offset : offset + page_size]

    return {
        "items": page_items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }
