"""Report orchestration service reusing existing TraceGuard services cleanly."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Optional
import uuid

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.analytics.gap_analytics import get_gap_details, get_gap_summary, get_gaps_by_category
from app.config import REPORTS_DIR
from app.correlation.correlation_engine import compute_correlations
from app.correlation.timeline_service import (
    TimelineQueryError,
    parse_utc_query_timestamp,
    query_timeline,
    query_unresolved_events,
)
from app.models import EvidenceRecord, GeneratedReport, ScenarioRun
from app.normalization.timestamp_normalizer import format_utc_iso_z
from app.reporting.pdf_generator import build_incident_report_pdf
from app.reporting.report_models import (
    CorrelationReportRow,
    EvidenceInventoryRow,
    GapCategoryRow,
    GapDetailRow,
    ReportContext,
    TimelineReportRow,
    UnresolvedReportRow,
)
from app.scenarios.registry import ScenarioNotFoundError, get_scenario

_REPORT_ID_RE = re.compile(r"^RPT-\d{14}-[0-9A-F]{8}$")


class ReportNotFoundError(LookupError):
    """Raised when a report_id does not exist or its PDF file is unavailable."""


class InvalidReportRequestError(ValueError):
    """Raised when report generation parameters or report IDs are invalid."""


def validate_report_id(report_id: str) -> str:
    """Strictly validate report_id format to prevent path traversal."""
    cleaned = (report_id or "").strip()
    if not _REPORT_ID_RE.match(cleaned):
        raise InvalidReportRequestError("Invalid report identifier format.")
    return cleaned


def _generate_report_id(timestamp_utc: datetime) -> str:
    return f"RPT-{timestamp_utc.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8].upper()}"


def _resolve_report_path(stored_filename: str, reports_dir: Path) -> Path:
    resolved_dir = reports_dir.resolve()
    candidate = (resolved_dir / stored_filename).resolve()
    try:
        candidate.relative_to(resolved_dir)
    except ValueError as exc:
        raise InvalidReportRequestError("Report path escaped reports repository.") from exc
    return candidate


def _write_pdf_no_overwrite(pdf_bytes: bytes, target_path: Path, reports_dir: Path) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    if target_path.exists():
        raise FileExistsError(f"Refusing to overwrite existing report: {target_path.name}")

    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".pdf", dir=str(reports_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(pdf_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(tmp_path, target_path)
            tmp_path.unlink()
        except FileExistsError:
            raise
        except OSError:
            if target_path.exists():
                raise FileExistsError(f"Refusing to overwrite existing report: {target_path.name}")
            os.rename(tmp_path, target_path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _collect_all_timeline_rows(
    db: Session,
    *,
    scoped_ids: list[str],
    start_utc: Optional[str],
    end_utc: Optional[str],
) -> list[dict[str, object]]:
    if not scoped_ids:
        return []
    collected: list[dict[str, object]] = []
    for ev_id in scoped_ids:
        page = 1
        while True:
            batch = query_timeline(
                db,
                evidence_id=ev_id,
                start_utc=start_utc,
                end_utc=end_utc,
                page=page,
                page_size=200,
            )
            collected.extend(batch["items"])
            if page >= batch["total_pages"] or not batch["items"]:
                break
            page += 1
    # Global deterministic chronological sort using ordering_timestamp_utc
    collected.sort(
        key=lambda item: (
            str(item["ordering_timestamp_utc"] or ""),
            str(item["evidence_id"]),
            int(item["source_line_number"]),
        )
    )
    return collected


def _collect_all_unresolved_rows(
    db: Session,
    *,
    scoped_ids: list[str],
) -> list[dict[str, object]]:
    if not scoped_ids:
        return []
    collected: list[dict[str, object]] = []
    for ev_id in scoped_ids:
        page = 1
        while True:
            batch = query_unresolved_events(db, evidence_id=ev_id, page=page, page_size=200)
            collected.extend(batch["items"])
            if page >= batch["total_pages"] or not batch["items"]:
                break
            page += 1
    return collected


def _serialize_report(row: GeneratedReport) -> dict[str, object]:
    return {
        "report_id": row.report_id,
        "title": row.title,
        "scenario_run_id": row.scenario_run_id,
        "scenario_name": row.scenario_name,
        "status": row.status,
        "investigator_label": row.investigator_label,
        "investigator_notes": row.investigator_notes,
        "evidence_count": row.evidence_count,
        "event_count": row.event_count,
        "unresolved_count": row.unresolved_count,
        "correlation_count": row.correlation_count,
        "parsing_gap_count": row.parsing_gap_count,
        "normalization_gap_count": row.normalization_gap_count,
        "include_unresolved": bool(row.include_unresolved),
        "start_utc": row.start_utc,
        "end_utc": row.end_utc,
        "pdf_sha256": row.pdf_sha256,
        "file_size_bytes": row.file_size_bytes,
        "generated_at_utc": format_utc_iso_z(row.generated_at_utc) or "",
        "download_url": f"/api/reports/{row.report_id}/download",
    }


def generate_incident_report(
    db: Session,
    *,
    title: Optional[str] = None,
    scenario_run_id: Optional[str] = None,
    evidence_ids: Optional[list[str]] = None,
    start_utc: Optional[str] = None,
    end_utc: Optional[str] = None,
    include_unresolved: bool = True,
    time_window_seconds: int = 300,
    investigator_label: Optional[str] = None,
    investigator_notes: Optional[str] = None,
    reports_dir: Path = REPORTS_DIR,
) -> dict[str, object]:
    """Assemble actual TraceGuard data, build a PDF report, persist metadata & file."""
    # Always validate date range upfront, even if the database/scope has zero evidence files.
    clean_start = start_utc.strip() if start_utc and start_utc.strip() else None
    clean_end = end_utc.strip() if end_utc and end_utc.strip() else None
    try:
        start_dt = parse_utc_query_timestamp(clean_start, "start_utc") if clean_start else None
        end_dt = parse_utc_query_timestamp(clean_end, "end_utc") if clean_end else None
    except TimelineQueryError as exc:
        raise InvalidReportRequestError(str(exc)) from exc
    if start_dt is not None and end_dt is not None and start_dt > end_dt:
        raise InvalidReportRequestError("start_utc must be earlier than or equal to end_utc.")

    scenario_name: Optional[str] = None
    objectives: list[str] = []
    run_ev_ids: Optional[list[str]] = None

    if scenario_run_id and scenario_run_id.strip():
        run = db.query(ScenarioRun).filter_by(run_id=scenario_run_id.strip()).first()
        if run is None:
            raise ReportNotFoundError("Scenario run not found.")
        try:
            loaded_ids = json.loads(run.evidence_ids_json)
            run_ev_ids = (
                list(dict.fromkeys(str(eid).strip() for eid in loaded_ids if str(eid).strip()))
                if isinstance(loaded_ids, list)
                else []
            )
        except json.JSONDecodeError:
            run_ev_ids = []
        try:
            scenario_def = get_scenario(run.scenario_id)
            scenario_name = scenario_def.name
            objectives = list(scenario_def.objectives)
        except ScenarioNotFoundError:
            scenario_name = run.scenario_id

    # Determine evidence records in scope (never omit failed/unverified evidence!).
    if evidence_ids is not None:
        cleaned_ids = list(dict.fromkeys(eid.strip() for eid in evidence_ids if eid and eid.strip()))
        if run_ev_ids is not None:
            scoped_ids = [eid for eid in cleaned_ids if eid in set(run_ev_ids)]
        else:
            scoped_ids = cleaned_ids
        if cleaned_ids:
            found_rows = (
                db.query(EvidenceRecord)
                .filter(EvidenceRecord.evidence_id.in_(cleaned_ids))
                .all()
            )
            found_set = {r.evidence_id for r in found_rows}
            missing = [eid for eid in cleaned_ids if eid not in found_set]
            if missing:
                raise ReportNotFoundError(f"Evidence record(s) not found: {', '.join(missing)}.")
    elif run_ev_ids is not None:
        scoped_ids = run_ev_ids
    else:
        all_rows = (
            db.query(EvidenceRecord.evidence_id)
            .order_by(EvidenceRecord.collection_timestamp_utc.asc(), EvidenceRecord.id.asc())
            .all()
        )
        scoped_ids = [row[0] for row in all_rows]

    records = (
        db.query(EvidenceRecord)
        .filter(EvidenceRecord.evidence_id.in_(scoped_ids))
        .order_by(EvidenceRecord.collection_timestamp_utc.asc(), EvidenceRecord.id.asc())
        .all()
        if scoped_ids
        else []
    )

    try:
        timeline_items = _collect_all_timeline_rows(
            db,
            scoped_ids=scoped_ids,
            start_utc=start_utc.strip() if start_utc and start_utc.strip() else None,
            end_utc=end_utc.strip() if end_utc and end_utc.strip() else None,
        )
    except TimelineQueryError as exc:
        raise InvalidReportRequestError(str(exc)) from exc

    unresolved_items = (
        _collect_all_unresolved_rows(db, scoped_ids=scoped_ids) if include_unresolved else []
    )

    # Filter correlations strictly to the scoped evidence IDs.
    corrs, _ = compute_correlations(
        db,
        time_window_seconds=time_window_seconds,
        evidence_ids=scoped_ids if scoped_ids else [],
    )

    # Gap analytics scoped cleanly (note: single-evidence or run-level scoping)
    if scenario_run_id and scenario_run_id.strip():
        gap_sum = get_gap_summary(db, scenario_run_id=scenario_run_id.strip())
        gap_cats = get_gaps_by_category(db, scenario_run_id=scenario_run_id.strip())
        gap_det_p = get_gap_details(
            db, scenario_run_id=scenario_run_id.strip(), gap_type="parsing", page=1, page_size=200
        )
        gap_det_n = get_gap_details(
            db,
            scenario_run_id=scenario_run_id.strip(),
            gap_type="normalization",
            page=1,
            page_size=200,
        )
    elif len(scoped_ids) == 1:
        eid_only = scoped_ids[0]
        gap_sum = get_gap_summary(db, evidence_id=eid_only)
        gap_cats = get_gaps_by_category(db, evidence_id=eid_only)
        gap_det_p = get_gap_details(db, evidence_id=eid_only, gap_type="parsing", page=1, page_size=200)
        gap_det_n = get_gap_details(
            db, evidence_id=eid_only, gap_type="normalization", page=1, page_size=200
        )
    elif not scoped_ids:
        gap_sum = {
            "total_parsed_events": 0,
            "total_parsing_gaps": 0,
            "total_normalization_gaps": 0,
            "parsing_success_percentage": None,
            "normalization_success_percentage": None,
        }
        gap_cats = {"parsing_gap_categories": [], "normalization_gap_categories": []}
        gap_det_p = {"items": []}
        gap_det_n = {"items": []}
    else:
        # Aggregate accurately across multiple explicitly selected evidence IDs.
        p_cats_agg: dict[tuple[str, str], int] = {}
        n_cats_agg: dict[tuple[str, str], int] = {}
        p_rows_agg: list[dict] = []
        n_rows_agg: list[dict] = []
        tot_parsed = tot_resolved = tot_pg = tot_ng = 0
        for eid in scoped_ids:
            gs = get_gap_summary(db, evidence_id=eid)
            tot_parsed += int(gs["total_parsed_events"])
            tot_resolved += int(gs["total_resolved_events"])
            tot_pg += int(gs["total_parsing_gaps"])
            tot_ng += int(gs["total_normalization_gaps"])
            gc = get_gaps_by_category(db, evidence_id=eid)
            for c in gc["parsing_gap_categories"]:
                k = (c["category"], c["error_code"])
                p_cats_agg[k] = p_cats_agg.get(k, 0) + int(c["count"])
            for c in gc["normalization_gap_categories"]:
                k = (c["category"], c["error_code"])
                n_cats_agg[k] = n_cats_agg.get(k, 0) + int(c["count"])
            p_rows_agg.extend(
                get_gap_details(db, evidence_id=eid, gap_type="parsing", page=1, page_size=200)["items"]
            )
            n_rows_agg.extend(
                get_gap_details(db, evidence_id=eid, gap_type="normalization", page=1, page_size=200)["items"]
            )
        attempted = tot_parsed + tot_pg
        gap_sum = {
            "total_parsed_events": tot_parsed,
            "total_parsing_gaps": tot_pg,
            "total_normalization_gaps": tot_ng,
            "parsing_success_percentage": round((tot_parsed / attempted) * 100, 2) if attempted > 0 else None,
            "normalization_success_percentage": round((tot_resolved / tot_parsed) * 100, 2) if tot_parsed > 0 else None,
        }
        gap_cats = {
            "parsing_gap_categories": [
                {"category": k[0], "error_code": k[1], "count": v}
                for k, v in sorted(p_cats_agg.items(), key=lambda x: (-x[1], x[0][0]))
            ],
            "normalization_gap_categories": [
                {"category": k[0], "error_code": k[1], "count": v}
                for k, v in sorted(n_cats_agg.items(), key=lambda x: (-x[1], x[0][0]))
            ],
        }
        gap_det_p = {"items": p_rows_agg[:200]}
        gap_det_n = {"items": n_rows_agg[:200]}

    now = datetime.now(timezone.utc)
    report_id = _generate_report_id(now)
    resolved_title = (
        title.strip()
        if title and title.strip()
        else (
            f"TraceGuard Report — {scenario_name}"
            if scenario_name
            else "TraceGuard Incident Timeline Report"
        )
    )

    earliest = timeline_items[0]["ordering_timestamp_utc"] if timeline_items else None
    latest = timeline_items[-1]["ordering_timestamp_utc"] if timeline_items else None

    ctx = ReportContext(
        report_id=report_id,
        title=resolved_title,
        status="GENERATED",
        generated_at_utc=format_utc_iso_z(now) or "",
        scenario_run_id=scenario_run_id.strip() if scenario_run_id and scenario_run_id.strip() else None,
        scenario_name=scenario_name,
        objectives=objectives,
        investigator_label=investigator_label.strip() if investigator_label and investigator_label.strip() else None,
        investigator_notes=investigator_notes if investigator_notes else None,
        start_utc_filter=start_utc.strip() if start_utc and start_utc.strip() else None,
        end_utc_filter=end_utc.strip() if end_utc and end_utc.strip() else None,
        include_unresolved=include_unresolved,
        time_window_seconds=time_window_seconds,
        earliest_resolved_utc=str(earliest) if earliest else None,
        latest_resolved_utc=str(latest) if latest else None,
        total_parsed_events=int(gap_sum["total_parsed_events"]),
        parsing_success_pct=gap_sum["parsing_success_percentage"],
        normalization_success_pct=gap_sum["normalization_success_percentage"],
        evidence_rows=[
            EvidenceInventoryRow(
                evidence_id=rec.evidence_id,
                original_filename=rec.original_filename,
                source_type=rec.source_type,
                file_size_bytes=rec.file_size,
                collection_timestamp_utc=format_utc_iso_z(rec.collection_timestamp_utc) or "",
                sha256_hash=rec.sha256_hash,
                integrity_status=rec.integrity_status,
            )
            for rec in records
        ],
        timeline_rows=[
            TimelineReportRow(
                ordering_timestamp_utc=str(item["ordering_timestamp_utc"] or ""),
                timestamp_source=(
                    "corrected UTC"
                    if item["timestamp_used"] == "corrected_timestamp_utc"
                    else "normalized UTC"
                ),
                event_type=str(item["event_type"]),
                severity=str(item["severity"]),
                source_type=str(item["source_type"]),
                source_ip=str(item["source_ip"] or "-"),
                destination_ip=str(item["destination_ip"] or ""),
                username=str(item["username"] or "-"),
                hostname=str(item["hostname"] or "-"),
                evidence_ref=f"{item['original_filename'] or item['evidence_id']}:{item['source_line_number']}",
                message=str(item["message"]),
            )
            for item in timeline_items
        ],
        unresolved_rows=[
            UnresolvedReportRow(
                evidence_ref=f"{u['original_filename'] or u['evidence_id']}:{u['source_line_number']}",
                source_type=str(u["source_type"]),
                original_timestamp=str(u["original_timestamp"] or "-"),
                code=str(u["unresolved_code"] or "unresolved"),
                reason=str(u["unresolved_reason"] or ""),
                raw_record=str(u["raw_record"] or ""),
            )
            for u in unresolved_items
        ],
        correlation_rows=[
            CorrelationReportRow(
                correlation_id=str(c["correlation_id"]),
                rule_name=str(c["rule_name"]),
                title=str(c["title"]),
                explanation=str(c["explanation"]),
                shared_ip=str(c["shared_ip"] or "-"),
                event_count=int(c["event_count"]),
                first_timestamp_utc=str(c["first_timestamp_utc"] or ""),
                last_timestamp_utc=str(c["last_timestamp_utc"] or ""),
                related_evidence_ids=list(c["related_evidence_ids"]),
                match_strength=str(c["match_strength"]),
            )
            for c in corrs
        ],
        parsing_gap_categories=[
            GapCategoryRow(category=c["category"], error_code=c["error_code"], count=int(c["count"]))
            for c in gap_cats["parsing_gap_categories"]
        ],
        normalization_gap_categories=[
            GapCategoryRow(category=c["category"], error_code=c["error_code"], count=int(c["count"]))
            for c in gap_cats["normalization_gap_categories"]
        ],
        parsing_gap_rows=[
            GapDetailRow(
                evidence_ref=f"{g['original_filename']}:{g['source_line_number']}",
                source_type=str(g["source_type"]),
                category=str(g["category"]),
                error_code=str(g["error_code"]),
                reason=str(g["reason"]),
                raw_record=str(g["raw_record"] or ""),
            )
            for g in gap_det_p["items"]
        ],
        normalization_gap_rows=[
            GapDetailRow(
                evidence_ref=f"{g['original_filename']}:{g['source_line_number']}",
                source_type=str(g["source_type"]),
                category=str(g["category"]),
                error_code=str(g["error_code"]),
                reason=str(g["reason"]),
                raw_record=str(g["raw_record"] or ""),
            )
            for g in gap_det_n["items"]
        ],
        total_parsing_gaps=int(gap_sum["total_parsing_gaps"]),
        total_normalization_gaps=int(gap_sum["total_normalization_gaps"]),
    )

    pdf_bytes = build_incident_report_pdf(ctx)
    pdf_sha256 = hashlib.sha256(pdf_bytes).hexdigest().lower()
    stored_filename = f"{report_id}.pdf"
    target_path = _resolve_report_path(stored_filename, reports_dir)

    _write_pdf_no_overwrite(pdf_bytes, target_path, reports_dir)

    row = GeneratedReport(
        report_id=report_id,
        title=resolved_title,
        scenario_run_id=ctx.scenario_run_id,
        scenario_name=scenario_name,
        status="GENERATED",
        investigator_label=ctx.investigator_label,
        investigator_notes=ctx.investigator_notes,
        evidence_count=len(ctx.evidence_rows),
        event_count=len(ctx.timeline_rows),
        unresolved_count=len(ctx.unresolved_rows),
        correlation_count=len(ctx.correlation_rows),
        parsing_gap_count=ctx.total_parsing_gaps,
        normalization_gap_count=ctx.total_normalization_gaps,
        include_unresolved=include_unresolved,
        start_utc=ctx.start_utc_filter,
        end_utc=ctx.end_utc_filter,
        stored_filename=stored_filename,
        pdf_sha256=pdf_sha256,
        file_size_bytes=len(pdf_bytes),
        generated_at_utc=now,
    )
    try:
        db.add(row)
        db.commit()
        db.refresh(row)
    except SQLAlchemyError as exc:
        db.rollback()
        if target_path.exists():
            try:
                target_path.unlink()
            except OSError:
                pass
        raise RuntimeError("Failed to record generated report metadata.") from exc

    return _serialize_report(row)


def list_reports(db: Session) -> list[dict[str, object]]:
    rows = (
        db.query(GeneratedReport)
        .order_by(GeneratedReport.generated_at_utc.desc(), GeneratedReport.id.desc())
        .all()
    )
    return [_serialize_report(row) for row in rows]


def get_report_metadata(db: Session, report_id: str) -> dict[str, object]:
    safe_id = validate_report_id(report_id)
    row = db.query(GeneratedReport).filter_by(report_id=safe_id).first()
    if row is None:
        raise ReportNotFoundError("Report not found.")
    return _serialize_report(row)


def resolve_report_pdf_for_download(
    db: Session,
    report_id: str,
    reports_dir: Path = REPORTS_DIR,
) -> tuple[Path, str]:
    safe_id = validate_report_id(report_id)
    row = db.query(GeneratedReport).filter_by(report_id=safe_id).first()
    if row is None:
        raise ReportNotFoundError("Report not found.")
    pdf_path = _resolve_report_path(row.stored_filename, reports_dir)
    if not pdf_path.exists() or not pdf_path.is_file():
        raise ReportNotFoundError("Generated PDF artifact is missing or inaccessible.")
    return pdf_path, f"traceguard-{safe_id}.pdf"
