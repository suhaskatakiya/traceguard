"""Repeatable scenario execution and independent ground-truth validation service."""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
from pathlib import Path
from typing import Optional
import uuid

from fastapi import UploadFile
from sqlalchemy.orm import Session

from app.config import ORIGINALS_DIR
from app.correlation.correlation_engine import compute_correlations
from app.ingestion.collector import collect_evidence_upload
from app.ingestion.parser_service import parse_evidence_record
from app.integrity.verification import (
    EvidenceFileUnavailableError,
    verify_evidence_integrity,
)
from app.models import (
    EvidenceRecord,
    NormalizationGap,
    NormalizedEvent,
    ParsingGap,
    ScenarioRun,
)
from app.normalization.service import (
    configure_evidence_normalization,
    normalize_evidence_events,
)
from app.normalization.timestamp_normalizer import format_utc_iso_z
from app.scenarios.models import ScenarioDefinition
from app.scenarios.registry import FIXTURES_DIR, ScenarioNotFoundError, get_scenario


class ScenarioRunNotFoundError(LookupError):
    """Raised when no ScenarioRun matches the requested run_id."""


class ScenarioFixtureError(RuntimeError):
    """Raised when a required scenario fixture file is missing or unsafe."""


def _generate_run_id(timestamp_utc: datetime) -> str:
    return f"RUN-{timestamp_utc.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8].upper()}"


def _resolve_fixture_path(scenario_id: str, filename: str, fixtures_root: Path) -> Path:
    scenario_dir = (fixtures_root / scenario_id).resolve()
    candidate = (scenario_dir / filename).resolve()
    try:
        candidate.relative_to(scenario_dir)
    except ValueError as exc:
        raise ScenarioFixtureError("Fixture path escaped scenario directory.") from exc
    if not candidate.exists() or not candidate.is_file():
        raise ScenarioFixtureError(f"Required scenario fixture '{filename}' is missing.")
    return candidate


def _effective_utc(event: NormalizedEvent) -> Optional[datetime]:
    ts = (
        event.corrected_timestamp_utc
        if event.corrected_timestamp_utc is not None
        else event.normalized_timestamp_utc
    )
    if ts is None:
        return None
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)


def _evaluate_run_against_ground_truth(
    db: Session,
    scenario: ScenarioDefinition,
    run_id: str,
    evidence_ids: list[str],
    originals_dir: Path,
    run_integrity_verify: bool = False,
) -> dict[str, object]:
    """Compare actual stored/processed data for one run against scenario expectations."""
    records = (
        db.query(EvidenceRecord)
        .filter(EvidenceRecord.evidence_id.in_(evidence_ids))
        .all()
        if evidence_ids
        else []
    )
    record_map = {rec.evidence_id: rec for rec in records}

    # 1. Integrity checks
    integrity_checks: list[dict[str, object]] = []
    any_integrity_failure = False
    for eid in evidence_ids:
        rec = record_map.get(eid)
        if rec is None:
            any_integrity_failure = True
            integrity_checks.append(
                {
                    "evidence_id": eid,
                    "original_filename": "missing",
                    "source_type": "unknown",
                    "sha256_hash": "",
                    "integrity_status": "MISSING",
                    "verified": False,
                }
            )
            continue

        if run_integrity_verify:
            try:
                v_res = verify_evidence_integrity(
                    db=db, evidence_id=eid, originals_dir=originals_dir
                )
                status_val = str(v_res["status"])
                verified = status_val == "VERIFIED"
            except EvidenceFileUnavailableError:
                status_val = "MISSING"
                verified = False
        else:
            status_val = rec.integrity_status
            verified = status_val == "VERIFIED"

        if not verified:
            any_integrity_failure = True

        integrity_checks.append(
            {
                "evidence_id": eid,
                "original_filename": rec.original_filename,
                "source_type": rec.source_type,
                "sha256_hash": rec.sha256_hash,
                "integrity_status": status_val,
                "verified": verified,
            }
        )

    # 2. Expected events check (scoped strictly to this run's evidence IDs)
    events = (
        db.query(NormalizedEvent)
        .filter(NormalizedEvent.evidence_id.in_(evidence_ids))
        .all()
        if evidence_ids
        else []
    )

    events_found: list[dict[str, object]] = []
    events_missing: list[dict[str, object]] = []
    for spec in scenario.expected_events:
        matched = next(
            (
                ev
                for ev in events
                if ev.source_type == spec.source_type
                and ev.source_line_number == spec.source_line_number
                and ev.event_type == spec.event_type
                and (spec.source_ip is None or ev.source_ip == spec.source_ip)
            ),
            None,
        )
        entry = {
            "label": spec.label,
            "source_type": spec.source_type,
            "source_line_number": spec.source_line_number,
            "event_type": spec.event_type,
            "source_ip": spec.source_ip,
            "found": matched is not None,
            "matched_event_id": matched.event_id if matched is not None else None,
        }
        if matched is not None:
            events_found.append(entry)
        else:
            events_missing.append(entry)

    # 3. Parsing gap check
    actual_gaps = (
        db.query(ParsingGap).filter(ParsingGap.evidence_id.in_(evidence_ids)).count()
        if evidence_ids
        else 0
    )
    unexpected_gaps = max(0, actual_gaps - scenario.expected_parsing_gaps_count)

    # 4. Timestamp normalization & ordering checks
    unresolved_count = (
        db.query(NormalizationGap)
        .filter(NormalizationGap.evidence_id.in_(evidence_ids))
        .count()
        if evidence_ids
        else 0
    )
    resolved_times = [ts for ev in events if (ts := _effective_utc(ev)) is not None]
    earliest_utc = format_utc_iso_z(min(resolved_times)) if resolved_times else None
    latest_utc = format_utc_iso_z(max(resolved_times)) if resolved_times else None

    timestamp_checks: list[dict[str, object]] = [
        {
            "label": "No unresolved timestamps",
            "passed": unresolved_count == 0 and len(resolved_times) == len(events),
            "detail": (
                f"{len(resolved_times)}/{len(events)} events resolved; "
                f"{unresolved_count} normalization gaps."
            ),
        }
    ]
    for ord_spec in scenario.ordering_checks:
        first_ev = next(
            (
                ev
                for ev in events
                if ev.source_type == ord_spec.first_source_type
                and ev.source_line_number == ord_spec.first_line_number
            ),
            None,
        )
        second_ev = next(
            (
                ev
                for ev in events
                if ev.source_type == ord_spec.second_source_type
                and ev.source_line_number == ord_spec.second_line_number
            ),
            None,
        )
        first_ts = _effective_utc(first_ev) if first_ev is not None else None
        second_ts = _effective_utc(second_ev) if second_ev is not None else None
        first_str = format_utc_iso_z(first_ts)
        second_str = format_utc_iso_z(second_ts)
        passed = (
            first_ts is not None
            and second_ts is not None
            and first_ts < second_ts
            and (
                ord_spec.expected_first_utc is None
                or first_str == ord_spec.expected_first_utc
            )
        )
        timestamp_checks.append(
            {
                "label": ord_spec.label,
                "passed": passed,
                "detail": f"first={first_str or 'unresolved'}, second={second_str or 'unresolved'}",
            }
        )

    # 5. Correlation checks (scoped strictly to this run's evidence IDs so repeated runs stay isolated)
    run_corrs, _ = compute_correlations(
        db,
        time_window_seconds=300,
        evidence_ids=evidence_ids,
    )

    corrs_found: list[dict[str, object]] = []
    corrs_missing: list[dict[str, object]] = []
    for c_spec in scenario.expected_correlations:
        matched_corr = next(
            (
                corr
                for corr in run_corrs
                if corr["rule_name"] == c_spec.rule_name
                and corr["shared_ip"] == c_spec.shared_ip
            ),
            None,
        )
        entry = {
            "rule_name": c_spec.rule_name,
            "shared_ip": c_spec.shared_ip,
            "found": matched_corr is not None,
            "matched_correlation_id": (
                str(matched_corr["correlation_id"]) if matched_corr is not None else None
            ),
        }
        if matched_corr is not None:
            corrs_found.append(entry)
        else:
            corrs_missing.append(entry)

    # 6. Compute descriptive validation status (never "confirmed attack" / "compromise").
    all_ts_passed = all(chk["passed"] for chk in timestamp_checks)
    if any_integrity_failure or unexpected_gaps > 0 or len(events_found) == 0:
        validation_status = "NEEDS REVIEW"
    elif (
        len(events_missing) == 0
        and len(corrs_missing) == 0
        and actual_gaps == scenario.expected_parsing_gaps_count
        and all_ts_passed
    ):
        validation_status = "PASS"
    else:
        validation_status = "PARTIAL"

    return {
        "run_id": run_id,
        "scenario_id": scenario.scenario_id,
        "scenario_name": scenario.name,
        "validation_status": validation_status,
        "evidence_ids": evidence_ids,
        "expected_events_found": events_found,
        "expected_events_missing": events_missing,
        "expected_parsing_gaps_count": scenario.expected_parsing_gaps_count,
        "actual_parsing_gaps_count": actual_gaps,
        "unexpected_parsing_gaps_count": unexpected_gaps,
        "expected_correlations_found": corrs_found,
        "expected_correlations_missing": corrs_missing,
        "unresolved_timestamps_count": unresolved_count,
        "earliest_resolved_timestamp_utc": earliest_utc,
        "latest_resolved_timestamp_utc": latest_utc,
        "timestamp_checks": timestamp_checks,
        "integrity_checks": integrity_checks,
        "disclaimer": scenario.disclaimer,
    }


async def prepare_and_run_scenario(
    db: Session,
    scenario_id: str,
    *,
    originals_dir: Path = ORIGINALS_DIR,
    fixtures_root: Path = FIXTURES_DIR,
) -> dict[str, object]:
    """Execute a full repeatable scenario run reusing Phase 3–6 services end-to-end."""
    scenario = get_scenario(scenario_id)

    # Validate all fixture files exist before creating any DB records.
    resolved_fixtures: list[tuple[object, Path]] = []
    for spec in scenario.evidence_files:
        path = _resolve_fixture_path(scenario.scenario_id, spec.filename, fixtures_root)
        resolved_fixtures.append((spec, path))

    now = datetime.now(timezone.utc)
    run_id = _generate_run_id(now)
    run_row = ScenarioRun(
        run_id=run_id,
        scenario_id=scenario.scenario_id,
        status="PREPARING",
        evidence_ids_json="[]",
        notes=f"Preparing scenario '{scenario.name}'.",
    )
    db.add(run_row)
    db.commit()
    db.refresh(run_row)

    collected_ids: list[str] = []
    try:
        for spec, fixture_path in resolved_fixtures:
            raw_bytes = fixture_path.read_bytes()
            upload = UploadFile(file=io.BytesIO(raw_bytes), filename=spec.filename)
            try:
                record = await collect_evidence_upload(
                    db=db,
                    upload_file=upload,
                    source_type=spec.source_type,
                    originals_dir=originals_dir,
                )
            finally:
                await upload.close()

            collected_ids.append(record.evidence_id)

            # Reuse real Phase 4 parser service
            parse_evidence_record(
                db=db,
                evidence_id=record.evidence_id,
                originals_dir=originals_dir,
            )

            # Reuse real Phase 5 configuration & normalization services
            configure_evidence_normalization(
                db=db,
                evidence_id=record.evidence_id,
                timezone_name=spec.timezone,
                reference_year=spec.reference_year,
                clock_offset_seconds=spec.clock_offset_seconds,
                description=f"Scenario {scenario.scenario_id} run {run_id}: {spec.description}",
            )
            normalize_evidence_events(db=db, evidence_id=record.evidence_id)

        validation = _evaluate_run_against_ground_truth(
            db=db,
            scenario=scenario,
            run_id=run_id,
            evidence_ids=collected_ids,
            originals_dir=originals_dir,
            run_integrity_verify=True,
        )

        run_row.evidence_ids_json = json.dumps(collected_ids)
        run_row.status = str(validation["validation_status"])
        run_row.validation_summary_json = json.dumps(validation)
        run_row.notes = (
            f"Completed with validation status '{validation['validation_status']}' "
            f"({len(collected_ids)} evidence files processed)."
        )
        db.commit()
        db.refresh(run_row)
    except Exception as exc:
        run_row.evidence_ids_json = json.dumps(collected_ids)
        run_row.status = "FAILED"
        run_row.notes = f"Scenario preparation failed: {type(exc).__name__}"
        db.commit()
        raise

    return _serialize_run(run_row, scenario.name)


def _serialize_run(row: ScenarioRun, scenario_name: str) -> dict[str, object]:
    try:
        ev_ids = json.loads(row.evidence_ids_json)
        if not isinstance(ev_ids, list):
            ev_ids = []
    except json.JSONDecodeError:
        ev_ids = []

    return {
        "run_id": row.run_id,
        "scenario_id": row.scenario_id,
        "scenario_name": scenario_name,
        "status": row.status,
        "evidence_ids": ev_ids,
        "created_at_utc": format_utc_iso_z(row.created_at_utc) or "",
        "updated_at_utc": format_utc_iso_z(row.updated_at_utc) or "",
        "notes": row.notes,
    }


def list_scenario_runs(
    db: Session,
    scenario_id: Optional[str] = None,
) -> list[dict[str, object]]:
    """Return recorded scenario runs ordered newest first."""
    query = db.query(ScenarioRun)
    if scenario_id and scenario_id.strip():
        query = query.filter(ScenarioRun.scenario_id == scenario_id.strip().lower())
    rows = query.order_by(ScenarioRun.created_at_utc.desc(), ScenarioRun.id.desc()).all()

    items = []
    for row in rows:
        try:
            name = get_scenario(row.scenario_id).name
        except ScenarioNotFoundError:
            name = row.scenario_id
        items.append(_serialize_run(row, name))
    return items


def get_scenario_run(db: Session, run_id: str) -> dict[str, object]:
    """Return metadata for a single scenario run."""
    row = db.query(ScenarioRun).filter_by(run_id=run_id).first()
    if row is None:
        raise ScenarioRunNotFoundError("Scenario run not found.")
    try:
        name = get_scenario(row.scenario_id).name
    except ScenarioNotFoundError:
        name = row.scenario_id
    return _serialize_run(row, name)


def get_scenario_run_results(
    db: Session,
    run_id: str,
    *,
    originals_dir: Path = ORIGINALS_DIR,
) -> dict[str, object]:
    """Compute live ground-truth validation results for one scenario run."""
    row = db.query(ScenarioRun).filter_by(run_id=run_id).first()
    if row is None:
        raise ScenarioRunNotFoundError("Scenario run not found.")

    scenario = get_scenario(row.scenario_id)
    try:
        ev_ids = json.loads(row.evidence_ids_json)
        if not isinstance(ev_ids, list):
            ev_ids = []
    except json.JSONDecodeError:
        ev_ids = []

    return _evaluate_run_against_ground_truth(
        db=db,
        scenario=scenario,
        run_id=row.run_id,
        evidence_ids=ev_ids,
        originals_dir=originals_dir,
        run_integrity_verify=False,
    )
