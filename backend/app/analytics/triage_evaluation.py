"""Repeatable manual vs. TraceGuard-assisted triage-time evaluation framework."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from typing import Optional
import uuid

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models import ScenarioRun, TriageMeasurement
from app.normalization.timestamp_normalizer import format_utc_iso_z
from app.scenarios.registry import get_scenario


class TriageEvaluationError(ValueError):
    """Raised when a triage task lookup or measurement submission is invalid."""


class TriageTaskNotFoundError(LookupError):
    """Raised when a requested task_id does not exist."""


@dataclass(frozen=True, slots=True)
class TriageQuestion:
    question_id: str
    prompt: str
    scoring_type: str  # "exact_ci" | "contains_any" | "contains_all"
    expected_values: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class TriageTaskDefinition:
    task_id: str
    scenario_id: str
    description: str
    scoring_criteria: str
    manual_procedure_note: str
    questions: tuple[TriageQuestion, ...]


# Ground-truth answers derived strictly from Phase 7 synthetic scenario fixtures.
_TRIAGE_TASKS: dict[str, TriageTaskDefinition] = {
    "task_scenario_1": TriageTaskDefinition(
        task_id="task_scenario_1",
        scenario_id="scenario_1",
        description="Investigate repeated SSH login failures, subsequent login, and related firewall records.",
        scoring_criteria="4 equally weighted questions; accuracy = (correct_answers / 4) * 100.",
        manual_procedure_note=(
            "Review raw s1_linux_auth.log and s1_firewall.log directly without TraceGuard timeline "
            "or correlations; apply Asia/Kolkata timezone and +120s firewall offset manually."
        ),
        questions=(
            TriageQuestion(
                "primary_source_ip",
                "Which source IP generated repeated failed SSH login attempts?",
                "exact_ci",
                ("192.168.1.50",),
            ),
            TriageQuestion(
                "accepted_login_after_failures",
                "Did a successful SSH login occur after the failures from the same IP? (yes/no)",
                "exact_ci",
                ("yes",),
            ),
            TriageQuestion(
                "accepted_login_user",
                "Which username completed the accepted SSH login?",
                "exact_ci",
                ("ops_demo",),
            ),
            TriageQuestion(
                "firewall_block_precedes_ssh",
                "After applying +120s firewall offset, did firewall BLOCK precede the first SSH failure? (yes/no)",
                "exact_ci",
                ("yes",),
            ),
        ),
    ),
    "task_scenario_2": TriageTaskDefinition(
        task_id="task_scenario_2",
        scenario_id="scenario_2",
        description="Investigate repeated HTTP 401/403 responses, suspicious URL paths, and related firewall activity.",
        scoring_criteria="4 equally weighted questions; accuracy = (correct_answers / 4) * 100.",
        manual_procedure_note=(
            "Review raw s2_apache_access.log and s2_firewall.log directly without TraceGuard timeline "
            "or correlations."
        ),
        questions=(
            TriageQuestion(
                "primary_source_ip",
                "Which client IP generated repeated HTTP 401 and 403 responses?",
                "exact_ci",
                ("203.0.113.45",),
            ),
            TriageQuestion(
                "http_401_count",
                "How many HTTP 401 responses occurred on /login from that client IP?",
                "exact_ci",
                ("3",),
            ),
            TriageQuestion(
                "suspicious_request_path",
                "Name one suspicious requested path or endpoint observed from that IP.",
                "contains_any",
                ("/admin/export", "/wp-config.php.bak", "/search?q=", "or '1'='1", "1%27+or+%271%27=%271"),
            ),
            TriageQuestion(
                "firewall_allow_and_block",
                "Did the firewall record both ALLOW and BLOCK events for that IP? (yes/no)",
                "exact_ci",
                ("yes",),
            ),
        ),
    ),
    "task_scenario_3": TriageTaskDefinition(
        task_id="task_scenario_3",
        scenario_id="scenario_3",
        description="Investigate blocked/dropped and allowed firewall traffic correlated across three timezones.",
        scoring_criteria="4 equally weighted questions; accuracy = (correct_answers / 4) * 100.",
        manual_procedure_note=(
            "Review raw s3_firewall.log (Europe/Berlin +60s offset), s3_apache_access.log (UTC), "
            "and s3_linux_auth.log (Asia/Kolkata) manually without TraceGuard timeline or correlations."
        ),
        questions=(
            TriageQuestion(
                "primary_source_ip",
                "Which source IP generated repeated blocked and dropped firewall attempts?",
                "exact_ci",
                ("192.0.2.88",),
            ),
            TriageQuestion(
                "blocked_dropped_count",
                "How many firewall BLOCK or DROP events involved that source IP?",
                "exact_ci",
                ("3",),
            ),
            TriageQuestion(
                "allowed_connection_observed",
                "Was at least one ALLOW connection observed for that same IP? (yes/no)",
                "exact_ci",
                ("yes",),
            ),
            TriageQuestion(
                "cross_source_types",
                "Which other two log source types showed activity for that IP?",
                "contains_all",
                ("apache", "linux"),
            ),
        ),
    ),
}


def list_triage_tasks() -> list[dict[str, object]]:
    """Return all standardized investigation tasks grounded in the Phase 7 scenarios."""
    items = []
    for task_id in sorted(_TRIAGE_TASKS.keys()):
        task = _TRIAGE_TASKS[task_id]
        scenario = get_scenario(task.scenario_id)
        items.append(
            {
                "task_id": task.task_id,
                "scenario_id": task.scenario_id,
                "scenario_name": scenario.name,
                "description": task.description,
                "required_evidence": [ef.filename for ef in scenario.evidence_files],
                "expected_correlation_rules": sorted({c.rule_name for c in scenario.expected_correlations}),
                "scoring_criteria": task.scoring_criteria,
                "manual_procedure_note": task.manual_procedure_note,
                "questions": [
                    {
                        "question_id": q.question_id,
                        "prompt": q.prompt,
                        "scoring_type": q.scoring_type,
                    }
                    for q in task.questions
                ],
            }
        )
    return items


def get_triage_task(task_id: str) -> TriageTaskDefinition:
    task = _TRIAGE_TASKS.get((task_id or "").strip().lower())
    if task is None:
        raise TriageTaskNotFoundError(f"Unknown task_id '{task_id}'.")
    return task


def _score_answer(question: TriageQuestion, submitted: str) -> bool:
    norm = submitted.strip().lower()
    if question.scoring_type == "exact_ci":
        return norm in {val.lower() for val in question.expected_values}
    if question.scoring_type == "contains_any":
        return any(val.lower() in norm for val in question.expected_values)
    if question.scoring_type == "contains_all":
        # Allow 'syslog' as synonym for 'linux' on cross-source naming
        if question.question_id == "cross_source_types":
            has_apache = "apache" in norm or "web" in norm
            has_linux = "linux" in norm or "syslog" in norm
            return has_apache and has_linux
        return all(val.lower() in norm for val in question.expected_values)
    return False


def record_triage_measurement(
    db: Session,
    *,
    task_id: str,
    scenario_id: str,
    measurement_mode: str,
    investigator_label: str,
    scenario_run_id: Optional[str],
    started_at_utc: datetime,
    completed_at_utc: datetime,
    answers: dict[str, str],
    is_test_data: bool = False,
    notes: Optional[str] = None,
) -> dict[str, object]:
    """Validate, deterministically score, and append a manual or assisted triage measurement."""
    task = get_triage_task(task_id)
    if scenario_id.strip().lower() != task.scenario_id:
        raise TriageEvaluationError(
            f"scenario_id '{scenario_id}' does not match task '{task.task_id}' (expected '{task.scenario_id}')."
        )

    mode = measurement_mode.strip().lower()
    if mode not in ("manual", "assisted"):
        raise TriageEvaluationError("measurement_mode must be 'manual' or 'assisted'.")

    if mode == "assisted":
        if not scenario_run_id or not scenario_run_id.strip():
            raise TriageEvaluationError(
                "Assisted measurements must reference an existing scenario_run_id."
            )
        run = db.query(ScenarioRun).filter_by(run_id=scenario_run_id.strip()).first()
        if run is None or run.scenario_id != task.scenario_id:
            raise TriageEvaluationError(
                "scenario_run_id does not exist or does not belong to the specified scenario."
            )

    if started_at_utc.tzinfo is None or completed_at_utc.tzinfo is None:
        raise TriageEvaluationError(
            "started_at_utc and completed_at_utc must include explicit timezone offsets or 'Z'."
        )

    start_utc = started_at_utc.astimezone(timezone.utc)
    end_utc = completed_at_utc.astimezone(timezone.utc)
    if end_utc <= start_utc:
        raise TriageEvaluationError("completed_at_utc must be strictly after started_at_utc.")

    elapsed_seconds = round((end_utc - start_utc).total_seconds(), 2)

    correct = 0
    incorrect = 0
    missed = 0
    for q in task.questions:
        raw_ans = answers.get(q.question_id)
        if raw_ans is None or not str(raw_ans).strip():
            missed += 1
        elif _score_answer(q, str(raw_ans)):
            correct += 1
        else:
            incorrect += 1

    total_scored = len(task.questions)
    accuracy = round((correct / total_scored) * 100.0, 2) if total_scored > 0 else None

    scenario = get_scenario(task.scenario_id)
    measurement_id = f"MEAS-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8].upper()}"

    row = TriageMeasurement(
        measurement_id=measurement_id,
        task_id=task.task_id,
        scenario_id=task.scenario_id,
        scenario_run_id=scenario_run_id.strip() if scenario_run_id else None,
        measurement_mode=mode,
        investigator_label=investigator_label.strip() or "anonymous",
        scenario_name=scenario.name,
        started_at_utc=start_utc,
        completed_at_utc=end_utc,
        elapsed_seconds=elapsed_seconds,
        manual_triage_seconds=elapsed_seconds if mode == "manual" else None,
        automated_triage_seconds=elapsed_seconds if mode == "assisted" else None,
        submitted_answers_json=json.dumps(answers, sort_keys=True),
        correct_answers=correct,
        incorrect_answers=incorrect,
        total_scored_answers=total_scored,
        investigation_accuracy=accuracy,
        missed_events=missed,
        is_test_data=is_test_data,
        notes=notes,
    )
    db.add(row)
    try:
        db.commit()
        db.refresh(row)
    except SQLAlchemyError as exc:
        db.rollback()
        raise TriageEvaluationError("Failed to persist triage measurement.") from exc

    return _serialize_measurement(row)


def _serialize_measurement(row: TriageMeasurement) -> dict[str, object]:
    return {
        "measurement_id": row.measurement_id or f"LEGACY-{row.id}",
        "task_id": row.task_id or "",
        "scenario_id": row.scenario_id or "",
        "scenario_run_id": row.scenario_run_id,
        "measurement_mode": row.measurement_mode or "legacy",
        "investigator_label": row.investigator_label or "anonymous",
        "started_at_utc": format_utc_iso_z(row.started_at_utc) or "",
        "completed_at_utc": format_utc_iso_z(row.completed_at_utc) or "",
        "elapsed_seconds": float(row.elapsed_seconds or 0.0),
        "correct_answers": int(row.correct_answers or 0),
        "incorrect_answers": int(row.incorrect_answers or 0),
        "missed_observations": int(row.missed_events or 0),
        "total_scored_answers": int(row.total_scored_answers or 0),
        "investigation_accuracy": row.investigation_accuracy,
        "is_test_data": bool(row.is_test_data),
        "notes": row.notes,
        "measured_at_utc": format_utc_iso_z(row.measured_at_utc) or "",
    }


def list_triage_measurements(
    db: Session,
    *,
    task_id: Optional[str] = None,
    scenario_id: Optional[str] = None,
    measurement_mode: Optional[str] = None,
    include_test_data: bool = False,
) -> list[dict[str, object]]:
    query = db.query(TriageMeasurement).filter(TriageMeasurement.measurement_id.is_not(None))
    if not include_test_data:
        query = query.filter(
            (TriageMeasurement.is_test_data.is_(False)) | (TriageMeasurement.is_test_data.is_(None))
        )
    if task_id and task_id.strip():
        query = query.filter(TriageMeasurement.task_id == task_id.strip().lower())
    if scenario_id and scenario_id.strip():
        query = query.filter(TriageMeasurement.scenario_id == scenario_id.strip().lower())
    if measurement_mode and measurement_mode.strip():
        query = query.filter(TriageMeasurement.measurement_mode == measurement_mode.strip().lower())

    rows = query.order_by(TriageMeasurement.measured_at_utc.desc(), TriageMeasurement.id.desc()).all()
    return [_serialize_measurement(row) for row in rows]


def _compute_single_comparison(
    db: Session,
    task: TriageTaskDefinition,
    include_test_data: bool = False,
) -> dict[str, object]:
    query = db.query(TriageMeasurement).filter(
        TriageMeasurement.measurement_id.is_not(None),
        TriageMeasurement.task_id == task.task_id,
    )
    if not include_test_data:
        query = query.filter(
            (TriageMeasurement.is_test_data.is_(False)) | (TriageMeasurement.is_test_data.is_(None))
        )

    rows = query.all()
    manual_rows = [r for r in rows if r.measurement_mode == "manual" and r.elapsed_seconds is not None]
    assisted_rows = [r for r in rows if r.measurement_mode == "assisted" and r.elapsed_seconds is not None]

    manual_n = len(manual_rows)
    assisted_n = len(assisted_rows)

    manual_avg = round(sum(r.elapsed_seconds for r in manual_rows) / manual_n, 2) if manual_n > 0 else None
    assisted_avg = (
        round(sum(r.elapsed_seconds for r in assisted_rows) / assisted_n, 2) if assisted_n > 0 else None
    )
    manual_acc_vals = [
        r.investigation_accuracy for r in manual_rows if r.investigation_accuracy is not None
    ]
    assisted_acc_vals = [
        r.investigation_accuracy for r in assisted_rows if r.investigation_accuracy is not None
    ]
    manual_acc = (
        round(sum(manual_acc_vals) / len(manual_acc_vals), 2) if manual_acc_vals else None
    )
    assisted_acc = (
        round(sum(assisted_acc_vals) / len(assisted_acc_vals), 2) if assisted_acc_vals else None
    )

    time_saved_sec: Optional[float] = None
    time_saved_pct: Optional[float] = None

    if manual_n == 0 and assisted_n == 0:
        status = "NO_MEASUREMENTS"
        note = "No human baseline or TraceGuard-assisted measurements recorded yet."
    elif manual_n == 0:
        status = "MISSING_MANUAL_BASELINE"
        note = "Manual baseline is not yet available; time savings cannot be calculated."
    elif assisted_n == 0:
        status = "MISSING_ASSISTED_MEASUREMENTS"
        note = "TraceGuard-assisted measurements are not yet available; time savings cannot be calculated."
    else:
        status = "COMPLETE"
        assert manual_avg is not None and assisted_avg is not None
        # Preserve negative values honestly if assisted investigation took longer.
        time_saved_sec = round(manual_avg - assisted_avg, 2)
        time_saved_pct = round(((manual_avg - assisted_avg) / manual_avg) * 100.0, 2) if manual_avg > 0 else None
        note_parts = []
        if include_test_data:
            note_parts.append("Includes synthetic test-data entries (not real human benchmark results).")
        if min(manual_n, assisted_n) < 5:
            note_parts.append("Small sample size (n < 5); do not generalize statistically.")
        else:
            note_parts.append("Comparison reflects recorded measurements for equivalent task only.")
        note = " ".join(note_parts)

    scenario = get_scenario(task.scenario_id)
    return {
        "task_id": task.task_id,
        "scenario_id": task.scenario_id,
        "scenario_name": scenario.name,
        "comparison_status": status,
        "include_test_data": include_test_data,
        "manual_sample_size": manual_n,
        "assisted_sample_size": assisted_n,
        "manual_avg_seconds": manual_avg,
        "assisted_avg_seconds": assisted_avg,
        "time_saved_seconds": time_saved_sec,
        "time_saved_percentage": time_saved_pct,
        "manual_avg_accuracy": manual_acc,
        "assisted_avg_accuracy": assisted_acc,
        "note": note,
    }


def get_all_triage_comparisons(
    db: Session,
    include_test_data: bool = False,
) -> list[dict[str, object]]:
    return [
        _compute_single_comparison(db, _TRIAGE_TASKS[tid], include_test_data=include_test_data)
        for tid in sorted(_TRIAGE_TASKS.keys())
    ]


def get_triage_comparison_for_task(
    db: Session,
    task_id: str,
    include_test_data: bool = False,
) -> dict[str, object]:
    task = get_triage_task(task_id)
    return _compute_single_comparison(db, task, include_test_data=include_test_data)
