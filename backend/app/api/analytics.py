"""FastAPI endpoints for parsing-gap analytics and triage-time evaluation."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.analytics.gap_analytics import (
    GapAnalyticsQueryError,
    get_gap_details,
    get_gap_summary,
    get_gaps_by_category,
    get_gaps_by_source,
)
from app.analytics.triage_evaluation import (
    TriageEvaluationError,
    TriageTaskNotFoundError,
    get_all_triage_comparisons,
    get_triage_comparison_for_task,
    list_triage_measurements,
    list_triage_tasks,
    record_triage_measurement,
)
from app.database import get_db
from app.schemas import (
    GapByCategoryResponse,
    GapBySourceResponse,
    GapDetailsListResponse,
    GapSummaryResponse,
    TriageMeasurementDetailResponse,
    TriageMeasurementSubmissionRequest,
    TriageTaskComparisonResponse,
    TriageTaskResponse,
)

router = APIRouter(prefix="/api/analytics", tags=["analytics"])


# --- Part 1: Parsing-Gap & Normalization-Gap Analytics ---


@router.get("/gaps/summary", response_model=GapSummaryResponse)
def gaps_summary(
    evidence_id: Optional[str] = Query(default=None, max_length=64),
    source_type: Optional[str] = Query(default=None, max_length=64),
    parser_name: Optional[str] = Query(default=None, max_length=100),
    scenario_id: Optional[str] = Query(default=None, max_length=64),
    scenario_run_id: Optional[str] = Query(default=None, max_length=64),
    start_utc: Optional[str] = Query(default=None),
    end_utc: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> GapSummaryResponse:
    try:
        data = get_gap_summary(
            db,
            evidence_id=evidence_id,
            source_type=source_type,
            parser_name=parser_name,
            scenario_id=scenario_id,
            scenario_run_id=scenario_run_id,
            start_utc=start_utc,
            end_utc=end_utc,
        )
    except GapAnalyticsQueryError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return GapSummaryResponse(**data)


@router.get("/gaps/by-source", response_model=GapBySourceResponse)
def gaps_by_source(
    evidence_id: Optional[str] = Query(default=None, max_length=64),
    source_type: Optional[str] = Query(default=None, max_length=64),
    parser_name: Optional[str] = Query(default=None, max_length=100),
    scenario_id: Optional[str] = Query(default=None, max_length=64),
    scenario_run_id: Optional[str] = Query(default=None, max_length=64),
    start_utc: Optional[str] = Query(default=None),
    end_utc: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> GapBySourceResponse:
    try:
        data = get_gaps_by_source(
            db,
            evidence_id=evidence_id,
            source_type=source_type,
            parser_name=parser_name,
            scenario_id=scenario_id,
            scenario_run_id=scenario_run_id,
            start_utc=start_utc,
            end_utc=end_utc,
        )
    except GapAnalyticsQueryError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return GapBySourceResponse(**data)


@router.get("/gaps/by-category", response_model=GapByCategoryResponse)
def gaps_by_category(
    evidence_id: Optional[str] = Query(default=None, max_length=64),
    source_type: Optional[str] = Query(default=None, max_length=64),
    parser_name: Optional[str] = Query(default=None, max_length=100),
    scenario_id: Optional[str] = Query(default=None, max_length=64),
    scenario_run_id: Optional[str] = Query(default=None, max_length=64),
    start_utc: Optional[str] = Query(default=None),
    end_utc: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> GapByCategoryResponse:
    try:
        data = get_gaps_by_category(
            db,
            evidence_id=evidence_id,
            source_type=source_type,
            parser_name=parser_name,
            scenario_id=scenario_id,
            scenario_run_id=scenario_run_id,
            start_utc=start_utc,
            end_utc=end_utc,
        )
    except GapAnalyticsQueryError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return GapByCategoryResponse(**data)


@router.get("/gaps/details", response_model=GapDetailsListResponse)
def gaps_details(
    gap_type: Optional[str] = Query(default=None, max_length=32),
    category: Optional[str] = Query(default=None, max_length=64),
    evidence_id: Optional[str] = Query(default=None, max_length=64),
    source_type: Optional[str] = Query(default=None, max_length=64),
    parser_name: Optional[str] = Query(default=None, max_length=100),
    scenario_id: Optional[str] = Query(default=None, max_length=64),
    scenario_run_id: Optional[str] = Query(default=None, max_length=64),
    start_utc: Optional[str] = Query(default=None),
    end_utc: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=255),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> GapDetailsListResponse:
    try:
        data = get_gap_details(
            db,
            gap_type=gap_type,
            category=category,
            evidence_id=evidence_id,
            source_type=source_type,
            parser_name=parser_name,
            scenario_id=scenario_id,
            scenario_run_id=scenario_run_id,
            start_utc=start_utc,
            end_utc=end_utc,
            search=search,
            page=page,
            page_size=page_size,
        )
    except GapAnalyticsQueryError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return GapDetailsListResponse(**data)


# --- Part 2: Triage-Time Evaluation ---


@router.get("/triage/tasks", response_model=list[TriageTaskResponse])
def triage_tasks() -> list[TriageTaskResponse]:
    return [TriageTaskResponse(**task) for task in list_triage_tasks()]


@router.get("/triage/measurements", response_model=list[TriageMeasurementDetailResponse])
def triage_measurements(
    task_id: Optional[str] = Query(default=None, max_length=64),
    scenario_id: Optional[str] = Query(default=None, max_length=64),
    measurement_mode: Optional[str] = Query(default=None, max_length=32),
    include_test_data: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> list[TriageMeasurementDetailResponse]:
    items = list_triage_measurements(
        db,
        task_id=task_id,
        scenario_id=scenario_id,
        measurement_mode=measurement_mode,
        include_test_data=include_test_data,
    )
    return [TriageMeasurementDetailResponse(**item) for item in items]


@router.post(
    "/triage/measurements",
    response_model=TriageMeasurementDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
def submit_triage_measurement(
    payload: TriageMeasurementSubmissionRequest,
    db: Session = Depends(get_db),
) -> TriageMeasurementDetailResponse:
    try:
        saved = record_triage_measurement(
            db,
            task_id=payload.task_id,
            scenario_id=payload.scenario_id,
            measurement_mode=payload.measurement_mode,
            investigator_label=payload.investigator_label,
            scenario_run_id=payload.scenario_run_id,
            started_at_utc=payload.started_at_utc,
            completed_at_utc=payload.completed_at_utc,
            answers=payload.answers,
            is_test_data=payload.is_test_data,
            notes=payload.notes,
        )
    except TriageTaskNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except TriageEvaluationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return TriageMeasurementDetailResponse(**saved)


@router.get("/triage/comparison", response_model=list[TriageTaskComparisonResponse])
def triage_comparison(
    include_test_data: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> list[TriageTaskComparisonResponse]:
    items = get_all_triage_comparisons(db, include_test_data=include_test_data)
    return [TriageTaskComparisonResponse(**item) for item in items]


@router.get("/triage/comparison/{task_id}", response_model=TriageTaskComparisonResponse)
def triage_comparison_by_task(
    task_id: str,
    include_test_data: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> TriageTaskComparisonResponse:
    try:
        item = get_triage_comparison_for_task(db, task_id, include_test_data=include_test_data)
    except TriageTaskNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return TriageTaskComparisonResponse(**item)
