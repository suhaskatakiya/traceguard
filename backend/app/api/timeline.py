"""Unified incident timeline and cross-source correlation API endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.config import (
    DEFAULT_CORRELATION_WINDOW_SECONDS,
    MAX_CORRELATION_WINDOW_SECONDS,
    MIN_CORRELATION_WINDOW_SECONDS,
)
from app.correlation.correlation_engine import (
    CORRELATION_DISCLAIMER,
    InvalidCorrelationParameterError,
    compute_correlations,
    get_correlation_detail,
)
from app.correlation.timeline_service import (
    TimelineQueryError,
    get_timeline_summary,
    query_timeline,
    query_unresolved_events,
)
from app.database import get_db
from app.schemas import (
    CorrelationDetailResponse,
    CorrelationListResponse,
    TimelineListResponse,
    TimelineSummaryResponse,
    UnresolvedEventListResponse,
)

timeline_router = APIRouter(prefix="/api/timeline", tags=["timeline"])
correlation_router = APIRouter(prefix="/api/correlation", tags=["correlation"])


@timeline_router.get("", response_model=TimelineListResponse)
def get_unified_timeline(
    start_utc: Optional[str] = Query(default=None),
    end_utc: Optional[str] = Query(default=None),
    evidence_id: Optional[str] = Query(default=None, max_length=64),
    source_type: Optional[str] = Query(default=None, max_length=64),
    event_type: Optional[str] = Query(default=None, max_length=100),
    severity: Optional[str] = Query(default=None, max_length=32),
    source_ip: Optional[str] = Query(default=None, max_length=64),
    destination_ip: Optional[str] = Query(default=None, max_length=64),
    ip: Optional[str] = Query(default=None, max_length=64),
    username: Optional[str] = Query(default=None, max_length=128),
    hostname: Optional[str] = Query(default=None, max_length=255),
    search: Optional[str] = Query(default=None, max_length=255),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> TimelineListResponse:
    """Return a unified, filtered chronological timeline across all resolved evidence events."""
    try:
        result = query_timeline(
            db,
            start_utc=start_utc,
            end_utc=end_utc,
            evidence_id=evidence_id,
            source_type=source_type,
            event_type=event_type,
            severity=severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            ip=ip,
            username=username,
            hostname=hostname,
            search=search,
            page=page,
            page_size=page_size,
        )
    except TimelineQueryError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return TimelineListResponse(**result)


@timeline_router.get("/summary", response_model=TimelineSummaryResponse)
def timeline_summary(db: Session = Depends(get_db)) -> TimelineSummaryResponse:
    """Return descriptive statistics across all uploaded evidence and events."""
    return TimelineSummaryResponse(**get_timeline_summary(db))


@timeline_router.get("/unresolved", response_model=UnresolvedEventListResponse)
def unresolved_timeline_events(
    evidence_id: Optional[str] = Query(default=None, max_length=64),
    source_type: Optional[str] = Query(default=None, max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> UnresolvedEventListResponse:
    """Return events lacking resolved UTC timestamps separately from the ordered timeline."""
    result = query_unresolved_events(
        db,
        evidence_id=evidence_id,
        source_type=source_type,
        page=page,
        page_size=page_size,
    )
    return UnresolvedEventListResponse(**result)


@correlation_router.get("", response_model=CorrelationListResponse)
def list_correlations(
    time_window_seconds: int = Query(
        default=DEFAULT_CORRELATION_WINDOW_SECONDS,
        ge=MIN_CORRELATION_WINDOW_SECONDS,
        le=MAX_CORRELATION_WINDOW_SECONDS,
    ),
    ip: Optional[str] = Query(default=None, max_length=64),
    evidence_id: Optional[str] = Query(default=None, max_length=64),
    rule_name: Optional[str] = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
) -> CorrelationListResponse:
    """Compute explainable cross-source correlation observations."""
    try:
        items, _ = compute_correlations(
            db,
            time_window_seconds=time_window_seconds,
            ip=ip,
            evidence_id=evidence_id,
            rule_name=rule_name,
        )
    except InvalidCorrelationParameterError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return CorrelationListResponse(
        time_window_seconds=time_window_seconds,
        total=len(items),
        items=items,
        note=CORRELATION_DISCLAIMER,
    )


@correlation_router.get("/{correlation_id}", response_model=CorrelationDetailResponse)
def get_correlation(
    correlation_id: str,
    time_window_seconds: int = Query(
        default=DEFAULT_CORRELATION_WINDOW_SECONDS,
        ge=MIN_CORRELATION_WINDOW_SECONDS,
        le=MAX_CORRELATION_WINDOW_SECONDS,
    ),
    db: Session = Depends(get_db),
) -> CorrelationDetailResponse:
    """Return one correlation result enriched with its traceable underlying event records."""
    try:
        detail = get_correlation_detail(
            db,
            correlation_id=correlation_id,
            time_window_seconds=time_window_seconds,
        )
    except InvalidCorrelationParameterError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Correlation result not found for the specified time window.",
        )

    return CorrelationDetailResponse(**detail)
