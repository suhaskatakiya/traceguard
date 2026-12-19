"""UTC timestamp normalization and clock-skew configuration API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.integrity.verification import EvidenceNotFoundError
from app.normalization.service import (
    InvalidNormalizationConfigError,
    NormalizationServiceError,
    configure_evidence_normalization,
    get_normalization_status,
    get_normalized_events_page,
    normalize_evidence_events,
)
from app.schemas import (
    NormalizationConfigRequest,
    NormalizationConfigResponse,
    NormalizationStatusResponse,
    NormalizationSummaryResponse,
    NormalizedTimelineListResponse,
)

router = APIRouter(prefix="/api/normalization", tags=["normalization"])


@router.post("/{evidence_id}/configure", response_model=NormalizationConfigResponse)
def configure_normalization(
    evidence_id: str,
    payload: NormalizationConfigRequest,
    db: Session = Depends(get_db),
) -> NormalizationConfigResponse:
    """Save explicit investigator-supplied timezone, reference year, and clock-offset settings."""
    try:
        saved = configure_evidence_normalization(
            db=db,
            evidence_id=evidence_id,
            timezone_name=payload.timezone,
            reference_year=payload.reference_year,
            clock_offset_seconds=payload.clock_offset_seconds,
            dst_fold=payload.dst_fold,
            description=payload.description,
        )
    except EvidenceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except InvalidNormalizationConfigError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except NormalizationServiceError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc

    return NormalizationConfigResponse(**saved)


@router.post("/{evidence_id}/normalize", response_model=NormalizationSummaryResponse)
def run_normalization(
    evidence_id: str,
    db: Session = Depends(get_db),
) -> NormalizationSummaryResponse:
    """Convert parsed event timestamps to UTC and apply configured clock-skew offset."""
    try:
        summary = normalize_evidence_events(db=db, evidence_id=evidence_id)
    except EvidenceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except NormalizationServiceError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc

    return NormalizationSummaryResponse(**summary)


@router.get("/{evidence_id}/status", response_model=NormalizationStatusResponse)
def normalization_status(
    evidence_id: str,
    db: Session = Depends(get_db),
) -> NormalizationStatusResponse:
    """Return normalization metrics and active configuration for an evidence record."""
    try:
        snapshot = get_normalization_status(db=db, evidence_id=evidence_id)
    except EvidenceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return NormalizationStatusResponse(**snapshot)


@router.get("/{evidence_id}/events", response_model=NormalizedTimelineListResponse)
def normalized_events(
    evidence_id: str,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> NormalizedTimelineListResponse:
    """Return paginated normalized timestamps and unresolved reasons for an evidence record."""
    try:
        page_data = get_normalized_events_page(
            db=db,
            evidence_id=evidence_id,
            page=page,
            page_size=page_size,
        )
    except EvidenceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return NormalizedTimelineListResponse(**page_data)
