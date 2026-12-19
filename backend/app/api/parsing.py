"""Multi-format log parsing API endpoints for TraceGuard."""

from __future__ import annotations

import math

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.ingestion.parser_service import ParsingServiceError, parse_evidence_record
from app.integrity.verification import EvidenceFileUnavailableError, EvidenceNotFoundError
from app.models import EvidenceRecord, NormalizedEvent, ParsingGap
from app.parsers.registry import UnsupportedSourceTypeError
from app.schemas import (
    NormalizedEventListResponse,
    NormalizedEventResponse,
    ParseSummaryResponse,
    ParsingGapListResponse,
    ParsingGapResponse,
)

router = APIRouter(prefix="/api/parsing", tags=["parsing"])


@router.post("/{evidence_id}/parse", response_model=ParseSummaryResponse)
def parse_evidence(
    evidence_id: str,
    db: Session = Depends(get_db),
) -> ParseSummaryResponse:
    """Parse a preserved evidence file using the parser registered for its source_type."""
    try:
        summary = parse_evidence_record(db=db, evidence_id=evidence_id)
    except EvidenceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except EvidenceFileUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except UnsupportedSourceTypeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ParsingServiceError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc

    return ParseSummaryResponse(**summary)


@router.get("/{evidence_id}/events", response_model=NormalizedEventListResponse)
def get_parsed_events(
    evidence_id: str,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> NormalizedEventListResponse:
    """Return paginated parsed events for an evidence record ordered by source line number."""
    exists = db.query(EvidenceRecord.id).filter_by(evidence_id=evidence_id).first()
    if exists is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence record not found.",
        )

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

    return NormalizedEventListResponse(
        evidence_id=evidence_id,
        items=[NormalizedEventResponse.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/{evidence_id}/gaps", response_model=ParsingGapListResponse)
def get_parsing_gaps(
    evidence_id: str,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> ParsingGapListResponse:
    """Return paginated parsing gaps for an evidence record ordered by source line number."""
    exists = db.query(EvidenceRecord.id).filter_by(evidence_id=evidence_id).first()
    if exists is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence record not found.",
        )

    query = db.query(ParsingGap).filter_by(evidence_id=evidence_id)
    total = query.count()
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = (
        query.order_by(ParsingGap.source_line_number.asc())
        .offset(offset)
        .limit(page_size)
        .all()
    )

    return ParsingGapListResponse(
        evidence_id=evidence_id,
        items=[ParsingGapResponse.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )
