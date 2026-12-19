"""Evidence collection, listing, verification, and custody API routes."""

from __future__ import annotations

import math
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app.config import SUPPORTED_SOURCE_TYPES
from app.database import get_db
from app.ingestion.collector import (
    EvidenceStorageError,
    EvidenceTooLargeError,
    InvalidEvidenceError,
    collect_evidence_upload,
)
from app.integrity.verification import (
    EvidenceFileUnavailableError,
    EvidenceNotFoundError,
    verify_evidence_integrity,
)
from app.models import CustodyAction, EvidenceRecord
from app.schemas import (
    CustodyActionResponse,
    EvidenceListResponse,
    EvidenceRecordResponse,
    IntegrityVerificationResponse,
)

router = APIRouter(prefix="/api/evidence", tags=["evidence"])


@router.post(
    "/upload",
    response_model=EvidenceRecordResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_evidence(
    file: UploadFile = File(...),
    source_type: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
) -> EvidenceRecordResponse:
    """Upload a log file, preserve it byte-for-byte, compute SHA-256, and record custody."""
    try:
        record = await collect_evidence_upload(
            db=db,
            upload_file=file,
            source_type=source_type,
        )
    except InvalidEvidenceError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except EvidenceTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except EvidenceStorageError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc
    finally:
        await file.close()

    return EvidenceRecordResponse.model_validate(record)


@router.get("", response_model=EvidenceListResponse)
def list_evidence(
    search: Optional[str] = Query(default=None, max_length=255),
    source_type: Optional[str] = Query(default=None, max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> EvidenceListResponse:
    """Return a paginated, filterable list of collected evidence metadata."""
    query = db.query(EvidenceRecord)

    if search is not None and search.strip():
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        query = query.filter(EvidenceRecord.original_filename.ilike(pattern, escape="\\"))

    if source_type is not None and source_type.strip():
        normalized_source = source_type.strip().lower()
        if normalized_source not in SUPPORTED_SOURCE_TYPES:
            allowed = ", ".join(SUPPORTED_SOURCE_TYPES)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported source_type '{normalized_source}'. Allowed values: {allowed}.",
            )
        query = query.filter(EvidenceRecord.source_type == normalized_source)

    total = query.count()
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = (
        query.order_by(EvidenceRecord.collection_timestamp_utc.desc(), EvidenceRecord.id.desc())
        .offset(offset)
        .limit(page_size)
        .all()
    )

    return EvidenceListResponse(
        items=[EvidenceRecordResponse.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/{evidence_id}", response_model=EvidenceRecordResponse)
def get_evidence(evidence_id: str, db: Session = Depends(get_db)) -> EvidenceRecordResponse:
    """Retrieve safe metadata for a single evidence record."""
    record = db.query(EvidenceRecord).filter_by(evidence_id=evidence_id).first()
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence record not found.",
        )
    return EvidenceRecordResponse.model_validate(record)


@router.post("/{evidence_id}/verify", response_model=IntegrityVerificationResponse)
def verify_evidence(
    evidence_id: str,
    db: Session = Depends(get_db),
) -> IntegrityVerificationResponse:
    """Recalculate the original file's SHA-256 integrity fingerprint and verify against baseline."""
    try:
        result = verify_evidence_integrity(db=db, evidence_id=evidence_id)
    except EvidenceNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except EvidenceFileUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc

    return IntegrityVerificationResponse(**result)


@router.get("/{evidence_id}/custody", response_model=list[CustodyActionResponse])
def get_evidence_custody(
    evidence_id: str,
    db: Session = Depends(get_db),
) -> list[CustodyActionResponse]:
    """Return chain-of-custody actions for an evidence record in chronological order."""
    exists = db.query(EvidenceRecord.id).filter_by(evidence_id=evidence_id).first()
    if exists is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence record not found.",
        )

    actions = (
        db.query(CustodyAction)
        .filter_by(evidence_id=evidence_id)
        .order_by(CustodyAction.action_timestamp_utc.asc(), CustodyAction.id.asc())
        .all()
    )
    return [CustodyActionResponse.model_validate(action) for action in actions]
