"""FastAPI endpoints for generating, listing, inspecting, and downloading PDF reports."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.reporting.report_service import (
    InvalidReportRequestError,
    ReportNotFoundError,
    generate_incident_report,
    get_report_metadata,
    list_reports,
    resolve_report_pdf_for_download,
)
from app.schemas import GeneratedReportResponse, ReportGenerateRequest

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.post(
    "/generate",
    response_model=GeneratedReportResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_report(
    payload: ReportGenerateRequest,
    db: Session = Depends(get_db),
) -> GeneratedReportResponse:
    """Generate a ReportLab PDF incident report from real database records."""
    try:
        metadata = generate_incident_report(
            db,
            title=payload.title,
            scenario_run_id=payload.scenario_run_id,
            evidence_ids=payload.evidence_ids,
            start_utc=payload.start_utc,
            end_utc=payload.end_utc,
            include_unresolved=payload.include_unresolved,
            time_window_seconds=payload.time_window_seconds,
            investigator_label=payload.investigator_label,
            investigator_notes=payload.investigator_notes,
        )
    except ReportNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except InvalidReportRequestError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc

    return GeneratedReportResponse(**metadata)


@router.get("", response_model=list[GeneratedReportResponse])
def get_report_history(db: Session = Depends(get_db)) -> list[GeneratedReportResponse]:
    """Return generated report history ordered newest first."""
    return [GeneratedReportResponse(**item) for item in list_reports(db)]


@router.get("/{report_id}", response_model=GeneratedReportResponse)
def get_report(report_id: str, db: Session = Depends(get_db)) -> GeneratedReportResponse:
    """Return safe metadata for one generated report."""
    try:
        item = get_report_metadata(db, report_id)
    except InvalidReportRequestError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ReportNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return GeneratedReportResponse(**item)


@router.get("/{report_id}/download")
def download_report_pdf(report_id: str, db: Session = Depends(get_db)) -> FileResponse:
    """Download the generated PDF incident report as an attachment."""
    try:
        pdf_path, download_name = resolve_report_pdf_for_download(db, report_id)
    except InvalidReportRequestError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ReportNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return FileResponse(
        path=str(pdf_path),
        media_type="application/pdf",
        filename=download_name,
    )
