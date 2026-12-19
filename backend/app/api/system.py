"""System inspection endpoints for TraceGuard."""

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from app.database import get_database_status
from app.schemas import DatabaseStatusResponse

router = APIRouter(prefix="/api/system", tags=["system"])


@router.get("/database-status", response_model=DatabaseStatusResponse)
def database_status() -> DatabaseStatusResponse | JSONResponse:
    """Return safe database connectivity and schema initialization status."""
    status = get_database_status()
    if status["connection_status"] != "connected":
        return JSONResponse(status_code=503, content=status)
    return DatabaseStatusResponse(**status)
