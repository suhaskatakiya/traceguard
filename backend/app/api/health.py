"""Health check endpoint for TraceGuard."""

from datetime import datetime, timezone

from fastapi import APIRouter

from app.config import APP_NAME, APP_VERSION

router = APIRouter(tags=["health"])


@router.get("/api/health")
def health_check() -> dict[str, str]:
    """Return service status and current UTC timestamp."""
    return {
        "status": "ok",
        "service": APP_NAME,
        "version": APP_VERSION,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
