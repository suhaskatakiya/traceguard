"""FastAPI entry point for TraceGuard."""

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.analytics import router as analytics_router
from app.api.evidence import router as evidence_router
from app.api.health import router as health_router
from app.api.normalization import router as normalization_router
from app.api.parsing import router as parsing_router
from app.api.reports import router as reports_router
from app.api.scenarios import router as scenarios_router
from app.api.system import router as system_router
from app.api.timeline import correlation_router, timeline_router
from app.config import ALLOWED_ORIGINS, APP_TITLE, APP_VERSION, ensure_storage_dirs
from app.database import init_db

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    ensure_storage_dirs()
    init_db()
    yield


app = FastAPI(
    title=APP_TITLE,
    version=APP_VERSION,
    description="Lightweight DFIR platform for evidence preservation, log parsing, UTC timeline normalization, and incident reporting.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach defensive HTTP headers without breaking local UI or PDF downloads."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "private, no-store")
    return response


@app.exception_handler(Exception)
async def safe_unhandled_exception_handler(_: Request, exc: Exception) -> JSONResponse:
    """Prevent unhandled exception stack traces or internal paths from leaking."""
    logger.exception("Unhandled server exception: %s", type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error."},
    )

app.include_router(health_router)
app.include_router(system_router)
app.include_router(evidence_router)
app.include_router(parsing_router)
app.include_router(normalization_router)
app.include_router(timeline_router)
app.include_router(correlation_router)
app.include_router(scenarios_router)
app.include_router(analytics_router)
app.include_router(reports_router)


@app.get("/", tags=["root"])
def root() -> dict[str, str]:
    """Basic service metadata endpoint."""
    return {
        "service": "TraceGuard",
        "version": APP_VERSION,
        "health": "/api/health",
        "docs": "/docs",
    }
