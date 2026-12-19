"""FastAPI entry point for TraceGuard."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.evidence import router as evidence_router
from app.api.health import router as health_router
from app.api.normalization import router as normalization_router
from app.api.parsing import router as parsing_router
from app.api.system import router as system_router
from app.config import ALLOWED_ORIGINS, APP_TITLE, APP_VERSION, ensure_storage_dirs
from app.database import init_db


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
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health_router)
app.include_router(system_router)
app.include_router(evidence_router)
app.include_router(parsing_router)
app.include_router(normalization_router)


@app.get("/", tags=["root"])
def root() -> dict[str, str]:
    """Basic service metadata endpoint."""
    return {
        "service": "TraceGuard",
        "version": APP_VERSION,
        "health": "/api/health",
        "docs": "/docs",
    }
