"""Minimal FastAPI entry point for TraceGuard (Phase 1)."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import router as health_router
from app.config import ALLOWED_ORIGINS, APP_TITLE, APP_VERSION, ensure_storage_dirs


@asynccontextmanager
async def lifespan(_: FastAPI):
    ensure_storage_dirs()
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


@app.get("/", tags=["root"])
def root() -> dict[str, str]:
    """Basic service metadata endpoint."""
    return {
        "service": "TraceGuard",
        "version": APP_VERSION,
        "health": "/api/health",
        "docs": "/docs",
    }
