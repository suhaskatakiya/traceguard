"""Application configuration for TraceGuard."""

from pathlib import Path
import os


BASE_DIR = Path(__file__).resolve().parent.parent
STORAGE_DIR = BASE_DIR / "storage"
ORIGINALS_DIR = STORAGE_DIR / "originals"
PROCESSED_DIR = STORAGE_DIR / "processed"
SAMPLE_LOGS_DIR = BASE_DIR / "sample_logs"
DATABASE_PATH = STORAGE_DIR / "traceguard.db"

APP_NAME = "TraceGuard"
APP_TITLE = "TraceGuard — Incident Timeline and Evidence Collection"
APP_VERSION = "0.1.0"
DATABASE_URL = os.getenv("TRACEGUARD_DATABASE_URL", f"sqlite:///{DATABASE_PATH.as_posix()}")

ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "TRACEGUARD_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if origin.strip()
]


def ensure_storage_dirs() -> None:
    """Ensure local storage directories exist without altering existing files."""
    ORIGINALS_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
