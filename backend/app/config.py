"""Application configuration for TraceGuard."""

from pathlib import Path
import os


BASE_DIR = Path(__file__).resolve().parent.parent
STORAGE_DIR = BASE_DIR / "storage"
ORIGINALS_DIR = STORAGE_DIR / "originals"
PROCESSED_DIR = STORAGE_DIR / "processed"
REPORTS_DIR = PROCESSED_DIR / "reports"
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

# Evidence ingestion & integrity configuration
ALLOWED_EVIDENCE_EXTENSIONS: frozenset[str] = frozenset({".log", ".txt", ".json"})
MAX_UPLOAD_SIZE_BYTES: int = int(
    os.getenv("TRACEGUARD_MAX_UPLOAD_SIZE_BYTES", str(20 * 1024 * 1024))
)
UPLOAD_CHUNK_SIZE_BYTES: int = 1024 * 1024  # 1 MiB chunks
SUPPORTED_SOURCE_TYPES: tuple[str, ...] = (
    "linux_syslog",
    "apache_access",
    "firewall",
    "generic",
)
SYSTEM_ACTOR: str = "traceguard-system"

# Timestamp normalization & explicit investigator clock-offset bounds
MIN_REFERENCE_YEAR: int = 1970
MAX_REFERENCE_YEAR: int = 2100
MIN_CLOCK_OFFSET_SECONDS: int = -86400  # -24 hours
MAX_CLOCK_OFFSET_SECONDS: int = 86400   # +24 hours

# Cross-source correlation proximity window bounds (seconds)
MIN_CORRELATION_WINDOW_SECONDS: int = 30
DEFAULT_CORRELATION_WINDOW_SECONDS: int = 300  # 5 minutes
MAX_CORRELATION_WINDOW_SECONDS: int = 3600     # 1 hour


def ensure_storage_dirs() -> None:
    """Ensure local storage directories exist without altering existing files."""
    ORIGINALS_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
