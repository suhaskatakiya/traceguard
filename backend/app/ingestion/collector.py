"""Evidence ingestion and byte-for-byte preservation collector for TraceGuard."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import tempfile
from typing import Optional
import uuid

from fastapi import UploadFile
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import (
    ALLOWED_EVIDENCE_EXTENSIONS,
    MAX_UPLOAD_SIZE_BYTES,
    ORIGINALS_DIR,
    SUPPORTED_SOURCE_TYPES,
    SYSTEM_ACTOR,
    UPLOAD_CHUNK_SIZE_BYTES,
)
from app.integrity.hashing import HashingError, calculate_sha256
from app.models import CustodyAction, EvidenceRecord


class InvalidEvidenceError(ValueError):
    """Raised when an uploaded file fails validation rules."""


class EvidenceTooLargeError(ValueError):
    """Raised when an uploaded file exceeds the configured size limit."""


class EvidenceStorageError(RuntimeError):
    """Raised when preserving or registering uploaded evidence fails."""


def validate_filename(raw_filename: Optional[str]) -> tuple[str, str]:
    """Validate an uploaded filename against traversal and extension policies.

    Returns a tuple of (sanitized_original_filename, lowercase_extension).
    """
    if raw_filename is None:
        raise InvalidEvidenceError("Uploaded file must include a filename.")

    cleaned = raw_filename.strip()
    if not cleaned:
        raise InvalidEvidenceError("Uploaded filename cannot be empty.")

    if len(cleaned) > 255:
        raise InvalidEvidenceError("Uploaded filename exceeds maximum length of 255 characters.")

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise InvalidEvidenceError("Uploaded filename contains invalid control characters.")

    if "%00" in cleaned.lower():
        raise InvalidEvidenceError("Uploaded filename contains an encoded null byte.")

    # Explicitly reject any path separators, drive designators, or traversal markers.
    if "/" in cleaned or "\\" in cleaned or ":" in cleaned or ".." in cleaned:
        raise InvalidEvidenceError(
            "Invalid filename: path traversal characters and directory separators are not allowed."
        )

    if cleaned in (".", ".."):
        raise InvalidEvidenceError("Invalid filename.")

    parsed = Path(cleaned)
    extension = parsed.suffix.lower()
    if not parsed.stem or not extension:
        raise InvalidEvidenceError("Uploaded file must include a valid name and extension.")

    if extension not in ALLOWED_EVIDENCE_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_EVIDENCE_EXTENSIONS))
        raise InvalidEvidenceError(
            f"Unsupported file extension '{extension}'. Allowed extensions: {allowed}."
        )

    return cleaned, extension


def detect_source_type(filename: str, explicit_source_type: Optional[str] = None) -> str:
    """Resolve source type from explicit investigator input or conservative filename hints."""
    if explicit_source_type is not None and explicit_source_type.strip():
        candidate = explicit_source_type.strip().lower()
        if candidate not in SUPPORTED_SOURCE_TYPES:
            allowed = ", ".join(SUPPORTED_SOURCE_TYPES)
            raise InvalidEvidenceError(
                f"Unsupported source_type '{candidate}'. Allowed values: {allowed}."
            )
        return candidate

    lowered = filename.lower()

    if any(
        token in lowered
        for token in ("syslog", "auth.log", "auth_", "auth-", "kern.log", "secure", "messages")
    ):
        return "linux_syslog"

    if any(token in lowered for token in ("apache", "httpd", "access.log", "access_", "access-")):
        return "apache_access"

    if any(
        token in lowered
        for token in ("firewall", "iptables", "ufw", "pfsense", "netfilter", "fw_", "fw-")
    ):
        return "firewall"

    return "generic"


def generate_evidence_id(timestamp_utc: datetime) -> str:
    """Generate a unique public evidence identifier."""
    stamp = timestamp_utc.strftime("%Y%m%d%H%M%S")
    suffix = uuid.uuid4().hex[:12].upper()
    return f"EV-{stamp}-{suffix}"


def _resolve_target_path(originals_dir: Path, stored_filename: str) -> Path:
    """Resolve the destination path and verify it stays strictly within originals_dir."""
    resolved_dir = originals_dir.resolve()
    candidate = (resolved_dir / stored_filename).resolve()
    try:
        candidate.relative_to(resolved_dir)
    except ValueError as exc:
        raise EvidenceStorageError("Generated storage path escaped originals directory.") from exc
    return candidate


def _finalize_no_overwrite(tmp_path: Path, target_path: Path) -> None:
    """Move temp file to target_path atomically without overwriting existing files."""
    if target_path.exists():
        raise FileExistsError(f"Refusing to overwrite existing evidence file: {target_path.name}")

    try:
        os.link(tmp_path, target_path)
        tmp_path.unlink()
        return
    except FileExistsError:
        raise
    except OSError:
        if target_path.exists():
            raise FileExistsError(
                f"Refusing to overwrite existing evidence file: {target_path.name}"
            )
        os.rename(tmp_path, target_path)


def _safe_unlink(path: Optional[Path]) -> None:
    if path is None:
        return
    try:
        if path.exists():
            path.unlink()
    except OSError:
        pass


async def collect_evidence_upload(
    db: Session,
    upload_file: UploadFile,
    source_type: Optional[str] = None,
    originals_dir: Path = ORIGINALS_DIR,
    max_upload_size_bytes: int = MAX_UPLOAD_SIZE_BYTES,
    chunk_size_bytes: int = UPLOAD_CHUNK_SIZE_BYTES,
) -> EvidenceRecord:
    """Stream, preserve byte-for-byte, SHA-256 hash, and register an uploaded log file.

    Does not trust uploaded MIME types and never overwrites existing original evidence.
    """
    original_filename, extension = validate_filename(upload_file.filename)
    resolved_source_type = detect_source_type(original_filename, source_type)

    originals_dir.mkdir(parents=True, exist_ok=True)

    collection_ts = datetime.now(timezone.utc)
    evidence_id = generate_evidence_id(collection_ts)
    stored_filename = f"{evidence_id}{extension}"
    target_path = _resolve_target_path(originals_dir, stored_filename)

    tmp_path: Optional[Path] = None
    target_created = False
    total_bytes = 0
    stream_hasher = hashlib.sha256()

    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".part", dir=str(originals_dir))
        tmp_path = Path(tmp_name)

        with os.fdopen(fd, "wb") as tmp_file:
            while True:
                chunk = await upload_file.read(chunk_size_bytes)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > max_upload_size_bytes:
                    raise EvidenceTooLargeError(
                        f"Upload exceeds maximum allowed size of {max_upload_size_bytes} bytes."
                    )
                tmp_file.write(chunk)
                stream_hasher.update(chunk)

            if total_bytes == 0:
                raise InvalidEvidenceError("Empty files cannot be ingested as evidence.")

            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        _finalize_no_overwrite(tmp_path, target_path)
        target_created = True
        tmp_path = None

        # Re-hash the preserved bytes directly from disk to verify write fidelity.
        stored_sha256 = calculate_sha256(target_path, chunk_size=chunk_size_bytes)
        if stored_sha256 != stream_hasher.hexdigest().lower():
            raise EvidenceStorageError(
                "Stored evidence integrity check failed immediately after write."
            )

        record = EvidenceRecord(
            evidence_id=evidence_id,
            original_filename=original_filename,
            stored_filename=stored_filename,
            original_file_path=str(target_path),
            file_size=total_bytes,
            sha256_hash=stored_sha256,
            source_type=resolved_source_type,
            collection_timestamp_utc=collection_ts,
            file_extension=extension,
            integrity_status="COLLECTED",
        )
        custody = CustodyAction(
            evidence_id=evidence_id,
            action_type="EVIDENCE_COLLECTED",
            action_timestamp_utc=collection_ts,
            performed_by=SYSTEM_ACTOR,
            description=(
                f"Collected '{original_filename}' ({total_bytes} bytes, source_type={resolved_source_type}). "
                "SHA-256 baseline integrity fingerprint calculated from preserved original bytes "
                "(not proof of authenticity or legal admissibility)."
            ),
            previous_hash=None,
            current_hash=stored_sha256,
        )

        db.add(record)
        db.add(custody)
        db.commit()
        db.refresh(record)
        return record

    except (InvalidEvidenceError, EvidenceTooLargeError):
        db.rollback()
        _safe_unlink(tmp_path)
        if target_created:
            _safe_unlink(target_path)
        raise
    except (FileExistsError, HashingError, OSError, SQLAlchemyError, EvidenceStorageError) as exc:
        db.rollback()
        _safe_unlink(tmp_path)
        if target_created:
            _safe_unlink(target_path)
        raise EvidenceStorageError("Failed to store and register uploaded evidence.") from exc
    except Exception:
        db.rollback()
        _safe_unlink(tmp_path)
        if target_created:
            _safe_unlink(target_path)
        raise
    finally:
        _safe_unlink(tmp_path)
