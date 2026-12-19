"""Evidence integrity verification against stored collection-time SHA-256 fingerprints."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import ORIGINALS_DIR, SYSTEM_ACTOR
from app.integrity.hashing import HashingError, calculate_sha256, hashes_match
from app.models import CustodyAction, EvidenceRecord


class EvidenceNotFoundError(LookupError):
    """Raised when no evidence record matches the requested evidence_id."""


class EvidenceFileUnavailableError(RuntimeError):
    """Raised when the preserved original evidence file is missing or inaccessible."""


def _resolve_within_originals(stored_path: Path, originals_dir: Path) -> Path:
    """Ensure the path being verified resolves inside the originals directory."""
    resolved_dir = originals_dir.resolve()
    resolved_file = stored_path.resolve()
    try:
        resolved_file.relative_to(resolved_dir)
    except ValueError as exc:
        raise EvidenceFileUnavailableError(
            "Stored evidence reference points outside the originals repository."
        ) from exc
    return resolved_file


def verify_evidence_integrity(
    db: Session,
    evidence_id: str,
    originals_dir: Path = ORIGINALS_DIR,
) -> dict[str, object]:
    """Recalculate SHA-256 on the original stored file and compare with baseline hash.

    Never overwrites the stored collection-time SHA-256 fingerprint.
    Records HASH_VERIFIED or HASH_MISMATCH in CustodyAction.
    """
    record = db.query(EvidenceRecord).filter_by(evidence_id=evidence_id).first()
    if record is None:
        raise EvidenceNotFoundError("Evidence record not found.")

    verified_at = datetime.now(timezone.utc)
    expected_hash = record.sha256_hash.lower()
    target_path = _resolve_within_originals(Path(record.original_file_path), originals_dir)

    try:
        calculated_hash = calculate_sha256(target_path)
    except (FileNotFoundError, HashingError) as exc:
        try:
            record.integrity_status = "MISSING"
            db.commit()
        except SQLAlchemyError:
            db.rollback()
        raise EvidenceFileUnavailableError(
            "Original evidence file is missing or inaccessible."
        ) from exc

    if hashes_match(expected_hash, calculated_hash):
        status = "VERIFIED"
        action_type = "HASH_VERIFIED"
        description = (
            "SHA-256 integrity fingerprint matches the collection-time baseline. "
            "Note: This confirms byte-level consistency with the stored baseline, "
            "not proof of authenticity or legal admissibility."
        )
        message = (
            "SHA-256 integrity fingerprint verified against collection-time baseline "
            "(not proof of authenticity or legal admissibility)."
        )
    else:
        status = "MISMATCH"
        action_type = "HASH_MISMATCH"
        description = (
            "SHA-256 integrity fingerprint does not match the collection-time baseline. "
            "The original baseline hash was preserved unchanged."
        )
        message = (
            "Integrity mismatch detected: recalculated SHA-256 differs from the "
            "collection-time baseline. Original baseline hash was retained."
        )

    # Preserve record.sha256_hash unchanged; update only integrity_status.
    record.integrity_status = status
    custody = CustodyAction(
        evidence_id=record.evidence_id,
        action_type=action_type,
        action_timestamp_utc=verified_at,
        performed_by=SYSTEM_ACTOR,
        description=description,
        previous_hash=expected_hash,
        current_hash=calculated_hash,
    )
    db.add(custody)
    try:
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise RuntimeError("Failed to persist integrity verification result.") from exc

    return {
        "evidence_id": record.evidence_id,
        "status": status,
        "expected_sha256": expected_hash,
        "calculated_sha256": calculated_hash,
        "verified_at_utc": verified_at,
        "message": message,
    }
