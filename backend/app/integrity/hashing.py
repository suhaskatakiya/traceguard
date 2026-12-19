"""Reusable SHA-256 integrity fingerprinting utilities."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

DEFAULT_HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB


class HashingError(RuntimeError):
    """Raised when an evidence file cannot be read for SHA-256 hashing."""


def calculate_sha256(
    file_path: Path | str,
    chunk_size: int = DEFAULT_HASH_CHUNK_SIZE,
) -> str:
    """Calculate the lowercase hexadecimal SHA-256 integrity fingerprint of a file.

    Reads the source file strictly in read-only binary mode using fixed-size chunks
    so the original file is never modified or loaded fully into memory.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Evidence file not found: {path.name}")
    if not path.is_file():
        raise HashingError("Target evidence path is not a regular file.")

    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        raise HashingError("Failed to read evidence file while calculating SHA-256.") from exc

    return digest.hexdigest().lower()


def hashes_match(expected_hash: str, calculated_hash: str) -> bool:
    """Compare two hexadecimal SHA-256 digests in constant time."""
    return hmac.compare_digest(expected_hash.strip().lower(), calculated_hash.strip().lower())
