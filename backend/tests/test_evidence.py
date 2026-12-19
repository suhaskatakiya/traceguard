"""Isolated tests for Phase 3 evidence collection, SHA-256 hashing, and verification."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

import app.api.evidence as evidence_api
import app.main as main_module
from app.database import build_engine, get_db, init_db
from app.ingestion.collector import (
    InvalidEvidenceError,
    collect_evidence_upload,
    detect_source_type,
    validate_filename,
)
from app.integrity.hashing import calculate_sha256
from app.integrity.verification import verify_evidence_integrity
from app.models import EvidenceRecord


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch):
    """Provide an isolated temp SQLite DB, temp originals dir, and TestClient."""
    db_file = tmp_path / "test_evidence.db"
    originals_dir = tmp_path / "originals"
    originals_dir.mkdir(parents=True, exist_ok=True)

    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(test_engine)
    session_factory = sessionmaker(
        bind=test_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
        class_=Session,
    )

    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    async def patched_collect(db, upload_file, source_type=None, **kwargs):
        return await collect_evidence_upload(
            db=db,
            upload_file=upload_file,
            source_type=source_type,
            originals_dir=originals_dir,
            **kwargs,
        )

    def patched_verify(db, evidence_id):
        return verify_evidence_integrity(
            db=db,
            evidence_id=evidence_id,
            originals_dir=originals_dir,
        )

    monkeypatch.setattr(main_module, "init_db", lambda: init_db(test_engine))
    monkeypatch.setattr(evidence_api, "collect_evidence_upload", patched_collect)
    monkeypatch.setattr(evidence_api, "verify_evidence_integrity", patched_verify)
    main_module.app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(main_module.app) as client:
            yield client, session_factory, originals_dir
    finally:
        main_module.app.dependency_overrides.clear()
        test_engine.dispose()


def test_upload_log_file_hash_and_byte_preservation(isolated_env) -> None:
    client, session_factory, originals_dir = isolated_env
    # Include CRLF and trailing bytes to confirm exact byte-for-byte preservation.
    raw_bytes = b"Dec 19 10:00:01 web01 sshd[123]: Failed password\r\nsecond line\x00end\n"
    expected_sha256 = hashlib.sha256(raw_bytes).hexdigest().lower()

    resp = client.post(
        "/api/evidence/upload",
        files={"file": ("auth.log", raw_bytes, "application/octet-stream")},
    )
    assert resp.status_code == 201
    payload = resp.json()

    assert payload["evidence_id"].startswith("EV-")
    assert payload["original_filename"] == "auth.log"
    assert payload["file_size"] == len(raw_bytes)
    assert payload["sha256_hash"] == expected_sha256
    assert payload["source_type"] == "linux_syslog"
    assert payload["integrity_status"] == "COLLECTED"
    assert "original_file_path" not in payload
    assert str(originals_dir) not in str(payload)

    stored_path = originals_dir / payload["stored_filename"]
    assert stored_path.exists()
    assert stored_path.read_bytes() == raw_bytes
    assert calculate_sha256(stored_path) == expected_sha256

    with session_factory() as db:
        row = db.query(EvidenceRecord).filter_by(evidence_id=payload["evidence_id"]).one()
        assert row.sha256_hash == expected_sha256


def test_unique_ids_and_duplicate_filenames(isolated_env) -> None:
    client, _, originals_dir = isolated_env
    content_one = b"first upload line\n"
    content_two = b"second upload line with different bytes\n"

    r1 = client.post(
        "/api/evidence/upload",
        files={"file": ("apache_access.log", content_one, "text/plain")},
    )
    r2 = client.post(
        "/api/evidence/upload",
        files={"file": ("apache_access.log", content_two, "text/plain")},
    )
    assert r1.status_code == 201
    assert r2.status_code == 201

    p1, p2 = r1.json(), r2.json()
    assert p1["evidence_id"] != p2["evidence_id"]
    assert p1["stored_filename"] != p2["stored_filename"]
    assert p1["source_type"] == "apache_access"
    assert (originals_dir / p1["stored_filename"]).read_bytes() == content_one
    assert (originals_dir / p2["stored_filename"]).read_bytes() == content_two


def test_explicit_source_type_and_conservative_detection(isolated_env) -> None:
    client, _, _ = isolated_env
    resp = client.post(
        "/api/evidence/upload",
        files={"file": ("notes.txt", b"custom firewall export\n", "text/plain")},
        data={"source_type": "firewall"},
    )
    assert resp.status_code == 201
    assert resp.json()["source_type"] == "firewall"

    resp_generic = client.post(
        "/api/evidence/upload",
        files={"file": ("notes.txt", b"unclassified log text\n", "text/plain")},
    )
    assert resp_generic.status_code == 201
    assert resp_generic.json()["source_type"] == "generic"

    assert detect_source_type("random.log") == "generic"
    assert detect_source_type("firewall_drop.json") == "firewall"

    resp_bad = client.post(
        "/api/evidence/upload",
        files={"file": ("notes.txt", b"line\n", "text/plain")},
        data={"source_type": "windows_evtx"},
    )
    assert resp_bad.status_code == 400


def test_unsupported_extension_and_mime_not_trusted(isolated_env) -> None:
    client, _, originals_dir = isolated_env
    # Even with text/plain MIME type, .exe must be rejected.
    resp = client.post(
        "/api/evidence/upload",
        files={"file": ("payload.exe", b"not a real exe", "text/plain")},
    )
    assert resp.status_code == 400
    assert list(originals_dir.iterdir()) == []


def test_empty_file_rejected(isolated_env) -> None:
    client, _, originals_dir = isolated_env
    resp = client.post(
        "/api/evidence/upload",
        files={"file": ("empty.log", b"", "text/plain")},
    )
    assert resp.status_code == 400
    assert list(originals_dir.iterdir()) == []


def test_upload_size_limit_enforced(isolated_env, monkeypatch) -> None:
    client, _, originals_dir = isolated_env

    async def tiny_limit_collect(db, upload_file, source_type=None):
        return await collect_evidence_upload(
            db=db,
            upload_file=upload_file,
            source_type=source_type,
            originals_dir=originals_dir,
            max_upload_size_bytes=16,
            chunk_size_bytes=8,
        )

    monkeypatch.setattr(evidence_api, "collect_evidence_upload", tiny_limit_collect)
    resp = client.post(
        "/api/evidence/upload",
        files={"file": ("oversized.log", b"0123456789abcdefX", "text/plain")},
    )
    assert resp.status_code == 413
    assert list(originals_dir.iterdir()) == []


@pytest.mark.parametrize(
    "bad_name",
    [
        "../../etc/passwd.log",
        "..\\..\\secret.log",
        "/etc/shadow.log",
        "subdir/file.log",
        "C:\\Windows\\win.log",
        "bad\x00name.log",
        "bad%00name.log",
        ".log",
    ],
)
def test_validate_filename_rejects_unsafe_names(bad_name: str) -> None:
    with pytest.raises(InvalidEvidenceError):
        validate_filename(bad_name)


@pytest.mark.parametrize(
    "bad_name",
    [
        "../../etc/passwd.log",
        "..\\..\\secret.log",
        "/etc/shadow.log",
        "subdir/file.log",
        "bad\x00name.log",
        "bad%00name.log",
        ".log",
    ],
)
def test_path_traversal_rejected_via_http(bad_name: str, isolated_env) -> None:
    client, _, originals_dir = isolated_env
    resp = client.post(
        "/api/evidence/upload",
        files={"file": (bad_name, b"attempt\n", "text/plain")},
    )
    assert resp.status_code == 400
    assert list(originals_dir.iterdir()) == []


def test_windows_drive_path_never_escapes_originals_dir(isolated_env) -> None:
    """HTTP clients may strip directory prefixes from C:\\... filenames; confirm safe storage."""
    client, _, originals_dir = isolated_env
    resp = client.post(
        "/api/evidence/upload",
        files={"file": ("C:\\Windows\\win.log", b"attempt\n", "text/plain")},
    )
    assert resp.status_code in (201, 400)
    if resp.status_code == 201:
        stored_filename = resp.json()["stored_filename"]
        assert stored_filename.startswith("EV-")
        assert (originals_dir / stored_filename).resolve().parent == originals_dir.resolve()


def test_verify_integrity_verified_mismatch_missing_and_custody(isolated_env) -> None:
    client, session_factory, originals_dir = isolated_env
    original_bytes = b'192.0.2.5 - - [19/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 42\n'
    baseline_hash = hashlib.sha256(original_bytes).hexdigest().lower()

    upload_resp = client.post(
        "/api/evidence/upload",
        files={"file": ("access.log", original_bytes, "text/plain")},
    )
    assert upload_resp.status_code == 201
    evidence_id = upload_resp.json()["evidence_id"]
    stored_filename = upload_resp.json()["stored_filename"]
    stored_path = originals_dir / stored_filename

    # 1. Verify intact original file -> VERIFIED
    verify_ok = client.post(f"/api/evidence/{evidence_id}/verify")
    assert verify_ok.status_code == 200
    v_ok_payload = verify_ok.json()
    assert v_ok_payload["status"] == "VERIFIED"
    assert v_ok_payload["expected_sha256"] == baseline_hash
    assert v_ok_payload["calculated_sha256"] == baseline_hash
    assert "not proof of authenticity" in v_ok_payload["message"]
    assert str(originals_dir) not in str(v_ok_payload)

    # 2. Tamper with isolated temp copy -> MISMATCH (baseline hash NOT overwritten)
    tampered_bytes = original_bytes + b"TAMPERED\n"
    stored_path.write_bytes(tampered_bytes)
    tampered_hash = hashlib.sha256(tampered_bytes).hexdigest().lower()

    verify_bad = client.post(f"/api/evidence/{evidence_id}/verify")
    assert verify_bad.status_code == 200
    v_bad_payload = verify_bad.json()
    assert v_bad_payload["status"] == "MISMATCH"
    assert v_bad_payload["expected_sha256"] == baseline_hash
    assert v_bad_payload["calculated_sha256"] == tampered_hash

    with session_factory() as db:
        row = db.query(EvidenceRecord).filter_by(evidence_id=evidence_id).one()
        assert row.sha256_hash == baseline_hash
        assert row.integrity_status == "MISMATCH"

    # 3. Custody history recorded chronologically
    custody_resp = client.get(f"/api/evidence/{evidence_id}/custody")
    assert custody_resp.status_code == 200
    custody = custody_resp.json()
    assert [entry["action_type"] for entry in custody] == [
        "EVIDENCE_COLLECTED",
        "HASH_VERIFIED",
        "HASH_MISMATCH",
    ]
    assert custody[0]["previous_hash"] is None
    assert custody[0]["current_hash"] == baseline_hash
    assert custody[2]["previous_hash"] == baseline_hash
    assert custody[2]["current_hash"] == tampered_hash
    assert str(originals_dir) not in str(custody)

    # 4. Missing file handled safely without path leakage
    stored_path.unlink()
    verify_missing = client.post(f"/api/evidence/{evidence_id}/verify")
    assert verify_missing.status_code == 404
    assert str(originals_dir) not in verify_missing.text

    # 5. Missing evidence_id returns 404
    assert client.post("/api/evidence/EV-DOES-NOT-EXIST/verify").status_code == 404
    assert client.get("/api/evidence/EV-DOES-NOT-EXIST").status_code == 404
    assert client.get("/api/evidence/EV-DOES-NOT-EXIST/custody").status_code == 404


def test_list_evidence_search_filter_pagination_and_no_path_leak(isolated_env) -> None:
    client, _, originals_dir = isolated_env
    client.post(
        "/api/evidence/upload",
        files={"file": ("alpha_auth.log", b"a\n", "text/plain")},
    )
    client.post(
        "/api/evidence/upload",
        files={"file": ("beta_access.log", b"b\n", "text/plain")},
    )
    client.post(
        "/api/evidence/upload",
        files={"file": ("gamma_firewall.json", b'{"msg":"drop"}\n', "application/json")},
    )

    page1 = client.get("/api/evidence", params={"page": 1, "page_size": 2})
    assert page1.status_code == 200
    data = page1.json()
    assert data["total"] == 3
    assert data["total_pages"] == 2
    assert len(data["items"]) == 2
    assert "original_file_path" not in str(data)
    assert str(originals_dir) not in str(data)

    filtered = client.get("/api/evidence", params={"source_type": "firewall"})
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    assert filtered.json()["items"][0]["original_filename"] == "gamma_firewall.json"

    searched = client.get("/api/evidence", params={"search": "alpha"})
    assert searched.status_code == 200
    assert searched.json()["total"] == 1
    assert searched.json()["items"][0]["original_filename"] == "alpha_auth.log"

    bad_filter = client.get("/api/evidence", params={"source_type": "invalid"})
    assert bad_filter.status_code == 400
