"""Isolated end-to-end API tests for Phase 5 timestamp normalization routes."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

import app.api.evidence as evidence_api
import app.api.parsing as parsing_api
import app.main as main_module
from app.config import SAMPLE_LOGS_DIR
from app.database import build_engine, get_db, init_db
from app.ingestion.collector import collect_evidence_upload
from app.ingestion.parser_service import parse_evidence_record
from app.integrity.hashing import calculate_sha256
from app.integrity.verification import verify_evidence_integrity


@pytest.fixture()
def isolated_norm_api(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_norm_api.db"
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

    def patched_parse(db, evidence_id):
        return parse_evidence_record(
            db=db,
            evidence_id=evidence_id,
            originals_dir=originals_dir,
        )

    monkeypatch.setattr(main_module, "init_db", lambda: init_db(test_engine))
    monkeypatch.setattr(evidence_api, "collect_evidence_upload", patched_collect)
    monkeypatch.setattr(evidence_api, "verify_evidence_integrity", patched_verify)
    monkeypatch.setattr(parsing_api, "parse_evidence_record", patched_parse)
    main_module.app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(main_module.app) as client:
            yield client, originals_dir
    finally:
        main_module.app.dependency_overrides.clear()
        test_engine.dispose()


def test_full_normalization_api_flow_and_integrity_preserved(isolated_norm_api) -> None:
    client, originals_dir = isolated_norm_api

    # 1. Upload & parse firewall sample
    fw_path = SAMPLE_LOGS_DIR / "scenario_3" / "firewall.log"
    fw_bytes = fw_path.read_bytes()
    up = client.post(
        "/api/evidence/upload",
        files={"file": (fw_path.name, fw_bytes, "text/plain")},
        data={"source_type": "firewall"},
    )
    assert up.status_code == 201
    ev = up.json()
    ev_id = ev["evidence_id"]
    baseline_hash = ev["sha256_hash"]

    assert client.post(f"/api/parsing/{ev_id}/parse").status_code == 200

    # 2. Normalizing before configuring year/tz leaves events unresolved.
    unconfigured = client.post(f"/api/normalization/{ev_id}/normalize")
    assert unconfigured.status_code == 200
    assert unconfigured.json()["status"] == "COMPLETED_WITH_GAPS"
    assert unconfigured.json()["unresolved_events_count"] == 6

    # 3. Configure explicit reference year, Asia/Kolkata, and +120s clock offset.
    cfg = client.post(
        f"/api/normalization/{ev_id}/configure",
        json={
            "timezone": "Asia/Kolkata",
            "reference_year": 2026,
            "clock_offset_seconds": 120,
            "description": "Demo investigator clock offset assumption",
        },
    )
    assert cfg.status_code == 200
    assert "investigative assumption" in cfg.json()["assumptions"].lower()
    assert str(originals_dir) not in cfg.text

    # 4. Normalize and check exact UTC & corrected UTC.
    norm1 = client.post(f"/api/normalization/{ev_id}/normalize")
    assert norm1.status_code == 200
    assert norm1.json()["status"] == "COMPLETED"
    assert norm1.json()["normalized_events_count"] == 6
    assert norm1.json()["clock_skew_applied_count"] == 6

    # Repeat normalization is idempotent.
    norm2 = client.post(f"/api/normalization/{ev_id}/normalize")
    assert norm2.status_code == 200
    assert norm2.json()["normalized_events_count"] == 6

    status_resp = client.get(f"/api/normalization/{ev_id}/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["normalization_status"] == "COMPLETED"
    assert status_resp.json()["reference_year"] == 2026
    assert status_resp.json()["clock_offset_seconds"] == 120

    events_resp = client.get(f"/api/normalization/{ev_id}/events")
    assert events_resp.status_code == 200
    first = events_resp.json()["items"][0]
    # Dec 19 10:33:10 IST (+05:30) -> 05:03:10Z; -120s -> 05:01:10Z
    assert first["original_timestamp"] == "Dec 19 10:33:10"
    assert first["normalized_timestamp_utc"] == "2026-12-19T05:03:10Z"
    assert first["corrected_timestamp_utc"] == "2026-12-19T05:01:10Z"
    assert first["resolution_status"] == "normalized"
    assert str(originals_dir) not in events_resp.text

    # 5. Original file bytes and SHA-256 fingerprint remain completely unchanged.
    stored_path = originals_dir / ev["stored_filename"]
    assert stored_path.read_bytes() == fw_bytes
    assert calculate_sha256(stored_path) == baseline_hash
    verify = client.post(f"/api/evidence/{ev_id}/verify")
    assert verify.status_code == 200
    assert verify.json()["status"] == "VERIFIED"


def test_apache_normalization_preserves_embedded_offset(isolated_norm_api) -> None:
    client, _ = isolated_norm_api
    ap_path = SAMPLE_LOGS_DIR / "scenario_2" / "apache_access.log"
    up = client.post(
        "/api/evidence/upload",
        files={"file": (ap_path.name, ap_path.read_bytes(), "text/plain")},
        data={"source_type": "apache_access"},
    )
    ev_id = up.json()["evidence_id"]
    assert client.post(f"/api/parsing/{ev_id}/parse").status_code == 200

    # Even if investigator configures America/New_York, Apache keeps +0530.
    assert (
        client.post(
            f"/api/normalization/{ev_id}/configure",
            json={"timezone": "America/New_York", "clock_offset_seconds": 0},
        ).status_code
        == 200
    )
    norm = client.post(f"/api/normalization/{ev_id}/normalize")
    assert norm.status_code == 200
    assert norm.json()["normalized_events_count"] == 7

    items = client.get(f"/api/normalization/{ev_id}/events").json()["items"]
    # Line 3: 19/Dec/2026:16:02:15 +0530 -> 2026-12-19T10:32:15Z
    line3 = next(i for i in items if i["source_line_number"] == 3)
    assert line3["timezone"] == "+0530"
    assert line3["normalized_timestamp_utc"] == "2026-12-19T10:32:15Z"
    assert line3["corrected_timestamp_utc"] == "2026-12-19T10:32:15Z"


def test_normalization_api_error_handling(isolated_norm_api) -> None:
    client, _ = isolated_norm_api
    assert client.post("/api/normalization/EV-MISSING/configure", json={}).status_code == 404
    assert client.post("/api/normalization/EV-MISSING/normalize").status_code == 404
    assert client.get("/api/normalization/EV-MISSING/status").status_code == 404
    assert client.get("/api/normalization/EV-MISSING/events").status_code == 404

    up = client.post(
        "/api/evidence/upload",
        files={"file": ("auth.log", b"Dec 19 10:00:00 h sshd[1]: test\n", "text/plain")},
        data={"source_type": "linux_syslog"},
    )
    ev_id = up.json()["evidence_id"]
    bad_tz = client.post(
        f"/api/normalization/{ev_id}/configure",
        json={"timezone": "Invalid/TZ"},
    )
    assert bad_tz.status_code == 400
    bad_offset = client.post(
        f"/api/normalization/{ev_id}/configure",
        json={"clock_offset_seconds": 999999},
    )
    assert bad_offset.status_code == 422
    bad_fold = client.post(
        f"/api/normalization/{ev_id}/configure",
        json={"dst_fold": 3},
    )
    assert bad_fold.status_code == 422
