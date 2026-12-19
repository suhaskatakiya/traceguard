"""Isolated end-to-end API tests for Phase 6 unified timeline routes."""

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
from app.integrity.verification import verify_evidence_integrity


@pytest.fixture()
def coordinated_api(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_timeline_api.db"
    originals_dir = tmp_path / "originals"
    originals_dir.mkdir(parents=True, exist_ok=True)

    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(test_engine)
    factory = sessionmaker(
        bind=test_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
        class_=Session,
    )

    def override_get_db():
        db = factory()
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
        return verify_evidence_integrity(db=db, evidence_id=evidence_id, originals_dir=originals_dir)

    def patched_parse(db, evidence_id):
        return parse_evidence_record(db=db, evidence_id=evidence_id, originals_dir=originals_dir)

    monkeypatch.setattr(main_module, "init_db", lambda: init_db(test_engine))
    monkeypatch.setattr(evidence_api, "collect_evidence_upload", patched_collect)
    monkeypatch.setattr(evidence_api, "verify_evidence_integrity", patched_verify)
    monkeypatch.setattr(parsing_api, "parse_evidence_record", patched_parse)
    main_module.app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(main_module.app) as client:
            # Ingest, parse, configure, and normalize all 3 coordinated files.
            ids = {}
            specs = [
                (
                    "scenario_1/coordinated_linux_auth.log",
                    "linux_syslog",
                    {"timezone": "Asia/Kolkata", "reference_year": 2026, "clock_offset_seconds": 0},
                ),
                (
                    "scenario_2/coordinated_apache_access.log",
                    "apache_access",
                    {"clock_offset_seconds": 0},
                ),
                (
                    "scenario_3/coordinated_firewall.log",
                    "firewall",
                    {"timezone": "Asia/Kolkata", "reference_year": 2026, "clock_offset_seconds": 120},
                ),
            ]
            for rel, st, cfg in specs:
                path = SAMPLE_LOGS_DIR / rel
                up = client.post(
                    "/api/evidence/upload",
                    files={"file": (path.name, path.read_bytes(), "text/plain")},
                    data={"source_type": st},
                )
                assert up.status_code == 201
                eid = up.json()["evidence_id"]
                assert client.post(f"/api/parsing/{eid}/parse").status_code == 200
                assert client.post(f"/api/normalization/{eid}/configure", json=cfg).status_code == 200
                assert client.post(f"/api/normalization/{eid}/normalize").status_code == 200
                ids[st] = eid

            yield client, ids, originals_dir
    finally:
        main_module.app.dependency_overrides.clear()
        test_engine.dispose()


def test_timeline_api_ordering_filters_and_summary(coordinated_api) -> None:
    client, ids, originals_dir = coordinated_api

    tl = client.get("/api/timeline", params={"page": 1, "page_size": 50})
    assert tl.status_code == 200
    data = tl.json()
    assert data["total"] == 17  # 7 syslog + 6 apache + 4 firewall
    assert str(originals_dir) not in tl.text

    # Firewall BLOCK corrected from 10:29:50Z -> 10:27:50Z must appear FIRST!
    first = data["items"][0]
    assert first["source_type"] == "firewall"
    assert first["event_type"] == "firewall_block"
    assert first["ordering_timestamp_utc"] == "2026-12-19T10:27:50Z"

    # Filtered by IP 192.168.1.50
    ip_tl = client.get("/api/timeline", params={"ip": "192.168.1.50"})
    assert ip_tl.status_code == 200
    assert ip_tl.json()["total"] == 12

    # Filtered by evidence_id
    ev_tl = client.get("/api/timeline", params={"evidence_id": ids["linux_syslog"]})
    assert ev_tl.status_code == 200
    assert ev_tl.json()["total"] == 7

    # Invalid start/end range -> HTTP 400
    bad_range = client.get(
        "/api/timeline",
        params={"start_utc": "2026-12-19T12:00:00Z", "end_utc": "2026-12-19T10:00:00Z"},
    )
    assert bad_range.status_code == 400

    # Summary counts
    summary = client.get("/api/timeline/summary")
    assert summary.status_code == 200
    s = summary.json()
    assert s["total_evidence_files"] == 3
    assert s["total_parsed_events"] == 17
    assert s["total_normalized_events"] == 17
    assert s["total_unresolved_events"] == 0
    assert s["failed_ssh_login_events"] == 2
    assert s["http_401_events"] == 2
    assert s["http_403_events"] == 1
    assert s["firewall_block_drop_events"] == 2

    # Unresolved endpoint returns empty list
    unres = client.get("/api/timeline/unresolved")
    assert unres.status_code == 200
    assert unres.json()["total"] == 0
