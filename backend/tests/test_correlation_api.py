"""Isolated end-to-end API tests for Phase 6 cross-source correlation routes."""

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
def correlation_api(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_corr_api.db"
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
            ids = []
            for rel, st, cfg in (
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
            ):
                path = SAMPLE_LOGS_DIR / rel
                up = client.post(
                    "/api/evidence/upload",
                    files={"file": (path.name, path.read_bytes(), "text/plain")},
                    data={"source_type": st},
                )
                eid = up.json()["evidence_id"]
                client.post(f"/api/parsing/{eid}/parse")
                client.post(f"/api/normalization/{eid}/configure", json=cfg)
                client.post(f"/api/normalization/{eid}/normalize")
                ids.append(eid)

            yield client, ids, originals_dir
    finally:
        main_module.app.dependency_overrides.clear()
        test_engine.dispose()


def test_correlation_api_list_detail_filters_and_validation(correlation_api) -> None:
    client, ids, originals_dir = correlation_api

    resp = client.get("/api/correlation", params={"time_window_seconds": 300, "ip": "192.168.1.50"})
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["total"] >= 4
    assert str(originals_dir) not in resp.text

    rule_names = {item["rule_name"] for item in payload["items"]}
    assert rule_names == {
        "shared_source_ip",
        "shared_ip_time_proximity",
        "event_sequence_observation",
    }

    # Detail endpoint retrieves traceable underlying events across all 3 evidence records.
    shared = next(i for i in payload["items"] if i["rule_name"] == "shared_source_ip")
    detail = client.get(f"/api/correlation/{shared['correlation_id']}")
    assert detail.status_code == 200
    assert set(detail.json()["related_evidence_ids"]) == set(ids)
    assert len(detail.json()["events"]) == shared["event_count"]

    # Invalid window and rule filters return 422 / 400.
    assert client.get("/api/correlation", params={"time_window_seconds": 10}).status_code == 422
    assert client.get("/api/correlation", params={"time_window_seconds": 5000}).status_code == 422
    assert client.get("/api/correlation", params={"rule_name": "bad_rule"}).status_code == 400
    assert client.get("/api/correlation/CORR-DOESNOTEXIST").status_code == 404

    # All original evidence hashes remain VERIFIED after timeline & correlation queries.
    for eid in ids:
        ver = client.post(f"/api/evidence/{eid}/verify")
        assert ver.status_code == 200
        assert ver.json()["status"] == "VERIFIED"
