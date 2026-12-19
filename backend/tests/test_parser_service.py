"""Isolated integration tests for parser registry, parsing service, and parsing API."""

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
from app.models import CustodyAction, EvidenceRecord, NormalizedEvent, ParsingGap
from app.parsers.registry import UnsupportedSourceTypeError, get_parser_for_source_type


@pytest.fixture()
def isolated_parsing_env(tmp_path: Path, monkeypatch):
    """Provide an isolated SQLite DB, temp originals dir, and wired TestClient."""
    db_file = tmp_path / "test_parsing.db"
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
            yield client, session_factory, originals_dir
    finally:
        main_module.app.dependency_overrides.clear()
        test_engine.dispose()


def test_registry_refuses_generic_and_unknown_source_types() -> None:
    with pytest.raises(UnsupportedSourceTypeError):
        get_parser_for_source_type("generic")
    with pytest.raises(UnsupportedSourceTypeError):
        get_parser_for_source_type("unknown_vendor")


@pytest.mark.parametrize(
    ("rel_path", "source_type", "expected_parser", "expected_events", "expected_gaps", "gap_line"),
    [
        ("scenario_1/linux_auth.log", "linux_syslog", "linux_syslog_parser", 8, 1, 8),
        ("scenario_2/apache_access.log", "apache_access", "apache_access_parser", 7, 1, 7),
        ("scenario_3/firewall.log", "firewall", "firewall_log_parser", 6, 1, 6),
    ],
)
def test_parse_all_three_sample_scenarios_end_to_end(
    isolated_parsing_env,
    rel_path: str,
    source_type: str,
    expected_parser: str,
    expected_events: int,
    expected_gaps: int,
    gap_line: int,
) -> None:
    client, session_factory, originals_dir = isolated_parsing_env
    sample_path = SAMPLE_LOGS_DIR / rel_path
    original_bytes = sample_path.read_bytes()

    upload = client.post(
        "/api/evidence/upload",
        files={"file": (sample_path.name, original_bytes, "text/plain")},
        data={"source_type": source_type},
    )
    assert upload.status_code == 201
    ev = upload.json()
    evidence_id = ev["evidence_id"]
    baseline_hash = ev["sha256_hash"]
    stored_path = originals_dir / ev["stored_filename"]

    # First parse
    parse_resp = client.post(f"/api/parsing/{evidence_id}/parse")
    assert parse_resp.status_code == 200
    summary = parse_resp.json()
    assert summary["evidence_id"] == evidence_id
    assert summary["parser_name"] == expected_parser
    assert summary["status"] == "COMPLETED_WITH_GAPS"
    assert summary["parsed_events_count"] == expected_events
    assert summary["parsing_gaps_count"] == expected_gaps
    assert summary["reprocessed"] is False
    if source_type == "apache_access":
        assert summary["repeated_paths"] == {"/login": 3}

    # Retrieve parsed events & confirm no path leakage and Phase 5 timestamps remain unset.
    events_resp = client.get(f"/api/parsing/{evidence_id}/events")
    assert events_resp.status_code == 200
    events_payload = events_resp.json()
    assert events_payload["total"] == expected_events
    assert str(originals_dir) not in str(events_payload)
    for item in events_payload["items"]:
        assert item["evidence_id"] == evidence_id
        assert item["normalized_timestamp_utc"] is None
        assert item["corrected_timestamp_utc"] is None
        assert item["raw_record"]

    # Retrieve parsing gaps & verify line number
    gaps_resp = client.get(f"/api/parsing/{evidence_id}/gaps")
    assert gaps_resp.status_code == 200
    gaps_payload = gaps_resp.json()
    assert gaps_payload["total"] == expected_gaps
    assert gaps_payload["items"][0]["source_line_number"] == gap_line
    assert gaps_payload["items"][0]["parser_name"] == expected_parser
    assert str(originals_dir) not in str(gaps_payload)

    # Repeat parsing must NOT create duplicate events or gaps
    reparse_resp = client.post(f"/api/parsing/{evidence_id}/parse")
    assert reparse_resp.status_code == 200
    assert reparse_resp.json()["reprocessed"] is True

    with session_factory() as db:
        assert db.query(NormalizedEvent).filter_by(evidence_id=evidence_id).count() == expected_events
        assert db.query(ParsingGap).filter_by(evidence_id=evidence_id).count() == expected_gaps
        record = db.query(EvidenceRecord).filter_by(evidence_id=evidence_id).one()
        assert record.sha256_hash == baseline_hash
        # Parsing must not add custody mutations.
        custody_types = [
            row.action_type
            for row in db.query(CustodyAction).filter_by(evidence_id=evidence_id).all()
        ]
        assert custody_types == ["EVIDENCE_COLLECTED"]

    # Original file remains byte-for-byte unchanged and verifies cleanly.
    assert stored_path.read_bytes() == original_bytes
    assert calculate_sha256(stored_path) == baseline_hash
    verify_resp = client.post(f"/api/evidence/{evidence_id}/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["status"] == "VERIFIED"


def test_generic_source_type_and_missing_file_errors(isolated_parsing_env) -> None:
    client, _, originals_dir = isolated_parsing_env

    # Upload generic file -> parsing must refuse with HTTP 400 (no guessing).
    gen = client.post(
        "/api/evidence/upload",
        files={"file": ("notes.txt", b"some arbitrary text\n", "text/plain")},
        data={"source_type": "generic"},
    )
    assert gen.status_code == 201
    gen_id = gen.json()["evidence_id"]
    parse_gen = client.post(f"/api/parsing/{gen_id}/parse")
    assert parse_gen.status_code == 400
    assert "does not guess" in parse_gen.json()["detail"].lower()

    # Upload valid syslog then delete file -> HTTP 404 without leaking path.
    sys_up = client.post(
        "/api/evidence/upload",
        files={
            "file": (
                "auth.log",
                b"Dec 19 10:30:12 server01 sshd[123]: Failed password for admin from 192.0.2.1 port 22 ssh2\n",
                "text/plain",
            )
        },
        data={"source_type": "linux_syslog"},
    )
    sys_id = sys_up.json()["evidence_id"]
    (originals_dir / sys_up.json()["stored_filename"]).unlink()
    missing_resp = client.post(f"/api/parsing/{sys_id}/parse")
    assert missing_resp.status_code == 404
    assert str(originals_dir) not in missing_resp.text

    # Non-existent evidence ID -> 404 on all parsing endpoints.
    assert client.post("/api/parsing/EV-MISSING/parse").status_code == 404
    assert client.get("/api/parsing/EV-MISSING/events").status_code == 404
    assert client.get("/api/parsing/EV-MISSING/gaps").status_code == 404


def test_utf8_bom_and_invalid_utf8_bytes_handled_safely(isolated_parsing_env) -> None:
    client, _, originals_dir = isolated_parsing_env
    raw_bytes = (
        b"\xef\xbb\xbf"
        b"Dec 19 10:30:12 server01 sshd[123]: Accepted publickey for alice from 198.51.100.5 port 50000 ssh2\n"
        b"Dec 19 10:30:13 server01 sshd[123]: \xff\xfe invalid utf8\n"
    )
    upload = client.post(
        "/api/evidence/upload",
        files={"file": ("bom_auth.log", raw_bytes, "text/plain")},
        data={"source_type": "linux_syslog"},
    )
    assert upload.status_code == 201
    ev = upload.json()
    ev_id = ev["evidence_id"]

    parse_resp = client.post(f"/api/parsing/{ev_id}/parse")
    assert parse_resp.status_code == 200
    summary = parse_resp.json()
    assert summary["parsed_events_count"] == 1
    assert summary["parsing_gaps_count"] == 1
    assert summary["encoding_used"] == "utf-8 (with decode gaps)"

    gaps = client.get(f"/api/parsing/{ev_id}/gaps").json()
    assert gaps["items"][0]["source_line_number"] == 2
    assert "utf-8" in gaps["items"][0]["failure_reason"].lower()

    # Original file bytes (including BOM and invalid UTF-8 bytes) remain intact.
    assert (originals_dir / ev["stored_filename"]).read_bytes() == raw_bytes
