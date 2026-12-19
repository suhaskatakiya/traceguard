"""Isolated tests for Phase 10 ReportLab PDF incident report generation and API."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import zlib

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

import app.api.reports as reports_api
import app.api.scenarios as scenarios_api
import app.main as main_module
from app.database import build_engine, get_db, init_db
from app.integrity.hashing import calculate_sha256
from app.models import EvidenceRecord, NormalizationGap, NormalizedEvent, ParsingGap
from app.reporting.report_service import (
    InvalidReportRequestError,
    generate_incident_report,
    resolve_report_pdf_for_download,
    validate_report_id,
)
from app.scenarios.registry import FIXTURES_DIR
from app.scenarios.scenario_service import prepare_and_run_scenario


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    """Decompress ReportLab ASCII85+FlateDecode PDF streams for reliable content assertions."""
    chunks: list[str] = [pdf_bytes.decode("latin-1", errors="ignore")]
    pos = 0
    while True:
        start = pdf_bytes.find(b"stream", pos)
        if start == -1:
            break
        start += 6
        if pdf_bytes[start : start + 2] == b"\r\n":
            start += 2
        elif pdf_bytes[start : start + 1] == b"\n":
            start += 1
        end = pdf_bytes.find(b"endstream", start)
        if end == -1:
            break
        raw_stream = pdf_bytes[start:end].rstrip(b"\r\n")
        decoded = raw_stream
        if b"~>" in decoded:
            try:
                decoded = base64.a85decode(decoded, adobe=True)
            except Exception:
                pass
        try:
            chunks.append(zlib.decompress(decoded).decode("latin-1", errors="ignore"))
        except zlib.error:
            pass
        pos = end + 9
    return "\n".join(chunks)


@pytest.fixture()
def isolated_reports_api(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_reports.db"
    originals_dir = tmp_path / "originals"
    reports_dir = tmp_path / "reports"
    originals_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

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

    async def patched_prepare(db, scenario_id):
        return await prepare_and_run_scenario(
            db,
            scenario_id,
            originals_dir=originals_dir,
            fixtures_root=FIXTURES_DIR,
        )

    def patched_generate(db, **kwargs):
        return generate_incident_report(db, reports_dir=reports_dir, **kwargs)

    def patched_resolve(db, report_id):
        return resolve_report_pdf_for_download(db, report_id, reports_dir=reports_dir)

    monkeypatch.setattr(main_module, "init_db", lambda: init_db(test_engine))
    monkeypatch.setattr(scenarios_api, "prepare_and_run_scenario", patched_prepare)
    monkeypatch.setattr(reports_api, "generate_incident_report", patched_generate)
    monkeypatch.setattr(reports_api, "resolve_report_pdf_for_download", patched_resolve)
    main_module.app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(main_module.app) as client:
            yield client, factory, originals_dir, reports_dir
    finally:
        main_module.app.dependency_overrides.clear()
        test_engine.dispose()


def test_empty_investigation_report_and_history(isolated_reports_api) -> None:
    client, _, originals_dir, reports_dir = isolated_reports_api

    assert client.get("/api/reports").json() == []

    resp = client.post(
        "/api/reports/generate",
        json={
            "title": "Empty Scope Check <test> & verify",
            "investigator_label": "Unit Test Runner",
            "investigator_notes": "No evidence loaded yet. Confirm XML chars <tag> & symbols render safely.",
        },
    )
    assert resp.status_code == 201
    meta = resp.json()
    assert meta["report_id"].startswith("RPT-")
    assert meta["evidence_count"] == 0
    assert meta["event_count"] == 0
    assert str(reports_dir) not in resp.text
    assert str(originals_dir) not in resp.text

    dl = client.get(f"/api/reports/{meta['report_id']}/download")
    assert dl.status_code == 200
    assert dl.headers["content-type"].startswith("application/pdf")
    pdf_bytes = dl.content
    assert pdf_bytes.startswith(b"%PDF-")
    assert hashlib.sha256(pdf_bytes).hexdigest().lower() == meta["pdf_sha256"]

    text = _extract_pdf_text(pdf_bytes)
    assert "TRACEGUARD" in text
    assert "NIST SP 800-86" in text
    assert "csrc.nist.gov/pubs/sp/800/86/final" in text
    assert "No investigator notes" not in text

    history = client.get("/api/reports").json()
    assert len(history) == 1
    assert history[0]["report_id"] == meta["report_id"]


def test_scenario_report_content_and_hash_preservation(isolated_reports_api) -> None:
    client, factory, originals_dir, reports_dir = isolated_reports_api
    run = client.post("/api/scenarios/scenario_1/prepare").json()

    resp = client.post(
        "/api/reports/generate",
        json={
            "scenario_run_id": run["run_id"],
            "include_unresolved": True,
            "investigator_label": "Analyst Demo",
            "investigator_notes": "Reviewed firewall +120s offset assumption.",
        },
    )
    assert resp.status_code == 201
    meta = resp.json()
    assert meta["evidence_count"] == 2
    assert meta["event_count"] == 11
    assert meta["parsing_gap_count"] == 1
    assert meta["normalization_gap_count"] == 0
    assert meta["correlation_count"] >= 3
    assert str(originals_dir) not in resp.text
    assert str(reports_dir) not in resp.text

    pdf_bytes = client.get(meta["download_url"]).content
    assert pdf_bytes.startswith(b"%PDF-")
    assert pdf_bytes.count(b"/Type /Page\n") >= 2 or pdf_bytes.count(b"/Type /Page") >= 2

    text = _extract_pdf_text(pdf_bytes)
    assert "rule-based investigative observations" in text.lower()
    assert "Reviewed firewall +120s offset assumption." in text
    assert "s1_linux_auth.log" in text
    assert "s1_firewall.log" in text

    # Original evidence files & SHA-256 baseline hashes must remain completely unchanged.
    with factory() as db:
        for eid in run["evidence_ids"]:
            rec = db.query(EvidenceRecord).filter_by(evidence_id=eid).one()
            assert calculate_sha256(originals_dir / rec.stored_filename) == rec.sha256_hash


def test_multipage_timeline_unresolved_and_gap_separation(isolated_reports_api) -> None:
    client, factory, _, _ = isolated_reports_api
    now = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc)
    long_filename = "very_long_synthetic_evidence_filename_for_wrapping_verification_0123456789.log"

    with factory() as db:
        db.add(
            EvidenceRecord(
                evidence_id="EV-MULTI-1",
                original_filename=long_filename,
                stored_filename="EV-MULTI-1.log",
                original_file_path="/isolated/EV-MULTI-1.log",
                file_size=4096,
                sha256_hash="f" * 64,
                source_type="linux_syslog",
                collection_timestamp_utc=now,
                file_extension=".log",
                integrity_status="MISMATCH",  # Must NOT be omitted!
            )
        )
        # Seed 65 resolved events to force clean multi-page table overflow with repeated headers.
        for idx in range(1, 66):
            ts = now + timedelta(seconds=idx * 10)
            db.add(
                NormalizedEvent(
                    event_id=f"EVT-MULTI-{idx:03d}",
                    evidence_id="EV-MULTI-1",
                    source_type="linux_syslog",
                    parser_name="linux_syslog_parser",
                    original_timestamp=f"Dec 19 10:{idx // 6:02d}:{(idx * 10) % 60:02d}",
                    timezone="UTC",
                    normalized_timestamp_utc=ts,
                    corrected_timestamp_utc=ts,
                    event_type="system_message",
                    severity="info",
                    source_ip="192.0.2.10",
                    message=f"Synthetic multi-page event #{idx} with <angle> & ampersand characters",
                    raw_record=f"raw line {idx}",
                    source_line_number=idx,
                )
            )
        # Seed 1 unresolved event + normalization gap + 1 parsing gap
        db.add(
            NormalizedEvent(
                event_id="EVT-MULTI-UNRES",
                evidence_id="EV-MULTI-1",
                source_type="linux_syslog",
                parser_name="linux_syslog_parser",
                original_timestamp="Nov  1 01:30:00",
                normalized_timestamp_utc=None,
                event_type="system_message",
                severity="info",
                message="ambiguous dst",
                raw_record="Nov  1 01:30:00 h app: ambiguous dst",
                source_line_number=66,
            )
        )
        db.add(
            NormalizationGap(
                evidence_id="EV-MULTI-1",
                event_id="EVT-MULTI-UNRES",
                source_line_number=66,
                original_timestamp="Nov  1 01:30:00",
                stage="timestamp_normalization",
                failure_code="ambiguous_dst_time",
                failure_reason="Ambiguous DST fall-back time.",
            )
        )
        db.add(
            ParsingGap(
                evidence_id="EV-MULTI-1",
                source_line_number=67,
                raw_record="CORRUPT <RAW> & LINE",
                failure_reason="Line does not match supported Linux Syslog format.",
                parser_name="linux_syslog_parser",
            )
        )
        db.commit()

    resp = client.post(
        "/api/reports/generate",
        json={"evidence_ids": ["EV-MULTI-1"], "include_unresolved": True},
    )
    assert resp.status_code == 201
    meta = resp.json()
    assert meta["evidence_count"] == 1
    assert meta["event_count"] == 65
    assert meta["unresolved_count"] == 1
    assert meta["parsing_gap_count"] == 1
    assert meta["normalization_gap_count"] == 1

    pdf_bytes = client.get(meta["download_url"]).content
    assert pdf_bytes.startswith(b"%PDF-")
    # Confirm multiple pages were generated (cover + TOC/summary + timeline pages).
    page_count = pdf_bytes.count(b"/Type /Page\n") + pdf_bytes.count(b"/Type /Page ")
    assert page_count >= 4

    text = _extract_pdf_text(pdf_bytes)
    assert "MISMATCH" in text
    assert "ambiguous_dst_time" in text
    assert "6.1 Parsing Gaps" in text
    assert "6.2 Normalization Gaps" in text


@pytest.mark.parametrize(
    "bad_id",
    [
        "../../etc/passwd",
        "..\\secret.pdf",
        "RPT-INVALID",
        "not-a-report",
    ],
)
def test_invalid_and_traversal_report_ids_rejected(isolated_reports_api, bad_id: str) -> None:
    client, _, _, _ = isolated_reports_api
    with pytest.raises(InvalidReportRequestError):
        validate_report_id(bad_id)

    assert client.get(f"/api/reports/{bad_id}").status_code in (400, 404)
    assert client.get(f"/api/reports/{bad_id}/download").status_code in (400, 404)


def test_missing_evidence_and_invalid_date_range(isolated_reports_api) -> None:
    client, _, _, _ = isolated_reports_api

    assert (
        client.post(
            "/api/reports/generate",
            json={"evidence_ids": ["EV-DOES-NOT-EXIST"]},
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/reports/generate",
            json={"scenario_run_id": "RUN-DOES-NOT-EXIST"},
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/reports/generate",
            json={
                "start_utc": "2026-12-19T12:00:00Z",
                "end_utc": "2026-12-19T10:00:00Z",
            },
        ).status_code
        == 400
    )
    assert client.get("/api/reports/RPT-20261219120000-DEADBEEF").status_code == 404
    assert client.get("/api/reports/RPT-20261219120000-DEADBEEF/download").status_code == 404
