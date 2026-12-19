"""Phase 11 end-to-end integration, security hardening, and storage reliability tests.

All tests operate strictly on isolated temporary SQLite databases and temporary
storage directories so real development data and evidence are never touched.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import sessionmaker

import app.api.evidence as evidence_api
import app.api.parsing as parsing_api
import app.api.reports as reports_api
import app.api.scenarios as scenarios_api
import app.ingestion.collector as collector_mod
import app.ingestion.parser_service as parser_service_mod
import app.integrity.verification as verification_mod
import app.main as main_module
import app.reporting.report_service as report_service_mod
import app.scenarios.scenario_service as scenario_service_mod
from app.database import build_engine, get_db, init_db
from app.integrity.hashing import calculate_sha256
from app.models import EvidenceRecord, NormalizationGap, NormalizedEvent, ParsingGap


def _patch_dirs(monkeypatch, originals_dir: Path, reports_dir: Path) -> None:
    """Redirect all storage roots to isolated temporary directories."""
    monkeypatch.setattr(collector_mod, "ORIGINALS_DIR", originals_dir)
    monkeypatch.setattr(parser_service_mod, "ORIGINALS_DIR", originals_dir)
    monkeypatch.setattr(verification_mod, "ORIGINALS_DIR", originals_dir)
    monkeypatch.setattr(scenario_service_mod, "ORIGINALS_DIR", originals_dir)
    monkeypatch.setattr(report_service_mod, "REPORTS_DIR", reports_dir)

    # Also patch default argument bindings used in route/service wrappers
    orig_collect = collector_mod.collect_evidence_upload
    orig_verify = verification_mod.verify_evidence_integrity
    orig_parse = parser_service_mod.parse_evidence_record
    orig_prepare = scenario_service_mod.prepare_and_run_scenario
    orig_generate = report_service_mod.generate_incident_report
    orig_resolve_dl = report_service_mod.resolve_report_pdf_for_download

    async def _collect_wrapped(*args, **kwargs):
        kwargs.setdefault("originals_dir", originals_dir)
        return await orig_collect(*args, **kwargs)

    def _verify_wrapped(*args, **kwargs):
        kwargs.setdefault("originals_dir", originals_dir)
        return orig_verify(*args, **kwargs)

    def _parse_wrapped(*args, **kwargs):
        kwargs.setdefault("originals_dir", originals_dir)
        return orig_parse(*args, **kwargs)

    async def _prepare_wrapped(*args, **kwargs):
        kwargs.setdefault("originals_dir", originals_dir)
        return await orig_prepare(*args, **kwargs)

    def _generate_wrapped(*args, **kwargs):
        kwargs.setdefault("reports_dir", reports_dir)
        return orig_generate(*args, **kwargs)

    def _resolve_dl_wrapped(*args, **kwargs):
        kwargs.setdefault("reports_dir", reports_dir)
        return orig_resolve_dl(*args, **kwargs)

    monkeypatch.setattr(evidence_api, "collect_evidence_upload", _collect_wrapped)
    monkeypatch.setattr(evidence_api, "verify_evidence_integrity", _verify_wrapped)
    monkeypatch.setattr(parsing_api, "parse_evidence_record", _parse_wrapped)
    monkeypatch.setattr(scenario_service_mod, "collect_evidence_upload", _collect_wrapped)
    monkeypatch.setattr(scenario_service_mod, "verify_evidence_integrity", _verify_wrapped)
    monkeypatch.setattr(scenario_service_mod, "parse_evidence_record", _parse_wrapped)
    monkeypatch.setattr(scenarios_api, "prepare_and_run_scenario", _prepare_wrapped)
    monkeypatch.setattr(reports_api, "generate_incident_report", _generate_wrapped)
    monkeypatch.setattr(reports_api, "resolve_report_pdf_for_download", _resolve_dl_wrapped)


@pytest.fixture()
def e2e_env(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "e2e_traceguard.db"
    originals_dir = tmp_path / "originals"
    reports_dir = tmp_path / "reports"
    originals_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    TestingSession = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    monkeypatch.setattr(main_module, "init_db", lambda: init_db(engine))
    _patch_dirs(monkeypatch, originals_dir, reports_dir)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    main_module.app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(main_module.app) as client:
            yield client, TestingSession, originals_dir, reports_dir, db_file
    finally:
        main_module.app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def _snapshot_evidence_hashes(SessionCls) -> dict[str, tuple[str, str]]:
    with SessionCls() as db:
        rows = db.query(EvidenceRecord).all()
        return {r.evidence_id: (r.sha256_hash, r.original_file_path) for r in rows}


def _assert_no_path_leak(text: str, originals_dir: Path, reports_dir: Path) -> None:
    assert str(originals_dir) not in text
    assert str(reports_dir) not in text
    assert originals_dir.as_posix() not in text
    assert reports_dir.as_posix() not in text


@pytest.mark.parametrize(
    "scenario_id,expected_source_type,triage_task_id,triage_answers",
    [
        (
            "scenario_1",
            "linux_syslog",
            "task_scenario_1",
            {
                "primary_source_ip": "192.168.1.50",
                "accepted_login_after_failures": "yes",
                "accepted_login_user": "ops_demo",
                "firewall_block_precedes_ssh": "yes",
            },
        ),
        (
            "scenario_2",
            "apache_access",
            "task_scenario_2",
            {
                "primary_source_ip": "203.0.113.45",
                "http_401_count": "3",
                "suspicious_request_path": "/admin/export",
                "firewall_allow_and_block": "yes",
            },
        ),
        (
            "scenario_3",
            "firewall",
            "task_scenario_3",
            {
                "primary_source_ip": "192.0.2.88",
                "blocked_dropped_count": "3",
                "allowed_connection_observed": "yes",
                "cross_source_types": "apache and linux",
            },
        ),
    ],
)
def test_full_end_to_end_scenario_workflow(
    e2e_env,
    scenario_id: str,
    expected_source_type: str,
    triage_task_id: str,
    triage_answers: dict[str, str],
):
    """Exercise complete lifecycle for Scenarios 1, 2, and 3 independently."""
    client, SessionCls, originals_dir, reports_dir, _ = e2e_env

    # 1. Prepare scenario through full real workflow (collect -> parse -> configure -> normalize -> verify)
    prep_res = client.post(f"/api/scenarios/{scenario_id}/prepare")
    assert prep_res.status_code == 201, prep_res.text
    run_data = prep_res.json()
    run_id = run_data["run_id"]
    evidence_ids = run_data["evidence_ids"]
    assert len(evidence_ids) >= 2
    assert run_data["status"] == "PASS"

    # Snapshot baseline hashes and verify every original file matches on disk.
    baseline = _snapshot_evidence_hashes(SessionCls)
    for eid in evidence_ids:
        stored_hash, file_path = baseline[eid]
        assert calculate_sha256(Path(file_path)) == stored_hash

        # Explicit verify API call
        v_res = client.post(f"/api/evidence/{eid}/verify")
        assert v_res.status_code == 200
        assert v_res.json()["status"] == "VERIFIED"
        assert v_res.json()["expected_sha256"] == stored_hash

        # Re-parsing and re-normalizing must be repeat-safe
        reparse = client.post(f"/api/parsing/{eid}/parse")
        assert reparse.status_code == 200
        assert reparse.json()["reprocessed"] is True
        renorm = client.post(f"/api/normalization/{eid}/normalize")
        assert renorm.status_code == 200

    # 2. Timeline ordering check (strictly non-decreasing ordering_timestamp_utc)
    tl_res = client.get("/api/timeline", params={"source_type": expected_source_type, "page_size": 200})
    assert tl_res.status_code == 200
    tl_items = tl_res.json()["items"]
    assert len(tl_items) > 0
    timestamps = [item["ordering_timestamp_utc"] for item in tl_items]
    assert timestamps == sorted(timestamps)
    _assert_no_path_leak(tl_res.text, originals_dir, reports_dir)

    # 3. Cross-source correlation check
    corr_res = client.get("/api/correlation", params={"time_window_seconds": 300})
    assert corr_res.status_code == 200
    assert corr_res.json()["total"] >= 1
    assert "not proof of an attack" in corr_res.json()["note"].lower()

    # 4. Scenario ground-truth validation endpoint
    val_res = client.get(f"/api/scenarios/runs/{run_id}/results")
    assert val_res.status_code == 200
    assert val_res.json()["validation_status"] == "PASS"
    assert val_res.json()["unexpected_parsing_gaps_count"] == 0

    # 5. Gap analytics (scoped to run)
    gap_res = client.get("/api/analytics/gaps/summary", params={"scenario_run_id": run_id})
    assert gap_res.status_code == 200
    gap_data = gap_res.json()
    assert gap_data["total_evidence_files"] == len(evidence_ids)
    assert gap_data["total_parsed_events"] > 0

    # 6. Triage evaluation (explicitly tagged is_test_data=True so real metrics stay clean)
    triage_res = client.post(
        "/api/analytics/triage/measurements",
        json={
            "task_id": triage_task_id,
            "scenario_id": scenario_id,
            "measurement_mode": "assisted",
            "investigator_label": "e2e-test-runner",
            "scenario_run_id": run_id,
            "started_at_utc": "2026-12-19T09:00:00Z",
            "completed_at_utc": "2026-12-19T09:02:30Z",
            "answers": triage_answers,
            "is_test_data": True,
            "notes": "Automated E2E verification measurement (synthetic test data).",
        },
    )
    assert triage_res.status_code == 201, triage_res.text
    assert triage_res.json()["investigation_accuracy"] == 100.0
    assert triage_res.json()["is_test_data"] is True

    # Default comparison excludes test data
    comp_default = client.get(f"/api/analytics/triage/comparison/{triage_task_id}")
    assert comp_default.status_code == 200
    assert comp_default.json()["assisted_sample_size"] == 0

    # 7. Generate and download PDF report, verify PDF SHA-256 & zero path leaks
    rpt_res = client.post(
        "/api/reports/generate",
        json={
            "title": f"E2E Verification Report — {scenario_id}",
            "scenario_run_id": run_id,
            "investigator_label": "e2e-test-runner",
            "investigator_notes": f"End-to-end check for {scenario_id}.",
        },
    )
    assert rpt_res.status_code == 201, rpt_res.text
    rpt = rpt_res.json()
    _assert_no_path_leak(rpt_res.text, originals_dir, reports_dir)

    dl_res = client.get(f"/api/reports/{rpt['report_id']}/download")
    assert dl_res.status_code == 200
    assert "application/pdf" in dl_res.headers.get("content-type", "")
    pdf_bytes = dl_res.content
    assert pdf_bytes.startswith(b"%PDF-")
    assert hashlib.sha256(pdf_bytes).hexdigest().lower() == rpt["pdf_sha256"]

    # 8. Confirm original evidence hashes remain 100% unchanged after full pipeline + PDF generation
    after_hashes = _snapshot_evidence_hashes(SessionCls)
    assert after_hashes == baseline
    for eid in evidence_ids:
        stored_hash, file_path = after_hashes[eid]
        assert calculate_sha256(Path(file_path)) == stored_hash


def test_security_headers_cors_and_malformed_query_inputs(e2e_env):
    client, _, originals_dir, reports_dir, _ = e2e_env

    # Security headers present on API endpoints
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.headers.get("x-content-type-options") == "nosniff"
    assert h.headers.get("x-frame-options") == "DENY"
    assert h.headers.get("referrer-policy") == "no-referrer"
    assert "no-store" in h.headers.get("cache-control", "")

    # CORS preflight allows GET/POST for localhost dev origin and rejects DELETE
    preflight = client.options(
        "/api/evidence",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers.get("access-control-allow-origin") == "http://localhost:5173"
    allowed_methods = preflight.headers.get("access-control-allow-methods", "")
    assert "DELETE" not in allowed_methods

    # SQL injection & wildcard strings handled strictly as parameterized literal filters
    sqli = "' OR 1=1; -- %_"
    for path in (
        f"/api/evidence?search={sqli}",
        f"/api/timeline?search={sqli}",
        f"/api/analytics/gaps/details?search={sqli}",
    ):
        res = client.get(path)
        assert res.status_code == 200
        assert res.json()["items"] == []
        _assert_no_path_leak(res.text, originals_dir, reports_dir)

    # Pagination and correlation window bounds strictly enforced
    assert client.get("/api/evidence?page=0").status_code == 422
    assert client.get("/api/evidence?page_size=500").status_code == 422
    assert client.get("/api/timeline?page_size=500").status_code == 422
    assert client.get("/api/correlation?time_window_seconds=5").status_code == 422
    assert client.get("/api/correlation?time_window_seconds=9999").status_code == 422

    # Oversized evidence_ids list in report generation rejected
    too_many = [f"EV-{i}" for i in range(501)]
    assert client.post("/api/reports/generate", json={"evidence_ids": too_many}).status_code == 422


def test_reparse_clears_stale_normalization_gaps_and_report_deduplicates_ids(e2e_env):
    """Regression tests for Phase 11 defects #1 (stale NormalizationGap) and #2 (duplicate IDs)."""
    client, SessionCls, _, _, _ = e2e_env

    # Upload a yearless syslog file without configuring reference_year/timezone
    raw_log = (
        "Dec 19 10:30:12 server01 sshd[1234]: Failed password for admin from 192.168.1.50 port 52100 ssh2\n"
    ).encode("utf-8")
    up = client.post(
        "/api/evidence/upload",
        files={"file": ("auth_reparse.log", raw_log, "text/plain")},
        data={"source_type": "linux_syslog"},
    )
    assert up.status_code == 201
    eid = up.json()["evidence_id"]

    # Parse -> Normalize (creates 1 NormalizationGap due to missing year/timezone)
    assert client.post(f"/api/parsing/{eid}/parse").status_code == 200
    norm_res = client.post(f"/api/normalization/{eid}/normalize")
    assert norm_res.status_code == 200
    assert norm_res.json()["unresolved_events_count"] == 1

    with SessionCls() as db:
        assert db.query(NormalizationGap).filter_by(evidence_id=eid).count() == 1

    # Re-parse: stale NormalizationGap rows must be cleared cleanly inside the transaction!
    reparse_res = client.post(f"/api/parsing/{eid}/parse")
    assert reparse_res.status_code == 200
    assert reparse_res.json()["reprocessed"] is True
    with SessionCls() as db:
        assert db.query(NormalizationGap).filter_by(evidence_id=eid).count() == 0

    # Configure and normalize cleanly -> 1 resolved event
    cfg = client.post(
        f"/api/normalization/{eid}/configure",
        json={"timezone": "UTC", "reference_year": 2026, "clock_offset_seconds": 0},
    )
    assert cfg.status_code == 200
    norm_ok = client.post(f"/api/normalization/{eid}/normalize")
    assert norm_ok.status_code == 200
    assert norm_ok.json()["normalized_events_count"] == 1

    # Duplicate evidence_ids in report generation must NOT double-count events
    rpt = client.post(
        "/api/reports/generate",
        json={"evidence_ids": [eid, eid, eid]},
    )
    assert rpt.status_code == 201
    assert rpt.json()["evidence_count"] == 1
    assert rpt.json()["event_count"] == 1


def test_duplicate_uploads_tamper_verification_and_db_persistence(e2e_env):
    """Verify no-overwrite, tamper mismatch preservation, and restart persistence."""
    client, SessionCls, originals_dir, _, db_file = e2e_env

    payload = b"Dec 19 10:30:12 fw BLOCK SRC=192.0.2.1 DST=10.0.0.1 PROTO=TCP DPT=22\n"
    r1 = client.post(
        "/api/evidence/upload",
        files={"file": ("firewall.log", payload, "text/plain")},
        data={"source_type": "firewall"},
    )
    r2 = client.post(
        "/api/evidence/upload",
        files={"file": ("firewall.log", payload, "text/plain")},
        data={"source_type": "firewall"},
    )
    assert r1.status_code == 201 and r2.status_code == 201
    id1, id2 = r1.json()["evidence_id"], r2.json()["evidence_id"]
    assert id1 != id2
    assert r1.json()["sha256_hash"] == r2.json()["sha256_hash"]

    # Tamper copy 1 on disk and verify twice -> MISMATCH each time, baseline unchanged
    with SessionCls() as db:
        rec1 = db.query(EvidenceRecord).filter_by(evidence_id=id1).first()
        baseline_hash = rec1.sha256_hash
        target_path = Path(rec1.original_file_path)

    target_path.write_bytes(payload + b"# tampered\n")
    for _ in range(2):
        vres = client.post(f"/api/evidence/{id1}/verify")
        assert vres.status_code == 200
        body = vres.json()
        assert body["status"] == "MISMATCH"
        assert body["expected_sha256"] == baseline_hash
        assert body["calculated_sha256"] != baseline_hash

    # Copy 2 stays completely unaffected
    v2 = client.post(f"/api/evidence/{id2}/verify")
    assert v2.status_code == 200
    assert v2.json()["status"] == "VERIFIED"

    # Re-open a fresh SQLAlchemy engine on the same DB file to verify persistence
    engine2 = build_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        init_db(engine2)
        Session2 = sessionmaker(bind=engine2)
        with Session2() as db2:
            persisted = db2.query(EvidenceRecord).all()
            assert len(persisted) == 2
            p1 = db2.query(EvidenceRecord).filter_by(evidence_id=id1).first()
            assert p1.sha256_hash == baseline_hash
            assert p1.integrity_status == "MISMATCH"
    finally:
        engine2.dispose()
