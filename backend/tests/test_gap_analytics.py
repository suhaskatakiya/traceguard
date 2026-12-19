"""Isolated tests for Phase 8 parsing-gap and normalization-gap analytics."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

import app.api.scenarios as scenarios_api
import app.main as main_module
from app.database import build_engine, get_db, init_db
from app.models import EvidenceRecord, NormalizationGap, NormalizedEvent, ParsingGap
from app.scenarios.registry import FIXTURES_DIR
from app.scenarios.scenario_service import prepare_and_run_scenario


@pytest.fixture()
def isolated_gap_api(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_gaps.db"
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

    async def patched_prepare(db, scenario_id):
        return await prepare_and_run_scenario(
            db,
            scenario_id,
            originals_dir=originals_dir,
            fixtures_root=FIXTURES_DIR,
        )

    monkeypatch.setattr(main_module, "init_db", lambda: init_db(test_engine))
    monkeypatch.setattr(scenarios_api, "prepare_and_run_scenario", patched_prepare)
    main_module.app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(main_module.app) as client:
            yield client, factory, originals_dir
    finally:
        main_module.app.dependency_overrides.clear()
        test_engine.dispose()


def test_empty_dataset_zero_denominator_safe(isolated_gap_api) -> None:
    client, _, _ = isolated_gap_api
    s = client.get("/api/analytics/gaps/summary")
    assert s.status_code == 200
    data = s.json()
    assert data["total_evidence_files"] == 0
    assert data["total_attempted_records"] == 0
    assert data["parsing_success_percentage"] is None
    assert data["gap_percentage"] is None
    assert data["normalization_success_percentage"] is None
    assert data["highest_gap_evidence"] == []


def test_gap_analytics_across_all_three_scenarios(isolated_gap_api) -> None:
    client, _, originals_dir = isolated_gap_api

    run1 = client.post("/api/scenarios/scenario_1/prepare").json()
    run2 = client.post("/api/scenarios/scenario_2/prepare").json()
    run3 = client.post("/api/scenarios/scenario_3/prepare").json()

    # Totals across all 3 scenarios:
    # s1: 8+3=11 parsed, 1 parsing gap
    # s2: 8+3=11 parsed, 1 parsing gap
    # s3: 5+3+2=10 parsed, 1 parsing gap
    # Total: 32 parsed, 3 parsing gaps, 35 attempted, 0 normalization gaps
    summary = client.get("/api/analytics/gaps/summary").json()
    assert summary["total_evidence_files"] == 7
    assert summary["total_parsed_events"] == 32
    assert summary["total_parsing_gaps"] == 3
    assert summary["total_normalization_gaps"] == 0
    assert summary["total_attempted_records"] == 35
    assert summary["parsing_success_percentage"] == round((32 / 35) * 100, 2)
    assert summary["gap_percentage"] == round((3 / 35) * 100, 2)
    assert summary["normalization_success_percentage"] == 100.0
    assert len(summary["highest_gap_evidence"]) == 3
    assert str(originals_dir) not in str(summary)

    # Filter strictly by scenario_run_id
    r1_summary = client.get(
        "/api/analytics/gaps/summary",
        params={"scenario_run_id": run1["run_id"]},
    ).json()
    assert r1_summary["total_parsed_events"] == 11
    assert r1_summary["total_parsing_gaps"] == 1

    # Filter by scenario_id
    s2_summary = client.get(
        "/api/analytics/gaps/summary",
        params={"scenario_id": "scenario_2"},
    ).json()
    assert s2_summary["total_parsed_events"] == 11
    assert s2_summary["total_parsing_gaps"] == 1

    # Grouping by source type & parser
    by_src = client.get("/api/analytics/gaps/by-source").json()
    src_names = {i["source_type"] for i in by_src["by_source_type"]}
    assert src_names == {"apache_access", "firewall", "linux_syslog"}
    parser_names = {i["parser_name"] for i in by_src["by_parser"]}
    assert parser_names == {"apache_access_parser", "firewall_log_parser", "linux_syslog_parser"}

    # By category
    by_cat = client.get("/api/analytics/gaps/by-category").json()
    assert by_cat["parsing_gap_categories"][0]["category"] == "MALFORMED_RECORD"
    assert by_cat["parsing_gap_categories"][0]["count"] == 3
    assert by_cat["normalization_gap_categories"] == []

    # Details search & pagination
    det = client.get("/api/analytics/gaps/details", params={"search": "SCENARIO 3", "gap_type": "parsing"})
    assert det.status_code == 200
    assert det.json()["total"] == 1
    assert det.json()["items"][0]["source_line_number"] == 6
    assert str(originals_dir) not in det.text

    # Scenario 3 filter via run_id
    assert (
        client.get("/api/analytics/gaps/details", params={"scenario_run_id": run3["run_id"]}).json()["total"]
        == 1
    )
    assert run2["scenario_id"] == "scenario_2"


def test_parsing_and_normalization_gaps_kept_separate(isolated_gap_api) -> None:
    client, factory, _ = isolated_gap_api
    now = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc)

    with factory() as db:
        db.add(
            EvidenceRecord(
                evidence_id="EV-SEP",
                original_filename="sep.log",
                stored_filename="EV-SEP.log",
                original_file_path="/isolated/EV-SEP.log",
                file_size=50,
                sha256_hash="d" * 64,
                source_type="linux_syslog",
                collection_timestamp_utc=now,
                file_extension=".log",
                integrity_status="VERIFIED",
            )
        )
        db.add(
            NormalizedEvent(
                event_id="EVT-SEP-1",
                evidence_id="EV-SEP",
                source_type="linux_syslog",
                parser_name="linux_syslog_parser",
                original_timestamp="Nov  1 01:30:00",
                normalized_timestamp_utc=None,
                event_type="system_message",
                severity="info",
                message="ambiguous dst",
                raw_record="Nov  1 01:30:00 h app: ambiguous dst",
                source_line_number=1,
            )
        )
        db.add(
            ParsingGap(
                evidence_id="EV-SEP",
                source_line_number=2,
                raw_record="bad line",
                failure_reason="Invalid UTF-8 byte sequence.",
                parser_name="linux_syslog_parser",
            )
        )
        db.add(
            NormalizationGap(
                evidence_id="EV-SEP",
                event_id="EVT-SEP-1",
                source_line_number=1,
                original_timestamp="Nov  1 01:30:00",
                stage="timestamp_normalization",
                failure_code="ambiguous_dst_time",
                failure_reason="Ambiguous DST fall-back time.",
            )
        )
        db.commit()

    summary = client.get("/api/analytics/gaps/summary", params={"evidence_id": "EV-SEP"}).json()
    assert summary["total_parsed_events"] == 1
    assert summary["total_parsing_gaps"] == 1
    assert summary["total_normalization_gaps"] == 1
    assert summary["parsing_success_percentage"] == 50.0  # 1 / (1 + 1), NOT penalized by norm gap!
    assert summary["normalization_success_percentage"] == 0.0

    cats = client.get("/api/analytics/gaps/by-category", params={"evidence_id": "EV-SEP"}).json()
    assert cats["parsing_gap_categories"][0]["category"] == "INVALID_ENCODING"
    assert cats["normalization_gap_categories"][0]["category"] == "AMBIGUOUS_TIMESTAMP"

    norm_det = client.get(
        "/api/analytics/gaps/details",
        params={"evidence_id": "EV-SEP", "gap_type": "normalization"},
    ).json()
    assert norm_det["total"] == 1
    assert norm_det["items"][0]["category"] == "AMBIGUOUS_TIMESTAMP"
