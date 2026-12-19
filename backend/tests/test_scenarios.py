"""Isolated tests for Phase 7 synthetic incident scenarios, execution, and validation."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

import app.api.scenarios as scenarios_api
import app.main as main_module
from app.database import build_engine, get_db, init_db
from app.integrity.hashing import calculate_sha256
from app.models import EvidenceRecord, ScenarioRun
from app.scenarios.registry import FIXTURES_DIR, get_scenario, list_scenarios
from app.scenarios.scenario_service import (
    ScenarioFixtureError,
    get_scenario_run_results,
    prepare_and_run_scenario,
)


@pytest.fixture()
def isolated_scenarios_api(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_scenarios.db"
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

    def patched_results(db, run_id):
        return get_scenario_run_results(db, run_id, originals_dir=originals_dir)

    monkeypatch.setattr(main_module, "init_db", lambda: init_db(test_engine))
    monkeypatch.setattr(scenarios_api, "prepare_and_run_scenario", patched_prepare)
    monkeypatch.setattr(scenarios_api, "get_scenario_run_results", patched_results)
    main_module.app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(main_module.app) as client:
            yield client, factory, originals_dir
    finally:
        main_module.app.dependency_overrides.clear()
        test_engine.dispose()


def test_registry_definitions_and_fixtures_exist() -> None:
    scenarios = list_scenarios()
    assert [s.scenario_id for s in scenarios] == ["scenario_1", "scenario_2", "scenario_3"]

    for scenario in scenarios:
        assert len(scenario.objectives) >= 2
        assert len(scenario.evidence_files) >= 2
        assert len(scenario.expected_events) >= 5
        assert len(scenario.expected_correlations) >= 2
        for ef in scenario.evidence_files:
            fixture_path = FIXTURES_DIR / scenario.scenario_id / ef.filename
            assert fixture_path.exists() and fixture_path.is_file()
            assert fixture_path.stat().st_size > 0


def test_catalogue_and_detail_endpoints_no_path_leak(isolated_scenarios_api) -> None:
    client, _, originals_dir = isolated_scenarios_api

    cat = client.get("/api/scenarios")
    assert cat.status_code == 200
    items = cat.json()
    assert len(items) == 3
    assert [i["scenario_id"] for i in items] == ["scenario_1", "scenario_2", "scenario_3"]
    assert str(FIXTURES_DIR) not in cat.text
    assert str(originals_dir) not in cat.text

    detail = client.get("/api/scenarios/scenario_1")
    assert detail.status_code == 200
    d = detail.json()
    assert d["scenario_id"] == "scenario_1"
    assert d["expected_parsing_gaps_count"] == 1
    assert "not confirmed attacks" in d["disclaimer"].lower()
    assert str(FIXTURES_DIR) not in detail.text

    assert client.get("/api/scenarios/scenario_99").status_code == 404
    assert client.post("/api/scenarios/scenario_99/prepare").status_code == 404
    assert client.get("/api/scenarios/runs/RUN-MISSING").status_code == 404
    assert client.get("/api/scenarios/runs/RUN-MISSING/results").status_code == 404


@pytest.mark.parametrize("scenario_id", ["scenario_1", "scenario_2", "scenario_3"])
def test_prepare_and_validate_each_scenario_pass(isolated_scenarios_api, scenario_id: str) -> None:
    client, factory, originals_dir = isolated_scenarios_api
    scenario_def = get_scenario(scenario_id)

    prep = client.post(f"/api/scenarios/{scenario_id}/prepare")
    assert prep.status_code == 201
    run = prep.json()
    assert run["scenario_id"] == scenario_id
    assert run["run_id"].startswith("RUN-")
    assert run["status"] == "PASS"
    assert len(run["evidence_ids"]) == len(scenario_def.evidence_files)
    assert str(originals_dir) not in prep.text

    results_resp = client.get(f"/api/scenarios/runs/{run['run_id']}/results")
    assert results_resp.status_code == 200
    res = results_resp.json()
    assert res["validation_status"] == "PASS"
    assert len(res["expected_events_missing"]) == 0
    assert len(res["expected_correlations_missing"]) == 0
    assert res["actual_parsing_gaps_count"] == scenario_def.expected_parsing_gaps_count
    assert res["unexpected_parsing_gaps_count"] == 0
    assert res["unresolved_timestamps_count"] == 0
    assert all(chk["passed"] for chk in res["timestamp_checks"])
    assert all(chk["verified"] for chk in res["integrity_checks"])
    assert "not confirmed attacks" in res["disclaimer"].lower()
    assert str(originals_dir) not in results_resp.text

    # Confirm original files exist byte-for-byte identical to fixtures and hashes match DB.
    with factory() as db:
        for ev_id, spec in zip(run["evidence_ids"], scenario_def.evidence_files):
            rec = db.query(EvidenceRecord).filter_by(evidence_id=ev_id).one()
            assert rec.source_type == spec.source_type
            stored_path = originals_dir / rec.stored_filename
            fixture_path = FIXTURES_DIR / scenario_id / spec.filename
            assert stored_path.read_bytes() == fixture_path.read_bytes()
            assert calculate_sha256(stored_path) == rec.sha256_hash


def test_repeated_execution_isolated_and_no_overwrites(isolated_scenarios_api) -> None:
    client, _, _ = isolated_scenarios_api

    run1 = client.post("/api/scenarios/scenario_1/prepare").json()
    run2 = client.post("/api/scenarios/scenario_1/prepare").json()

    assert run1["run_id"] != run2["run_id"]
    assert set(run1["evidence_ids"]).isdisjoint(set(run2["evidence_ids"]))
    assert run1["status"] == "PASS"
    assert run2["status"] == "PASS"

    runs = client.get("/api/scenarios/runs", params={"scenario_id": "scenario_1"}).json()
    assert len(runs) == 2

    # Both runs independently validate PASS without cross-run correlation interference.
    for run in (run1, run2):
        res = client.get(f"/api/scenarios/runs/{run['run_id']}/results").json()
        assert res["validation_status"] == "PASS"


def test_tampered_evidence_flags_needs_review(isolated_scenarios_api) -> None:
    client, factory, originals_dir = isolated_scenarios_api
    run = client.post("/api/scenarios/scenario_2/prepare").json()
    ev_id = run["evidence_ids"][0]

    with factory() as db:
        rec = db.query(EvidenceRecord).filter_by(evidence_id=ev_id).one()
        stored_path = originals_dir / rec.stored_filename
        # Tamper with isolated temp copy only.
        stored_path.write_bytes(stored_path.read_bytes() + b"TAMPERED\n")

    with factory() as db:
        from app.integrity.verification import verify_evidence_integrity

        v = verify_evidence_integrity(db, ev_id, originals_dir=originals_dir)
        assert v["status"] == "MISMATCH"

    res = client.get(f"/api/scenarios/runs/{run['run_id']}/results").json()
    assert res["validation_status"] == "NEEDS REVIEW"
    assert any(not c["verified"] for c in res["integrity_checks"])


def test_missing_fixture_raises_and_leaves_no_false_pass(tmp_path: Path) -> None:
    db_file = tmp_path / "test_missing_fixture.db"
    originals_dir = tmp_path / "originals"
    empty_fixtures = tmp_path / "empty_fixtures"
    originals_dir.mkdir()
    empty_fixtures.mkdir()

    eng = build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(eng)
    factory = sessionmaker(bind=eng, class_=Session)
    try:
        with factory() as db:
            import asyncio

            with pytest.raises(ScenarioFixtureError):
                asyncio.run(
                    prepare_and_run_scenario(
                        db,
                        "scenario_1",
                        originals_dir=originals_dir,
                        fixtures_root=empty_fixtures,
                    )
                )
            assert db.query(ScenarioRun).count() == 0
    finally:
        eng.dispose()
