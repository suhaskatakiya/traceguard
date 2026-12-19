"""Isolated tests for Phase 8 triage-time evaluation tasks, scoring, and comparisons."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

import app.api.scenarios as scenarios_api
import app.main as main_module
from app.database import build_engine, get_db, init_db
from app.scenarios.registry import FIXTURES_DIR
from app.scenarios.scenario_service import prepare_and_run_scenario


@pytest.fixture()
def isolated_triage_api(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_triage.db"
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
            yield client
    finally:
        main_module.app.dependency_overrides.clear()
        test_engine.dispose()


def test_task_catalogue_and_empty_comparisons(isolated_triage_api) -> None:
    client = isolated_triage_api

    tasks = client.get("/api/analytics/triage/tasks")
    assert tasks.status_code == 200
    assert [t["task_id"] for t in tasks.json()] == [
        "task_scenario_1",
        "task_scenario_2",
        "task_scenario_3",
    ]

    comps = client.get("/api/analytics/triage/comparison").json()
    assert len(comps) == 3
    assert all(c["comparison_status"] == "NO_MEASUREMENTS" for c in comps)
    assert all(c["time_saved_seconds"] is None for c in comps)

    assert client.get("/api/analytics/triage/comparison/task_unknown").status_code == 404


def test_manual_assisted_scoring_comparison_and_test_data_separation(isolated_triage_api) -> None:
    client = isolated_triage_api
    run1 = client.post("/api/scenarios/scenario_1/prepare").json()

    # Record assisted TEST measurement first -> missing manual baseline!
    assisted_resp = client.post(
        "/api/analytics/triage/measurements",
        json={
            "task_id": "task_scenario_1",
            "scenario_id": "scenario_1",
            "measurement_mode": "assisted",
            "scenario_run_id": run1["run_id"],
            "investigator_label": "test_runner",
            "started_at_utc": "2026-12-19T10:00:00Z",
            "completed_at_utc": "2026-12-19T10:02:00Z",  # 120s
            "answers": {
                "primary_source_ip": "192.168.1.50",
                "accepted_login_after_failures": "yes",
                "accepted_login_user": "ops_demo",
                "firewall_block_precedes_ssh": "yes",
            },
            "is_test_data": True,
        },
    )
    assert assisted_resp.status_code == 201
    a = assisted_resp.json()
    assert a["elapsed_seconds"] == 120.0
    assert a["correct_answers"] == 4
    assert a["investigation_accuracy"] == 100.0
    assert a["is_test_data"] is True

    # Real comparison (exclude test data) remains honestly NO_MEASUREMENTS!
    real_cmp = client.get("/api/analytics/triage/comparison/task_scenario_1").json()
    assert real_cmp["comparison_status"] == "NO_MEASUREMENTS"

    # Including test data shows MISSING_MANUAL_BASELINE.
    inc_cmp = client.get(
        "/api/analytics/triage/comparison/task_scenario_1",
        params={"include_test_data": True},
    ).json()
    assert inc_cmp["comparison_status"] == "MISSING_MANUAL_BASELINE"
    assert inc_cmp["time_saved_seconds"] is None

    # Record manual TEST measurement (300s, 2 correct, 1 incorrect, 1 missed).
    manual_resp = client.post(
        "/api/analytics/triage/measurements",
        json={
            "task_id": "task_scenario_1",
            "scenario_id": "scenario_1",
            "measurement_mode": "manual",
            "investigator_label": "test_runner",
            "started_at_utc": "2026-12-19T09:50:00Z",
            "completed_at_utc": "2026-12-19T09:55:00Z",  # 300s
            "answers": {
                "primary_source_ip": "192.168.1.50",
                "accepted_login_after_failures": "yes",
                "accepted_login_user": "wrong_user",
            },
            "is_test_data": True,
        },
    )
    assert manual_resp.status_code == 201
    m = manual_resp.json()
    assert m["elapsed_seconds"] == 300.0
    assert m["correct_answers"] == 2
    assert m["incorrect_answers"] == 1
    assert m["missed_observations"] == 1
    assert m["investigation_accuracy"] == 50.0

    cmp_done = client.get(
        "/api/analytics/triage/comparison/task_scenario_1",
        params={"include_test_data": True},
    ).json()
    assert cmp_done["comparison_status"] == "COMPLETE"
    assert cmp_done["manual_avg_seconds"] == 300.0
    assert cmp_done["assisted_avg_seconds"] == 120.0
    assert cmp_done["time_saved_seconds"] == 180.0
    assert cmp_done["time_saved_percentage"] == 60.0
    assert cmp_done["manual_avg_accuracy"] == 50.0
    assert cmp_done["assisted_avg_accuracy"] == 100.0
    assert "small sample" in cmp_done["note"].lower()
    assert "synthetic test-data" in cmp_done["note"].lower()

    # Negative time savings MUST be preserved honestly (scenario_2).
    run2 = client.post("/api/scenarios/scenario_2/prepare").json()
    client.post(
        "/api/analytics/triage/measurements",
        json={
            "task_id": "task_scenario_2",
            "scenario_id": "scenario_2",
            "measurement_mode": "manual",
            "started_at_utc": "2026-12-19T10:00:00Z",
            "completed_at_utc": "2026-12-19T10:01:00Z",  # 60s
            "answers": {"primary_source_ip": "203.0.113.45"},
            "is_test_data": True,
        },
    )
    client.post(
        "/api/analytics/triage/measurements",
        json={
            "task_id": "task_scenario_2",
            "scenario_id": "scenario_2",
            "measurement_mode": "assisted",
            "scenario_run_id": run2["run_id"],
            "started_at_utc": "2026-12-19T10:00:00Z",
            "completed_at_utc": "2026-12-19T10:01:30Z",  # 90s (slower!)
            "answers": {"primary_source_ip": "203.0.113.45"},
            "is_test_data": True,
        },
    )
    neg_cmp = client.get(
        "/api/analytics/triage/comparison/task_scenario_2",
        params={"include_test_data": True},
    ).json()
    assert neg_cmp["time_saved_seconds"] == -30.0
    assert neg_cmp["time_saved_percentage"] == -50.0


def test_triage_measurement_validation_errors(isolated_triage_api) -> None:
    client = isolated_triage_api

    # Unknown task_id
    assert (
        client.post(
            "/api/analytics/triage/measurements",
            json={
                "task_id": "task_invalid",
                "scenario_id": "scenario_1",
                "measurement_mode": "manual",
                "started_at_utc": "2026-12-19T10:00:00Z",
                "completed_at_utc": "2026-12-19T10:01:00Z",
            },
        ).status_code
        == 404
    )

    # Zero duration rejected
    assert (
        client.post(
            "/api/analytics/triage/measurements",
            json={
                "task_id": "task_scenario_1",
                "scenario_id": "scenario_1",
                "measurement_mode": "manual",
                "started_at_utc": "2026-12-19T10:00:00Z",
                "completed_at_utc": "2026-12-19T10:00:00Z",
            },
        ).status_code
        == 400
    )

    # Reversed start/end rejected
    assert (
        client.post(
            "/api/analytics/triage/measurements",
            json={
                "task_id": "task_scenario_1",
                "scenario_id": "scenario_1",
                "measurement_mode": "manual",
                "started_at_utc": "2026-12-19T10:05:00Z",
                "completed_at_utc": "2026-12-19T10:00:00Z",
            },
        ).status_code
        == 400
    )

    # Mismatched scenario_id rejected
    assert (
        client.post(
            "/api/analytics/triage/measurements",
            json={
                "task_id": "task_scenario_1",
                "scenario_id": "scenario_2",
                "measurement_mode": "manual",
                "started_at_utc": "2026-12-19T10:00:00Z",
                "completed_at_utc": "2026-12-19T10:01:00Z",
            },
        ).status_code
        == 400
    )

    # Assisted measurement without valid scenario_run_id rejected
    assert (
        client.post(
            "/api/analytics/triage/measurements",
            json={
                "task_id": "task_scenario_1",
                "scenario_id": "scenario_1",
                "measurement_mode": "assisted",
                "started_at_utc": "2026-12-19T10:00:00Z",
                "completed_at_utc": "2026-12-19T10:01:00Z",
            },
        ).status_code
        == 400
    )
