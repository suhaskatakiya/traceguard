"""Isolated unit and API tests for TraceGuard's Phase 2 database foundation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

import app.api.system as system_api
import app.database as database_module
from app.database import build_engine, get_database_status, init_db
from app.main import app
from app.models import (
    CustodyAction,
    EvidenceRecord,
    NormalizedEvent,
    ParsingGap,
    SourceConfiguration,
    TriageMeasurement,
)
from app.schemas import EvidenceRecordResponse

EXPECTED_TABLES = [
    "custody_actions",
    "evidence_records",
    "generated_reports",
    "normalization_gaps",
    "normalized_events",
    "parsing_gaps",
    "scenario_runs",
    "source_configurations",
    "triage_measurements",
]

DUMMY_HASH_A = "a" * 64
DUMMY_HASH_B = "b" * 64


@pytest.fixture()
def temp_db(tmp_path: Path):
    """Provide an isolated temporary SQLite engine and session factory per test."""
    db_file = tmp_path / "test_traceguard.db"
    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(test_engine)
    session_factory = sessionmaker(
        bind=test_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
        class_=Session,
    )
    try:
        yield test_engine, session_factory, db_file
    finally:
        test_engine.dispose()


def _make_evidence(evidence_id: str = "EV-UNIT-001") -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=evidence_id,
        original_filename="unit_test.log",
        stored_filename=f"{evidence_id}.log",
        original_file_path=f"/internal/originals/{evidence_id}.log",
        file_size=128,
        sha256_hash=DUMMY_HASH_A,
        source_type="linux_syslog",
        collection_timestamp_utc=datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc),
        file_extension=".log",
        integrity_status="pending",
    )


def test_database_connection(temp_db) -> None:
    test_engine, _, _ = temp_db
    with test_engine.connect() as conn:
        assert conn.execute(text("SELECT 1")).scalar_one() == 1
        assert conn.execute(text("PRAGMA foreign_keys")).scalar_one() == 1


def test_automatic_table_creation_and_idempotency(temp_db) -> None:
    test_engine, session_factory, _ = temp_db
    tables = sorted(inspect(test_engine).get_table_names())
    assert tables == EXPECTED_TABLES

    with session_factory() as session:
        session.add(_make_evidence("EV-IDEM-001"))
        session.commit()

    # Calling init_db again must not delete or recreate existing records.
    init_db(test_engine)
    with session_factory() as session:
        record = session.query(EvidenceRecord).filter_by(evidence_id="EV-IDEM-001").one()
        assert record.original_filename == "unit_test.log"


def test_evidence_record_insert_retrieve_and_safe_schema(temp_db) -> None:
    _, session_factory, _ = temp_db
    with session_factory() as session:
        session.add(_make_evidence("EV-001"))
        session.commit()

    with session_factory() as session:
        fetched = session.query(EvidenceRecord).filter_by(evidence_id="EV-001").one()
        assert fetched.file_size == 128
        assert fetched.sha256_hash == DUMMY_HASH_A
        assert fetched.source_type == "linux_syslog"

        public_response = EvidenceRecordResponse.model_validate(fetched)
        dumped = public_response.model_dump()
        assert dumped["evidence_id"] == "EV-001"
        assert "original_file_path" not in dumped


def test_normalized_event_insert_and_relationship(temp_db) -> None:
    _, session_factory, _ = temp_db
    normalized_ts = datetime(2026, 1, 1, 10, 5, 0, tzinfo=timezone.utc)
    corrected_ts = normalized_ts + timedelta(seconds=-120)

    with session_factory() as session:
        evidence = _make_evidence("EV-002")
        event_record = NormalizedEvent(
            event_id="EVT-001",
            evidence_id=evidence.evidence_id,
            source_type="linux_syslog",
            original_timestamp="Jan  1 15:35:00",
            timezone="Asia/Kolkata",
            normalized_timestamp_utc=normalized_ts,
            clock_offset_seconds=-120,
            corrected_timestamp_utc=corrected_ts,
            event_type="auth_test",
            severity="info",
            source_ip="192.0.2.10",
            destination_ip="198.51.100.5",
            username="tester",
            message="Unit test event",
            raw_record="Jan  1 15:35:00 host app: Unit test event",
            source_line_number=1,
        )
        session.add(evidence)
        session.add(event_record)
        session.commit()

    with session_factory() as session:
        fetched_evidence = session.query(EvidenceRecord).filter_by(evidence_id="EV-002").one()
        assert len(fetched_evidence.normalized_events) == 1
        evt = fetched_evidence.normalized_events[0]
        assert evt.event_id == "EVT-001"
        assert evt.original_timestamp == "Jan  1 15:35:00"
        assert evt.clock_offset_seconds == -120
        assert evt.evidence.evidence_id == "EV-002"


def test_parsing_gap_insert_and_relationship(temp_db) -> None:
    _, session_factory, _ = temp_db
    with session_factory() as session:
        evidence = _make_evidence("EV-003")
        gap = ParsingGap(
            evidence_id=evidence.evidence_id,
            source_line_number=4,
            raw_record="<<<malformed line>>>",
            failure_reason="Regex pattern did not match",
            parser_name="linux_syslog_parser",
        )
        session.add(evidence)
        session.add(gap)
        session.commit()

    with session_factory() as session:
        fetched_evidence = session.query(EvidenceRecord).filter_by(evidence_id="EV-003").one()
        assert len(fetched_evidence.parsing_gaps) == 1
        stored_gap = fetched_evidence.parsing_gaps[0]
        assert stored_gap.source_line_number == 4
        assert stored_gap.raw_record == "<<<malformed line>>>"
        assert stored_gap.parser_name == "linux_syslog_parser"


def test_source_configuration_insert_and_unique_name(temp_db) -> None:
    _, session_factory, _ = temp_db
    with session_factory() as session:
        cfg = SourceConfiguration(
            source_name="fw-edge-01",
            source_type="firewall",
            timezone="UTC",
            clock_offset_seconds=300,
            description="Unit test explicit offset configuration",
        )
        session.add(cfg)
        session.commit()

    with session_factory() as session:
        fetched = session.query(SourceConfiguration).filter_by(source_name="fw-edge-01").one()
        assert fetched.clock_offset_seconds == 300
        assert fetched.timezone == "UTC"

        session.add(
            SourceConfiguration(
                source_name="fw-edge-01",
                source_type="firewall",
                timezone="UTC",
                clock_offset_seconds=0,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_custody_action_relationship_and_fk_enforcement(temp_db) -> None:
    _, session_factory, _ = temp_db
    with session_factory() as session:
        evidence = _make_evidence("EV-004")
        action = CustodyAction(
            evidence_id=evidence.evidence_id,
            action_type="test_record",
            performed_by="unit_test_suite",
            description="Recorded unit test custody action",
            previous_hash=None,
            current_hash=DUMMY_HASH_A,
        )
        action_two = CustodyAction(
            evidence_id=evidence.evidence_id,
            action_type="test_verify",
            performed_by="unit_test_suite",
            description="Verified unit test custody record",
            previous_hash=DUMMY_HASH_A,
            current_hash=DUMMY_HASH_B,
        )
        session.add(evidence)
        session.add_all([action, action_two])
        session.commit()

    with session_factory() as session:
        fetched_evidence = session.query(EvidenceRecord).filter_by(evidence_id="EV-004").one()
        assert len(fetched_evidence.custody_actions) == 2
        assert fetched_evidence.custody_actions[1].previous_hash == DUMMY_HASH_A

        # Foreign-key enforcement rejects orphan custody actions.
        session.add(
            CustodyAction(
                evidence_id="EV-MISSING",
                action_type="orphan_test",
                performed_by="unit_test_suite",
                description="Should fail FK check",
                previous_hash=None,
                current_hash=DUMMY_HASH_A,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_triage_measurement_table_ready(temp_db) -> None:
    _, session_factory, _ = temp_db
    with session_factory() as session:
        assert session.query(TriageMeasurement).count() == 0


def test_database_status_endpoint_and_no_path_leak(temp_db, monkeypatch) -> None:
    import app.main as main_module

    test_engine, _, db_file = temp_db
    monkeypatch.setattr(main_module, "init_db", lambda: init_db(test_engine))
    monkeypatch.setattr(
        system_api,
        "get_database_status",
        lambda: get_database_status(test_engine),
    )

    with TestClient(app) as client:
        response = client.get("/api/system/database-status")

    assert response.status_code == 200
    payload = response.json()
    assert payload["connection_status"] == "connected"
    assert payload["engine"] == "sqlite"
    assert payload["initialized"] is True
    assert payload["tables"] == EXPECTED_TABLES
    assert payload["expected_tables"] == EXPECTED_TABLES
    assert str(db_file) not in str(payload)
    assert "traceguard.db" not in str(payload)


def test_database_status_helper_handles_connection_error(monkeypatch) -> None:
    broken_engine = build_engine("sqlite:///")

    def raise_error():
        from sqlalchemy.exc import OperationalError

        raise OperationalError("SELECT 1", {}, Exception("simulated failure"))

    monkeypatch.setattr(broken_engine, "connect", raise_error)
    status = database_module.get_database_status(broken_engine)
    broken_engine.dispose()

    assert status["connection_status"] == "error"
    assert status["initialized"] is False
    assert status["tables"] == []
