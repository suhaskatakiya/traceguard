"""Isolated unit tests for the deterministic cross-source correlation engine."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from app.correlation.correlation_engine import (
    InvalidCorrelationParameterError,
    compute_correlations,
    get_correlation_detail,
)
from app.database import build_engine, init_db
from app.models import EvidenceRecord, NormalizedEvent


@pytest.fixture()
def corr_db(tmp_path: Path):
    db_file = tmp_path / "test_corr.db"
    test_engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(test_engine)
    factory = sessionmaker(
        bind=test_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
        class_=Session,
    )
    try:
        with factory() as db:
            yield db
    finally:
        test_engine.dispose()


def _seed_correlation_data(db: Session) -> None:
    now = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc)
    for eid, st in (
        ("EV-1", "linux_syslog"),
        ("EV-2", "apache_access"),
        ("EV-3", "firewall"),
    ):
        db.add(
            EvidenceRecord(
                evidence_id=eid,
                original_filename=f"{eid}.log",
                stored_filename=f"{eid}.log",
                original_file_path=f"/internal/{eid}.log",
                file_size=50,
                sha256_hash="a" * 64,
                source_type=st,
                collection_timestamp_utc=now,
                file_extension=".log",
                integrity_status="VERIFIED",
            )
        )

    db.add_all(
        [
            # Firewall BLOCK at 10:27:50Z
            NormalizedEvent(
                event_id="EVT-FW-1",
                evidence_id="EV-3",
                source_type="firewall",
                original_timestamp="Dec 19 15:59:50",
                normalized_timestamp_utc=datetime(2026, 12, 19, 10, 29, 50, tzinfo=timezone.utc),
                corrected_timestamp_utc=datetime(2026, 12, 19, 10, 27, 50, tzinfo=timezone.utc),
                clock_offset_seconds=120,
                event_type="firewall_block",
                severity="warning",
                source_ip="192.168.1.50",
                message="BLOCK TCP 22",
                raw_record="fw block",
                source_line_number=1,
            ),
            # Two SSH failures + one accepted login within 70 seconds
            NormalizedEvent(
                event_id="EVT-SYS-1",
                evidence_id="EV-1",
                source_type="linux_syslog",
                original_timestamp="Dec 19 15:58:00",
                normalized_timestamp_utc=datetime(2026, 12, 19, 10, 28, 0, tzinfo=timezone.utc),
                event_type="ssh_failed_login",
                severity="warning",
                source_ip="192.168.1.50",
                username="admin",
                message="fail 1",
                raw_record="fail 1",
                source_line_number=1,
            ),
            NormalizedEvent(
                event_id="EVT-SYS-2",
                evidence_id="EV-1",
                source_type="linux_syslog",
                original_timestamp="Dec 19 15:58:15",
                normalized_timestamp_utc=datetime(2026, 12, 19, 10, 28, 15, tzinfo=timezone.utc),
                event_type="ssh_failed_login",
                severity="warning",
                source_ip="192.168.1.50",
                username="admin",
                message="fail 2",
                raw_record="fail 2",
                source_line_number=2,
            ),
            NormalizedEvent(
                event_id="EVT-SYS-3",
                evidence_id="EV-1",
                source_type="linux_syslog",
                original_timestamp="Dec 19 15:59:10",
                normalized_timestamp_utc=datetime(2026, 12, 19, 10, 29, 10, tzinfo=timezone.utc),
                event_type="ssh_accepted_login",
                severity="info",
                source_ip="192.168.1.50",
                username="ops_demo",
                message="accept",
                raw_record="accept",
                source_line_number=3,
            ),
            # Apache event FAR outside a 60s window (at 10:40:00Z, 650s later!)
            NormalizedEvent(
                event_id="EVT-AP-LATE",
                evidence_id="EV-2",
                source_type="apache_access",
                original_timestamp="19/Dec/2026:16:10:00 +0530",
                normalized_timestamp_utc=datetime(2026, 12, 19, 10, 40, 0, tzinfo=timezone.utc),
                event_type="http_request",
                severity="info",
                source_ip="192.168.1.50",
                message="GET /late",
                raw_record="late",
                source_line_number=1,
            ),
            # Unresolved event with same IP -> must NOT appear in time-based correlation!
            NormalizedEvent(
                event_id="EVT-UNRES",
                evidence_id="EV-2",
                source_type="apache_access",
                original_timestamp="BAD",
                normalized_timestamp_utc=None,
                corrected_timestamp_utc=None,
                event_type="http_auth_failure",
                severity="warning",
                source_ip="192.168.1.50",
                message="unresolved",
                raw_record="unresolved",
                source_line_number=2,
            ),
        ]
    )
    db.commit()


def test_shared_ip_proximity_sequences_and_determinism(corr_db: Session) -> None:
    _seed_correlation_data(corr_db)

    r1, _ = compute_correlations(corr_db, time_window_seconds=300)
    r2, _ = compute_correlations(corr_db, time_window_seconds=300)
    assert r1 == r2  # Strictly deterministic

    rules = {item["rule_name"] for item in r1}
    assert rules == {"shared_source_ip", "shared_ip_time_proximity", "event_sequence_observation"}

    # Shared IP groups all 3 evidence files
    shared = next(i for i in r1 if i["rule_name"] == "shared_source_ip")
    assert shared["related_evidence_ids"] == ["EV-1", "EV-2", "EV-3"]
    assert shared["match_strength"] == "high"

    # With a 300s window, EVT-AP-LATE (650s later) and EVT-UNRES MUST be excluded from proximity!
    prox = next(i for i in r1 if i["rule_name"] == "shared_ip_time_proximity")
    assert "EVT-AP-LATE" not in prox["related_event_ids"]
    assert "EVT-UNRES" not in prox["related_event_ids"]
    assert set(prox["related_event_ids"]) == {"EVT-FW-1", "EVT-SYS-1", "EVT-SYS-2", "EVT-SYS-3"}

    # SSH fail->accept sequence exists and does not claim compromise
    seq_ssh = next(i for i in r1 if "ssh failures" in i["title"].lower())
    assert seq_ssh["related_event_ids"] == ["EVT-SYS-1", "EVT-SYS-2", "EVT-SYS-3"]
    assert "does not prove" in seq_ssh["explanation"].lower()
    assert "not proof of an attack" in seq_ssh["disclaimer"].lower()

    # Detail lookup returns traceable events
    detail = get_correlation_detail(corr_db, shared["correlation_id"], time_window_seconds=300)
    assert detail is not None
    assert len(detail["events"]) == shared["event_count"]
    assert "original_file_path" not in str(detail)


def test_invalid_time_window_rejected(corr_db: Session) -> None:
    with pytest.raises(InvalidCorrelationParameterError):
        compute_correlations(corr_db, time_window_seconds=5)
    with pytest.raises(InvalidCorrelationParameterError):
        compute_correlations(corr_db, time_window_seconds=9999)
    with pytest.raises(InvalidCorrelationParameterError):
        compute_correlations(corr_db, rule_name="invented_rule")
