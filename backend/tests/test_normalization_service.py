"""Isolated service-layer tests for timestamp normalization and evidence isolation."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from app.database import build_engine, init_db
from app.models import EvidenceRecord, NormalizationGap, NormalizedEvent
from app.normalization.service import (
    InvalidNormalizationConfigError,
    configure_evidence_normalization,
    get_normalization_status,
    normalize_evidence_events,
)
from app.normalization.timestamp_normalizer import format_utc_iso_z


@pytest.fixture()
def service_db(tmp_path: Path):
    db_file = tmp_path / "test_norm_service.db"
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


def _seed_evidence_and_event(
    db: Session,
    *,
    evidence_id: str,
    source_type: str,
    original_timestamp: str,
    extracted_tz: str | None = None,
    metadata: dict | None = None,
) -> None:
    db.add(
        EvidenceRecord(
            evidence_id=evidence_id,
            original_filename=f"{evidence_id}.log",
            stored_filename=f"{evidence_id}.log",
            original_file_path=f"/isolated/{evidence_id}.log",
            file_size=64,
            sha256_hash="a" * 64,
            source_type=source_type,
            collection_timestamp_utc=datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc),
            file_extension=".log",
            integrity_status="COLLECTED",
        )
    )
    db.add(
        NormalizedEvent(
            event_id=f"EVT-{evidence_id}-L000001",
            evidence_id=evidence_id,
            source_type=source_type,
            parser_name=f"{source_type}_parser",
            original_timestamp=original_timestamp,
            timezone=extracted_tz,
            event_type="test_event",
            severity="info",
            message="test",
            raw_record="raw test record",
            metadata_json=json.dumps(metadata) if metadata else None,
            source_line_number=1,
        )
    )
    db.commit()


def test_per_evidence_config_isolation_and_preservation(service_db: Session) -> None:
    _seed_evidence_and_event(
        service_db,
        evidence_id="EV-SYS-1",
        source_type="linux_syslog",
        original_timestamp="Dec 19 16:00:00",
        metadata={"syslog_format": "RFC3164"},
    )
    _seed_evidence_and_event(
        service_db,
        evidence_id="EV-SYS-2",
        source_type="linux_syslog",
        original_timestamp="Dec 19 16:00:00",
        metadata={"syslog_format": "RFC3164"},
    )

    configure_evidence_normalization(
        service_db,
        "EV-SYS-1",
        timezone_name="Asia/Kolkata",
        reference_year=2026,
        clock_offset_seconds=120,
    )

    r1 = normalize_evidence_events(service_db, "EV-SYS-1")
    r2 = normalize_evidence_events(service_db, "EV-SYS-2")

    assert r1["status"] == "COMPLETED"
    assert r1["normalized_events_count"] == 1
    assert r1["clock_skew_applied_count"] == 1

    # EV-SYS-2 must NOT inherit EV-SYS-1's configuration!
    assert r2["status"] == "COMPLETED_WITH_GAPS"
    assert r2["unresolved_events_count"] == 1

    evt1 = service_db.query(NormalizedEvent).filter_by(evidence_id="EV-SYS-1").one()
    assert evt1.original_timestamp == "Dec 19 16:00:00"
    assert format_utc_iso_z(evt1.normalized_timestamp_utc) == "2026-12-19T10:30:00Z"
    assert format_utc_iso_z(evt1.corrected_timestamp_utc) == "2026-12-19T10:28:00Z"
    meta = json.loads(evt1.metadata_json or "{}")
    # Original parser metadata preserved alongside normalization metadata.
    assert meta["syslog_format"] == "RFC3164"
    assert meta["normalization"]["skew_source"] == "investigator_supplied"

    # Re-running normalization must be repeat-safe (no duplicate gaps).
    normalize_evidence_events(service_db, "EV-SYS-2")
    assert service_db.query(NormalizationGap).filter_by(evidence_id="EV-SYS-2").count() == 1

    status2 = get_normalization_status(service_db, "EV-SYS-2")
    assert status2["normalization_status"] == "COMPLETED_WITH_GAPS"
    assert status2["unresolved_events_count"] == 1


def test_config_validation_rejects_bad_inputs(service_db: Session) -> None:
    _seed_evidence_and_event(
        service_db,
        evidence_id="EV-VAL-1",
        source_type="firewall",
        original_timestamp="Dec 19 10:00:00",
    )

    with pytest.raises(InvalidNormalizationConfigError):
        configure_evidence_normalization(service_db, "EV-VAL-1", timezone_name="Invalid/Zone")

    with pytest.raises(InvalidNormalizationConfigError):
        configure_evidence_normalization(service_db, "EV-VAL-1", reference_year=1800)

    with pytest.raises(InvalidNormalizationConfigError):
        configure_evidence_normalization(service_db, "EV-VAL-1", clock_offset_seconds=999999)

    with pytest.raises(InvalidNormalizationConfigError):
        configure_evidence_normalization(service_db, "EV-VAL-1", dst_fold=2)
