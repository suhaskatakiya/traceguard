"""Isolated unit tests for the unified timeline service and summary statistics."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from app.correlation.timeline_service import (
    TimelineQueryError,
    get_timeline_summary,
    query_timeline,
    query_unresolved_events,
)
from app.database import build_engine, init_db
from app.models import EvidenceRecord, NormalizationGap, NormalizedEvent


@pytest.fixture()
def timeline_db(tmp_path: Path):
    db_file = tmp_path / "test_timeline.db"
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


def _seed_multi_source(db: Session) -> None:
    now = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc)
    db.add_all(
        [
            EvidenceRecord(
                evidence_id="EV-FW",
                original_filename="fw.log",
                stored_filename="EV-FW.log",
                original_file_path="/internal/EV-FW.log",
                file_size=100,
                sha256_hash="a" * 64,
                source_type="firewall",
                collection_timestamp_utc=now,
                file_extension=".log",
                integrity_status="VERIFIED",
            ),
            EvidenceRecord(
                evidence_id="EV-SYS",
                original_filename="auth.log",
                stored_filename="EV-SYS.log",
                original_file_path="/internal/EV-SYS.log",
                file_size=100,
                sha256_hash="b" * 64,
                source_type="linux_syslog",
                collection_timestamp_utc=now,
                file_extension=".log",
                integrity_status="VERIFIED",
            ),
            EvidenceRecord(
                evidence_id="EV-AP",
                original_filename="apache.log",
                stored_filename="EV-AP.log",
                original_file_path="/internal/EV-AP.log",
                file_size=100,
                sha256_hash="c" * 64,
                source_type="apache_access",
                collection_timestamp_utc=now,
                file_extension=".log",
                integrity_status="VERIFIED",
            ),
        ]
    )

    db.add_all(
        [
            # Firewall has corrected_timestamp_utc EARLIER than normalized_timestamp_utc
            NormalizedEvent(
                event_id="EVT-FW-1",
                evidence_id="EV-FW",
                source_type="firewall",
                original_timestamp="Dec 19 15:59:50",
                timezone="Asia/Kolkata",
                normalized_timestamp_utc=datetime(2026, 12, 19, 10, 29, 50, tzinfo=timezone.utc),
                clock_offset_seconds=120,
                corrected_timestamp_utc=datetime(2026, 12, 19, 10, 27, 50, tzinfo=timezone.utc),
                event_type="firewall_block",
                severity="warning",
                source_ip="192.168.1.50",
                destination_ip="10.0.0.10",
                hostname="fw-edge-01",
                message="BLOCK TCP 192.168.1.50 -> 10.0.0.10:22",
                raw_record="Dec 19 15:59:50 fw-edge-01 BLOCK SRC=192.168.1.50 DST=10.0.0.10 PROTO=TCP DPT=22",
                source_line_number=1,
            ),
            # Syslog has ONLY normalized_timestamp_utc (corrected is None) -> tests fallback!
            NormalizedEvent(
                event_id="EVT-SYS-1",
                evidence_id="EV-SYS",
                source_type="linux_syslog",
                original_timestamp="Dec 19 15:58:00",
                timezone="Asia/Kolkata",
                normalized_timestamp_utc=datetime(2026, 12, 19, 10, 28, 0, tzinfo=timezone.utc),
                clock_offset_seconds=0,
                corrected_timestamp_utc=None,
                event_type="ssh_failed_login",
                severity="warning",
                source_ip="192.168.1.50",
                username="admin",
                hostname="app-host-01",
                message="Failed password for admin from 192.168.1.50",
                raw_record="Dec 19 15:58:00 app-host-01 sshd[1]: Failed password for admin from 192.168.1.50",
                source_line_number=1,
            ),
            # Apache event at 10:30:05Z
            NormalizedEvent(
                event_id="EVT-AP-1",
                evidence_id="EV-AP",
                source_type="apache_access",
                original_timestamp="19/Dec/2026:16:00:05 +0530",
                timezone="+0530",
                normalized_timestamp_utc=datetime(2026, 12, 19, 10, 30, 5, tzinfo=timezone.utc),
                clock_offset_seconds=0,
                corrected_timestamp_utc=datetime(2026, 12, 19, 10, 30, 5, tzinfo=timezone.utc),
                event_type="http_auth_failure",
                severity="warning",
                source_ip="192.168.1.50",
                message="POST /login -> HTTP 401",
                raw_record='192.168.1.50 - - [19/Dec/2026:16:00:05 +0530] "POST /login HTTP/1.1" 401 512',
                source_line_number=1,
            ),
            # Apache 403 event from different IP
            NormalizedEvent(
                event_id="EVT-AP-2",
                evidence_id="EV-AP",
                source_type="apache_access",
                original_timestamp="19/Dec/2026:16:01:00 +0530",
                timezone="+0530",
                normalized_timestamp_utc=datetime(2026, 12, 19, 10, 31, 0, tzinfo=timezone.utc),
                clock_offset_seconds=0,
                corrected_timestamp_utc=datetime(2026, 12, 19, 10, 31, 0, tzinfo=timezone.utc),
                event_type="http_forbidden",
                severity="warning",
                source_ip="198.51.100.25",
                message="GET /admin -> HTTP 403",
                raw_record='198.51.100.25 - - [19/Dec/2026:16:01:00 +0530] "GET /admin HTTP/1.1" 403 100',
                source_line_number=2,
            ),
            # Unresolved event (both UTC columns None) -> excluded from chronological timeline!
            NormalizedEvent(
                event_id="EVT-SYS-UNRES",
                evidence_id="EV-SYS",
                source_type="linux_syslog",
                original_timestamp="Nov  1 01:30:00",
                timezone=None,
                normalized_timestamp_utc=None,
                clock_offset_seconds=0,
                corrected_timestamp_utc=None,
                event_type="system_message",
                severity="info",
                message="ambiguous dst record",
                raw_record="Nov  1 01:30:00 app-host-01 app: ambiguous dst record",
                source_line_number=2,
            ),
        ]
    )
    db.add(
        NormalizationGap(
            evidence_id="EV-SYS",
            event_id="EVT-SYS-UNRES",
            source_line_number=2,
            original_timestamp="Nov  1 01:30:00",
            stage="timestamp_normalization",
            failure_code="ambiguous_dst_time",
            failure_reason="Ambiguous DST fall-back time.",
        )
    )
    db.commit()


def test_ordering_priority_and_unresolved_exclusion(timeline_db: Session) -> None:
    _seed_multi_source(timeline_db)
    res = query_timeline(timeline_db)

    assert res["total"] == 4
    ids = [item["event_id"] for item in res["items"]]
    # EVT-FW-1 uses corrected 10:27:50Z (before EVT-SYS-1 10:28:00Z!)
    assert ids == ["EVT-FW-1", "EVT-SYS-1", "EVT-AP-1", "EVT-AP-2"]
    assert res["items"][0]["timestamp_used"] == "corrected_timestamp_utc"
    assert res["items"][0]["ordering_timestamp_utc"] == "2026-12-19T10:27:50Z"
    assert res["items"][1]["timestamp_used"] == "normalized_timestamp_utc"
    assert res["items"][1]["ordering_timestamp_utc"] == "2026-12-19T10:28:00Z"
    assert "original_file_path" not in str(res)

    unresolved = query_unresolved_events(timeline_db)
    assert unresolved["total"] == 1
    assert unresolved["items"][0]["event_id"] == "EVT-SYS-UNRES"
    assert unresolved["items"][0]["unresolved_code"] == "ambiguous_dst_time"


def test_filters_search_and_pagination_stability(timeline_db: Session) -> None:
    _seed_multi_source(timeline_db)

    # Time window filter
    win = query_timeline(
        timeline_db,
        start_utc="2026-12-19T10:28:00Z",
        end_utc="2026-12-19T10:30:05Z",
    )
    assert [i["event_id"] for i in win["items"]] == ["EVT-SYS-1", "EVT-AP-1"]

    # Source type, evidence ID, IP, severity, event_type, free-text search
    assert query_timeline(timeline_db, source_type="linux_syslog")["total"] == 1
    assert query_timeline(timeline_db, evidence_id="EV-AP")["total"] == 2
    assert query_timeline(timeline_db, ip="192.168.1.50")["total"] == 3
    assert query_timeline(timeline_db, severity="warning", event_type="firewall_block")["total"] == 1
    assert query_timeline(timeline_db, search="admin")["total"] == 2  # ssh user + /admin path

    # Pagination has zero duplicates and skips zero items
    p1 = query_timeline(timeline_db, page=1, page_size=2)
    p2 = query_timeline(timeline_db, page=2, page_size=2)
    combined = [i["event_id"] for i in p1["items"]] + [i["event_id"] for i in p2["items"]]
    assert combined == ["EVT-FW-1", "EVT-SYS-1", "EVT-AP-1", "EVT-AP-2"]
    assert len(set(combined)) == 4

    with pytest.raises(TimelineQueryError):
        query_timeline(
            timeline_db,
            start_utc="2026-12-19T12:00:00Z",
            end_utc="2026-12-19T10:00:00Z",
        )


def test_timeline_summary_counts(timeline_db: Session) -> None:
    _seed_multi_source(timeline_db)
    summary = get_timeline_summary(timeline_db)

    assert summary["total_evidence_files"] == 3
    assert summary["total_parsed_events"] == 5
    assert summary["total_normalized_events"] == 4
    assert summary["total_unresolved_events"] == 1
    assert summary["linux_syslog_events"] == 2
    assert summary["apache_access_events"] == 2
    assert summary["firewall_events"] == 1
    assert summary["failed_ssh_login_events"] == 1
    assert summary["http_401_events"] == 1
    assert summary["http_403_events"] == 1
    assert summary["firewall_block_drop_events"] == 1
    assert summary["earliest_resolved_timestamp_utc"] == "2026-12-19T10:27:50Z"
    assert summary["latest_resolved_timestamp_utc"] == "2026-12-19T10:31:00Z"
