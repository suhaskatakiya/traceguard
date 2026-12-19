"""Phase 11 PDF stress testing and controlled synthetic performance benchmarks."""

from __future__ import annotations

import hashlib
from pathlib import Path
import time

from sqlalchemy.orm import sessionmaker

from app.correlation.correlation_engine import compute_correlations
from app.correlation.timeline_service import query_timeline
from app.database import build_engine, init_db
from app.ingestion.parser_service import parse_evidence_record
from app.integrity.hashing import calculate_sha256
from app.models import EvidenceRecord, NormalizationGap, NormalizedEvent
from app.normalization.service import configure_evidence_normalization, normalize_evidence_events
from app.reporting.report_service import generate_incident_report, resolve_report_pdf_for_download
from tests.test_reports import _extract_pdf_text


def test_pdf_stress_large_inventory_long_strings_mismatch_missing_and_long_notes(tmp_path: Path):
    """Ensure PDFs handle edge cases cleanly without dropping failed/missing evidence."""
    db_file = tmp_path / "pdf_stress.db"
    originals_dir = tmp_path / "originals"
    reports_dir = tmp_path / "reports"
    originals_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    SessionCls = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    try:
        with SessionCls() as db:
            # Create 15 evidence records including long filename, MISMATCH, and MISSING statuses
            for i in range(15):
                eid = f"EV-STRESS-{i:03d}"
                fname = (
                    f"very_long_evidence_filename_segment_{i:02d}_"
                    "collected_during_stress_verification_testing_run.log"
                )
                status = "VERIFIED"
                if i == 1:
                    status = "MISMATCH"
                elif i == 2:
                    status = "MISSING"
                fake_hash = hashlib.sha256(f"evidence-{i}".encode("utf-8")).hexdigest()
                rec = EvidenceRecord(
                    evidence_id=eid,
                    original_filename=fname,
                    stored_filename=f"{eid}.log",
                    original_file_path=str(originals_dir / f"{eid}.log"),
                    file_size=1024 * (i + 1),
                    sha256_hash=fake_hash,
                    source_type="linux_syslog",
                    collection_timestamp_utc=db.query(EvidenceRecord).count() and __import__("datetime").datetime(2026, 12, 19, 10, i, 0, tzinfo=__import__("datetime").timezone.utc) or __import__("datetime").datetime(2026, 12, 19, 10, 0, 0, tzinfo=__import__("datetime").timezone.utc),
                    file_extension=".log",
                    integrity_status=status,
                )
                db.add(rec)

                # Add a long timeline event description on first evidence
                if i == 0:
                    long_msg = "Extended log description " + ("token_alpha_beta_gamma " * 18)
                    from datetime import datetime, timezone

                    db.add(
                        NormalizedEvent(
                            event_id=f"EVT-{eid}-L000001",
                            evidence_id=eid,
                            source_type="linux_syslog",
                            parser_name="syslog_parser",
                            original_timestamp="Dec 19 10:00:00",
                            timezone="UTC",
                            normalized_timestamp_utc=datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc),
                            corrected_timestamp_utc=None,
                            clock_offset_seconds=0,
                            event_type="system_message",
                            severity="info",
                            source_ip="192.0.2.10",
                            hostname="stress-host-01",
                            message=long_msg,
                            raw_record=long_msg,
                            source_line_number=1,
                        )
                    )
                    # Add one unresolved event to exercise separation
                    db.add(
                        NormalizedEvent(
                            event_id=f"EVT-{eid}-L000002",
                            evidence_id=eid,
                            source_type="linux_syslog",
                            parser_name="syslog_parser",
                            original_timestamp="Dec 19 10:01:00",
                            timezone=None,
                            normalized_timestamp_utc=None,
                            corrected_timestamp_utc=None,
                            clock_offset_seconds=0,
                            event_type="system_message",
                            severity="info",
                            message="Unresolved yearless record",
                            raw_record="Dec 19 10:01:00 stress-host-01 msg",
                            source_line_number=2,
                        )
                    )
                    db.add(
                        NormalizationGap(
                            evidence_id=eid,
                            event_id=f"EVT-{eid}-L000002",
                            source_line_number=2,
                            original_timestamp="Dec 19 10:01:00",
                            failure_code="missing_reference_year",
                            failure_reason="Reference year required for RFC3164 timestamp.",
                        )
                    )
            db.commit()

            long_notes = "Investigator stress note sentence. " * 120  # ~4200 chars (< 5000 limit)
            meta = generate_incident_report(
                db,
                title="Stress Test Multi-Page Inventory & Long Investigator Notes",
                include_unresolved=True,
                investigator_label="Stress QA",
                investigator_notes=long_notes,
                reports_dir=reports_dir,
            )

            assert meta["evidence_count"] == 15
            assert meta["event_count"] == 1
            assert meta["unresolved_count"] == 1
            pdf_path, _ = resolve_report_pdf_for_download(
                db, meta["report_id"], reports_dir=reports_dir
            )
            pdf_bytes = pdf_path.read_bytes()
            assert pdf_bytes.startswith(b"%PDF-")
            assert hashlib.sha256(pdf_bytes).hexdigest().lower() == meta["pdf_sha256"]

            extracted = _extract_pdf_text(pdf_bytes)
            # Failed and missing evidence MUST remain visible in the inventory
            assert "MISMATCH" in extracted
            assert "MISSING" in extracted
            assert "VERIFIED" in extracted
            # No internal filesystem path leakage inside the PDF
            assert str(originals_dir) not in extracted
            assert str(reports_dir) not in extracted
            # Multi-page document
            page_count = pdf_bytes.count(b"/Type /Page\n") + pdf_bytes.count(b"/Type /Page ")
            assert page_count >= 4
    finally:
        engine.dispose()


def test_controlled_synthetic_performance_2000_lines(tmp_path: Path):
    """Measure real timings on a controlled 2,000-line synthetic firewall + syslog workload."""
    from datetime import datetime, timezone

    db_file = tmp_path / "perf.db"
    originals_dir = tmp_path / "originals"
    reports_dir = tmp_path / "reports"
    originals_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    engine = build_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    SessionCls = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    try:
        # Generate a 2,000-line synthetic firewall log (every 200th line malformed)
        lines = []
        for idx in range(1, 2001):
            if idx % 200 == 0:
                lines.append(f"MALFORMED_LINE_{idx}\n")
            else:
                sec = idx % 60
                minute = (idx // 60) % 60
                hour = 10 + (idx // 3600)
                action = "BLOCK" if idx % 3 == 0 else "ALLOW"
                src_ip = "192.0.2.50" if idx % 5 == 0 else f"198.51.100.{(idx % 200) + 1}"
                lines.append(
                    f"Dec 19 {hour:02d}:{minute:02d}:{sec:02d} fw-perf {action} "
                    f"SRC={src_ip} DST=10.0.0.10 PROTO=TCP DPT={22 if action == 'BLOCK' else 443}\n"
                )
        raw_bytes = "".join(lines).encode("utf-8")
        ev_id = "EV-PERF-001"
        ev_path = originals_dir / f"{ev_id}.log"
        ev_path.write_bytes(raw_bytes)
        expected_hash = calculate_sha256(ev_path)

        with SessionCls() as db:
            db.add(
                EvidenceRecord(
                    evidence_id=ev_id,
                    original_filename="perf_firewall_2000.log",
                    stored_filename=f"{ev_id}.log",
                    original_file_path=str(ev_path),
                    file_size=len(raw_bytes),
                    sha256_hash=expected_hash,
                    source_type="firewall",
                    collection_timestamp_utc=datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc),
                    file_extension=".log",
                    integrity_status="COLLECTED",
                )
            )
            db.commit()

            t0 = time.perf_counter()
            parse_summary = parse_evidence_record(db, ev_id, originals_dir=originals_dir)
            t_parse = time.perf_counter() - t0
            assert parse_summary["parsed_events_count"] == 1990
            assert parse_summary["parsing_gaps_count"] == 10

            configure_evidence_normalization(
                db, ev_id, timezone_name="UTC", reference_year=2026, clock_offset_seconds=0
            )
            t0 = time.perf_counter()
            norm_summary = normalize_evidence_events(db, ev_id)
            t_norm = time.perf_counter() - t0
            assert norm_summary["normalized_events_count"] == 1990

            t0 = time.perf_counter()
            tl_page = query_timeline(db, page=1, page_size=50)
            t_tl = time.perf_counter() - t0
            assert tl_page["total"] == 1990
            assert len(tl_page["items"]) == 50

            t0 = time.perf_counter()
            corrs, _ = compute_correlations(db, time_window_seconds=300)
            t_corr = time.perf_counter() - t0
            assert isinstance(corrs, list)

            t0 = time.perf_counter()
            rpt = generate_incident_report(
                db,
                title="Performance Benchmark Report (2,000 lines)",
                evidence_ids=[ev_id],
                reports_dir=reports_dir,
            )
            t_pdf = time.perf_counter() - t0
            assert rpt["event_count"] == 1990
            assert calculate_sha256(ev_path) == expected_hash

            print(
                f"\nPERF_BENCHMARK_2000_LINES: "
                f"parse={t_parse:.3f}s norm={t_norm:.3f}s "
                f"timeline_page={t_tl:.3f}s corr={t_corr:.3f}s pdf={t_pdf:.3f}s "
                f"pdf_bytes={rpt['file_size_bytes']}"
            )
    finally:
        engine.dispose()
