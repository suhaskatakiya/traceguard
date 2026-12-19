"""SQLAlchemy 2.x ORM models for TraceGuard's forensic data foundation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class EvidenceRecord(Base):
    """Metadata for a preserved raw evidence file stored outside the database."""

    __tablename__ = "evidence_records"
    __table_args__ = (
        CheckConstraint("file_size >= 0", name="ck_evidence_records_file_size_nonneg"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_filename: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    original_file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    collection_timestamp_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    file_extension: Mapped[str] = mapped_column(String(32), nullable=False)
    integrity_status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    normalized_events: Mapped[list[NormalizedEvent]] = relationship(
        back_populates="evidence",
        passive_deletes=True,
    )
    parsing_gaps: Mapped[list[ParsingGap]] = relationship(
        back_populates="evidence",
        passive_deletes=True,
    )
    custody_actions: Mapped[list[CustodyAction]] = relationship(
        back_populates="evidence",
        passive_deletes=True,
    )
    normalization_gaps: Mapped[list[NormalizationGap]] = relationship(
        back_populates="evidence",
        passive_deletes=True,
    )
    source_configuration: Mapped[Optional[SourceConfiguration]] = relationship(
        back_populates="evidence",
        uselist=False,
        passive_deletes=True,
    )


class NormalizedEvent(Base):
    """Standardized timeline event linked to its originating evidence record and raw line."""

    __tablename__ = "normalized_events"
    __table_args__ = (
        UniqueConstraint(
            "evidence_id",
            "source_line_number",
            name="uq_normalized_events_evidence_line",
        ),
        CheckConstraint(
            "source_line_number >= 1",
            name="ck_normalized_events_line_positive",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    evidence_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("evidence_records.evidence_id", ondelete="RESTRICT"),
        index=True,
        nullable=False,
    )
    source_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    parser_name: Mapped[Optional[str]] = mapped_column(String(100), index=True, nullable=True)
    original_timestamp: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    timezone: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    normalized_timestamp_utc: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), index=True, nullable=True
    )
    clock_offset_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    corrected_timestamp_utc: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), index=True, nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(
        String(32), index=True, nullable=False, default="info"
    )
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    username: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), index=True, nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    raw_record: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    source_line_number: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    evidence: Mapped[EvidenceRecord] = relationship(back_populates="normalized_events")


class ParsingGap(Base):
    """Malformed or unparseable log line preserved for transparent gap analysis."""

    __tablename__ = "parsing_gaps"
    __table_args__ = (
        UniqueConstraint(
            "evidence_id",
            "source_line_number",
            "parser_name",
            name="uq_parsing_gaps_evidence_line_parser",
        ),
        CheckConstraint(
            "source_line_number >= 1",
            name="ck_parsing_gaps_line_positive",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("evidence_records.evidence_id", ondelete="RESTRICT"),
        index=True,
        nullable=False,
    )
    source_line_number: Mapped[int] = mapped_column(Integer, nullable=False)
    raw_record: Mapped[str] = mapped_column(Text, nullable=False)
    failure_reason: Mapped[str] = mapped_column(Text, nullable=False)
    detected_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    parser_name: Mapped[str] = mapped_column(String(100), index=True, nullable=False)

    evidence: Mapped[EvidenceRecord] = relationship(back_populates="parsing_gaps")


class NormalizationGap(Base):
    """Timestamp normalization failure preserved separately from parser failures."""

    __tablename__ = "normalization_gaps"
    __table_args__ = (
        UniqueConstraint(
            "evidence_id",
            "event_id",
            name="uq_normalization_gaps_evidence_event",
        ),
        CheckConstraint(
            "source_line_number >= 1",
            name="ck_normalization_gaps_line_positive",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("evidence_records.evidence_id", ondelete="RESTRICT"),
        index=True,
        nullable=False,
    )
    event_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    source_line_number: Mapped[int] = mapped_column(Integer, nullable=False)
    original_timestamp: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    stage: Mapped[str] = mapped_column(
        String(64), nullable=False, default="timestamp_normalization"
    )
    failure_code: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    failure_reason: Mapped[str] = mapped_column(Text, nullable=False)
    detected_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    evidence: Mapped[EvidenceRecord] = relationship(back_populates="normalization_gaps")


class SourceConfiguration(Base):
    """Explicit investigator-supplied timezone, reference year, and clock-offset settings."""

    __tablename__ = "source_configurations"
    __table_args__ = (
        CheckConstraint(
            "dst_fold IS NULL OR dst_fold IN (0, 1)",
            name="ck_source_configurations_dst_fold",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_id: Mapped[Optional[str]] = mapped_column(
        String(64),
        ForeignKey("evidence_records.evidence_id", ondelete="RESTRICT"),
        unique=True,
        index=True,
        nullable=True,
    )
    source_name: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    timezone: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, default="UTC")
    reference_year: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    clock_offset_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dst_fold: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    evidence: Mapped[Optional[EvidenceRecord]] = relationship(
        back_populates="source_configuration"
    )


class CustodyAction(Base):
    """Chain-of-custody audit entry linked to an evidence record."""

    __tablename__ = "custody_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("evidence_records.evidence_id", ondelete="RESTRICT"),
        index=True,
        nullable=False,
    )
    action_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action_timestamp_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False, default=utc_now
    )
    performed_by: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    previous_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    current_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    evidence: Mapped[EvidenceRecord] = relationship(back_populates="custody_actions")


class TriageMeasurement(Base):
    """Empirical manual vs. automated triage timing and accuracy measurements."""

    __tablename__ = "triage_measurements"
    __table_args__ = (
        CheckConstraint(
            "manual_triage_seconds IS NULL OR manual_triage_seconds >= 0",
            name="ck_triage_manual_nonneg",
        ),
        CheckConstraint(
            "automated_triage_seconds IS NULL OR automated_triage_seconds >= 0",
            name="ck_triage_auto_nonneg",
        ),
        CheckConstraint(
            "missed_events IS NULL OR missed_events >= 0",
            name="ck_triage_missed_nonneg",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    measurement_id: Mapped[Optional[str]] = mapped_column(
        String(64), unique=True, index=True, nullable=True
    )
    task_id: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    scenario_id: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    scenario_run_id: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    measurement_mode: Mapped[Optional[str]] = mapped_column(String(32), index=True, nullable=True)
    investigator_label: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    scenario_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    started_at_utc: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at_utc: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    elapsed_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    manual_triage_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    automated_triage_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    submitted_answers_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    correct_answers: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    incorrect_answers: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    total_scored_answers: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    investigation_accuracy: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    missed_events: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    is_test_data: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True, default=False)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    measured_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class ScenarioRun(Base):
    """Tracks one repeatable execution of a synthetic TraceGuard investigation scenario."""

    __tablename__ = "scenario_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    scenario_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    evidence_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    validation_summary_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class GeneratedReport(Base):
    """Metadata for a generated PDF incident report stored under processed/reports."""

    __tablename__ = "generated_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    scenario_run_id: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    scenario_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="GENERATED")
    investigator_label: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    investigator_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unresolved_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    correlation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    parsing_gap_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    normalization_gap_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    include_unresolved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    start_utc: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    end_utc: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    stored_filename: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    pdf_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    generated_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
