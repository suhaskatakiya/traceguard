"""Structured context dataclasses passed into TraceGuard's ReportLab PDF generator."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass(slots=True)
class EvidenceInventoryRow:
    evidence_id: str
    original_filename: str
    source_type: str
    file_size_bytes: int
    collection_timestamp_utc: str
    sha256_hash: str
    integrity_status: str


@dataclass(slots=True)
class TimelineReportRow:
    ordering_timestamp_utc: str
    timestamp_source: str  # "corrected UTC" or "normalized UTC"
    event_type: str
    severity: str
    source_type: str
    source_ip: str
    destination_ip: str
    username: str
    hostname: str
    evidence_ref: str
    message: str


@dataclass(slots=True)
class UnresolvedReportRow:
    evidence_ref: str
    source_type: str
    original_timestamp: str
    code: str
    reason: str
    raw_record: str


@dataclass(slots=True)
class CorrelationReportRow:
    correlation_id: str
    rule_name: str
    title: str
    explanation: str
    shared_ip: str
    event_count: int
    first_timestamp_utc: str
    last_timestamp_utc: str
    related_evidence_ids: list[str]
    match_strength: str


@dataclass(slots=True)
class GapCategoryRow:
    category: str
    error_code: str
    count: int


@dataclass(slots=True)
class GapDetailRow:
    evidence_ref: str
    source_type: str
    category: str
    error_code: str
    reason: str
    raw_record: str


@dataclass(slots=True)
class ReportContext:
    report_id: str
    title: str
    status: str
    generated_at_utc: str
    scenario_run_id: Optional[str]
    scenario_name: Optional[str]
    objectives: list[str]
    investigator_label: Optional[str]
    investigator_notes: Optional[str]
    start_utc_filter: Optional[str]
    end_utc_filter: Optional[str]
    include_unresolved: bool
    time_window_seconds: int
    earliest_resolved_utc: Optional[str]
    latest_resolved_utc: Optional[str]
    total_parsed_events: int
    parsing_success_pct: Optional[float]
    normalization_success_pct: Optional[float]
    evidence_rows: list[EvidenceInventoryRow] = field(default_factory=list)
    timeline_rows: list[TimelineReportRow] = field(default_factory=list)
    unresolved_rows: list[UnresolvedReportRow] = field(default_factory=list)
    correlation_rows: list[CorrelationReportRow] = field(default_factory=list)
    parsing_gap_categories: list[GapCategoryRow] = field(default_factory=list)
    normalization_gap_categories: list[GapCategoryRow] = field(default_factory=list)
    parsing_gap_rows: list[GapDetailRow] = field(default_factory=list)
    normalization_gap_rows: list[GapDetailRow] = field(default_factory=list)
    total_parsing_gaps: int = 0
    total_normalization_gaps: int = 0
