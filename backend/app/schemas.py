"""Pydantic v2 request and response schemas for TraceGuard."""

from __future__ import annotations

from datetime import datetime
import json
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, computed_field


# --- EvidenceRecord ---


class EvidenceRecordBase(BaseModel):
    evidence_id: str = Field(..., min_length=1, max_length=64)
    original_filename: str = Field(..., min_length=1, max_length=255)
    file_size: int = Field(..., ge=0)
    sha256_hash: str = Field(..., min_length=64, max_length=64)
    source_type: str = Field(..., min_length=1, max_length=64)
    collection_timestamp_utc: datetime
    file_extension: str = Field(..., max_length=32)
    integrity_status: str = Field(default="pending", min_length=1, max_length=32)


class EvidenceRecordCreate(EvidenceRecordBase):
    """Internal ingestion payload including storage metadata."""

    stored_filename: str = Field(..., min_length=1, max_length=255)
    original_file_path: str = Field(..., min_length=1, max_length=1024)


class EvidenceRecordResponse(EvidenceRecordBase):
    """Public evidence metadata response without exposing internal filesystem paths."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    stored_filename: str
    created_at: datetime


class EvidenceListResponse(BaseModel):
    """Paginated evidence listing response."""

    items: list[EvidenceRecordResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class IntegrityVerificationResponse(BaseModel):
    """Result of recalculating and comparing an evidence file's SHA-256 integrity fingerprint."""

    evidence_id: str
    status: str
    expected_sha256: str
    calculated_sha256: str
    verified_at_utc: datetime
    message: str


# --- NormalizedEvent ---


class NormalizedEventBase(BaseModel):
    event_id: str = Field(..., min_length=1, max_length=64)
    evidence_id: str = Field(..., min_length=1, max_length=64)
    source_type: str = Field(..., min_length=1, max_length=64)
    parser_name: Optional[str] = Field(default=None, max_length=100)
    original_timestamp: Optional[str] = Field(default=None, max_length=128)
    timezone: Optional[str] = Field(default=None, max_length=64)
    normalized_timestamp_utc: Optional[datetime] = None
    clock_offset_seconds: int = 0
    corrected_timestamp_utc: Optional[datetime] = None
    event_type: str = Field(..., min_length=1, max_length=100)
    severity: str = Field(default="info", min_length=1, max_length=32)
    source_ip: Optional[str] = Field(default=None, max_length=64)
    destination_ip: Optional[str] = Field(default=None, max_length=64)
    username: Optional[str] = Field(default=None, max_length=128)
    hostname: Optional[str] = Field(default=None, max_length=255)
    message: str
    raw_record: str
    metadata_json: Optional[str] = None
    source_line_number: int = Field(..., ge=1)


class NormalizedEventCreate(NormalizedEventBase):
    """Schema for creating a normalized event record."""


class NormalizedEventResponse(NormalizedEventBase):
    """Public normalized event response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime

    @computed_field
    @property
    def details(self) -> Optional[dict[str, Any]]:
        if not self.metadata_json:
            return None
        try:
            loaded = json.loads(self.metadata_json)
            return loaded if isinstance(loaded, dict) else None
        except json.JSONDecodeError:
            return None


class NormalizedEventListResponse(BaseModel):
    """Paginated normalized events response for one evidence record."""

    evidence_id: str
    items: list[NormalizedEventResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class ParseSummaryResponse(BaseModel):
    """Summary returned after parsing an evidence file."""

    evidence_id: str
    source_type: str
    parser_name: str
    status: str
    total_lines: int
    blank_lines_skipped: int
    parsed_events_count: int
    parsing_gaps_count: int
    reprocessed: bool
    encoding_used: str
    repeated_paths: Optional[dict[str, int]] = None


# --- ParsingGap ---


class ParsingGapBase(BaseModel):
    evidence_id: str = Field(..., min_length=1, max_length=64)
    source_line_number: int = Field(..., ge=1)
    raw_record: str
    failure_reason: str
    parser_name: str = Field(..., min_length=1, max_length=100)


class ParsingGapCreate(ParsingGapBase):
    """Schema for recording an unparseable or malformed log line."""

    detected_at_utc: Optional[datetime] = None


class ParsingGapResponse(ParsingGapBase):
    """Public parsing gap response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    detected_at_utc: datetime


class ParsingGapListResponse(BaseModel):
    """Paginated parsing gaps response for one evidence record."""

    evidence_id: str
    items: list[ParsingGapResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


# --- SourceConfiguration ---


class SourceConfigurationBase(BaseModel):
    evidence_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    source_name: str = Field(..., min_length=1, max_length=128)
    source_type: str = Field(..., min_length=1, max_length=64)
    timezone: Optional[str] = Field(default="UTC", min_length=1, max_length=64)
    reference_year: Optional[int] = Field(default=None, ge=1970, le=2100)
    clock_offset_seconds: int = Field(default=0, ge=-86400, le=86400)
    dst_fold: Optional[int] = Field(default=None, ge=0, le=1)
    description: Optional[str] = None


class SourceConfigurationCreate(SourceConfigurationBase):
    """Schema for registering an explicit investigator-configured source."""


class SourceConfigurationUpdate(BaseModel):
    """Schema for updating an existing source's timezone or explicit clock offset."""

    source_type: Optional[str] = Field(default=None, min_length=1, max_length=64)
    timezone: Optional[str] = Field(default=None, min_length=1, max_length=64)
    reference_year: Optional[int] = Field(default=None, ge=1970, le=2100)
    clock_offset_seconds: Optional[int] = Field(default=None, ge=-86400, le=86400)
    dst_fold: Optional[int] = Field(default=None, ge=0, le=1)
    description: Optional[str] = None


class SourceConfigurationResponse(SourceConfigurationBase):
    """Public source configuration response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime


# --- Normalization API Schemas ---


class NormalizationConfigRequest(BaseModel):
    """Investigator-supplied per-evidence normalization and clock-skew configuration."""

    timezone: Optional[str] = Field(default=None, min_length=1, max_length=64)
    reference_year: Optional[int] = Field(default=None, ge=1970, le=2100)
    clock_offset_seconds: int = Field(default=0, ge=-86400, le=86400)
    dst_fold: Optional[int] = Field(default=None, ge=0, le=1)
    description: Optional[str] = Field(default=None, max_length=1000)


class NormalizationConfigResponse(BaseModel):
    """Saved per-evidence configuration with explicit assumption statement."""

    evidence_id: str
    source_type: str
    timezone: Optional[str] = None
    reference_year: Optional[int] = None
    clock_offset_seconds: int
    dst_fold: Optional[int] = None
    description: Optional[str] = None
    assumptions: str
    created_at: datetime
    updated_at: datetime


class NormalizationSummaryResponse(BaseModel):
    """Summary returned after normalizing timestamps for an evidence file."""

    evidence_id: str
    source_type: str
    status: str
    total_events: int
    normalized_events_count: int
    unresolved_events_count: int
    clock_skew_applied_count: int
    configured_timezone: Optional[str] = None
    reference_year: Optional[int] = None
    clock_offset_seconds: int
    dst_fold: Optional[int] = None
    note: str


class NormalizationStatusResponse(BaseModel):
    """Current normalization status and configuration snapshot for an evidence record."""

    evidence_id: str
    source_type: str
    total_events: int
    normalized_events_count: int
    unresolved_events_count: int
    clock_skew_applied_count: int
    configured_timezone: Optional[str] = None
    reference_year: Optional[int] = None
    clock_offset_seconds: int
    dst_fold: Optional[int] = None
    normalization_status: str


class NormalizedTimelineItemResponse(BaseModel):
    """Normalized timestamp projection for one parsed event."""

    event_id: str
    evidence_id: str
    source_type: str
    source_line_number: int
    event_type: str
    original_timestamp: Optional[str] = None
    timezone: Optional[str] = None
    normalized_timestamp_utc: Optional[str] = None
    corrected_timestamp_utc: Optional[str] = None
    clock_offset_seconds: int
    resolution_status: str
    unresolved_code: Optional[str] = None
    unresolved_reason: Optional[str] = None


class NormalizedTimelineListResponse(BaseModel):
    """Paginated normalized events response."""

    evidence_id: str
    items: list[NormalizedTimelineItemResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class NormalizationGapResponse(BaseModel):
    """Public timestamp normalization gap response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    evidence_id: str
    event_id: str
    source_line_number: int
    original_timestamp: Optional[str] = None
    stage: str
    failure_code: str
    failure_reason: str
    detected_at_utc: datetime


# --- CustodyAction ---


class CustodyActionBase(BaseModel):
    evidence_id: str = Field(..., min_length=1, max_length=64)
    action_type: str = Field(..., min_length=1, max_length=64)
    performed_by: str = Field(..., min_length=1, max_length=128)
    description: str
    previous_hash: Optional[str] = Field(default=None, min_length=64, max_length=64)
    current_hash: str = Field(..., min_length=64, max_length=64)


class CustodyActionCreate(CustodyActionBase):
    """Schema for recording a chain-of-custody action."""

    action_timestamp_utc: Optional[datetime] = None


class CustodyActionResponse(CustodyActionBase):
    """Public chain-of-custody action response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    action_timestamp_utc: datetime


# --- TriageMeasurement ---


class TriageMeasurementBase(BaseModel):
    scenario_name: str = Field(..., min_length=1, max_length=128)
    manual_triage_seconds: Optional[float] = Field(default=None, ge=0)
    automated_triage_seconds: Optional[float] = Field(default=None, ge=0)
    investigation_accuracy: Optional[float] = Field(default=None, ge=0, le=100)
    missed_events: Optional[int] = Field(default=None, ge=0)
    notes: Optional[str] = None


class TriageMeasurementCreate(TriageMeasurementBase):
    """Schema for storing an empirical triage measurement."""

    measured_at_utc: Optional[datetime] = None


class TriageMeasurementResponse(TriageMeasurementBase):
    """Public triage measurement response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    measured_at_utc: datetime


# --- Unified Timeline & Cross-Source Correlation (Phase 6) ---


class TimelineEventResponse(BaseModel):
    """Unified timeline projection for a single event without exposing filesystem paths."""

    event_id: str
    evidence_id: str
    original_filename: Optional[str] = None
    source_type: str
    parser_name: Optional[str] = None
    source_line_number: int
    original_timestamp: Optional[str] = None
    timezone: Optional[str] = None
    normalized_timestamp_utc: Optional[str] = None
    corrected_timestamp_utc: Optional[str] = None
    ordering_timestamp_utc: Optional[str] = None
    timestamp_used: Optional[str] = None
    clock_offset_seconds: int
    event_type: str
    severity: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    message: str
    raw_record: str


class TimelineListResponse(BaseModel):
    """Paginated unified chronological timeline response."""

    items: list[TimelineEventResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class UnresolvedEventResponse(BaseModel):
    """Event without a resolved UTC timestamp, returned separately from chronological timeline."""

    event_id: str
    evidence_id: str
    original_filename: Optional[str] = None
    source_type: str
    source_line_number: int
    event_type: str
    severity: str
    original_timestamp: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    message: str
    raw_record: str
    unresolved_code: Optional[str] = None
    unresolved_reason: Optional[str] = None


class UnresolvedEventListResponse(BaseModel):
    """Paginated unresolved timestamp events response."""

    items: list[UnresolvedEventResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class TimelineSummaryResponse(BaseModel):
    """Descriptive cross-source statistics (not attack conclusions)."""

    total_evidence_files: int
    total_parsed_events: int
    total_normalized_events: int
    total_unresolved_events: int
    linux_syslog_events: int
    apache_access_events: int
    firewall_events: int
    failed_ssh_login_events: int
    http_401_events: int
    http_403_events: int
    firewall_block_drop_events: int
    earliest_resolved_timestamp_utc: Optional[str] = None
    latest_resolved_timestamp_utc: Optional[str] = None
    note: str


class CorrelationResultResponse(BaseModel):
    """Explainable deterministic correlation observation across evidence sources."""

    correlation_id: str
    rule_name: str
    title: str
    explanation: str
    shared_ip: Optional[str] = None
    time_window_seconds: Optional[int] = None
    related_event_ids: list[str]
    related_evidence_ids: list[str]
    source_types: list[str]
    first_timestamp_utc: Optional[str] = None
    last_timestamp_utc: Optional[str] = None
    event_count: int
    match_strength: str
    disclaimer: str


class CorrelationListResponse(BaseModel):
    """Collection of correlation results for the requested window and filters."""

    time_window_seconds: int
    total: int
    items: list[CorrelationResultResponse]
    note: str


class CorrelationDetailResponse(CorrelationResultResponse):
    """Correlation observation enriched with its underlying event records."""

    events: list[TimelineEventResponse]


# --- Synthetic Incident Scenarios (Phase 7) ---


class ScenarioEvidenceSummarySchema(BaseModel):
    """Public evidence specification for a scenario without exposing internal paths."""

    filename: str
    source_type: str
    timezone: Optional[str] = None
    reference_year: Optional[int] = None
    clock_offset_seconds: int = 0
    description: str


class ScenarioSummaryResponse(BaseModel):
    """Catalogue summary item for one synthetic investigation scenario."""

    scenario_id: str
    name: str
    short_description: str
    difficulty: str
    source_types: list[str]
    evidence_count: int


class ScenarioDetailResponse(ScenarioSummaryResponse):
    """Detailed scenario definition including objectives and expected observations."""

    objectives: list[str]
    evidence_files: list[ScenarioEvidenceSummarySchema]
    expected_observations: list[str]
    expected_correlation_rules: list[str]
    expected_parsing_gaps_count: int
    expected_timestamp_notes: list[str]
    disclaimer: str


class ScenarioRunResponse(BaseModel):
    """Summary metadata for a single scenario execution run."""

    run_id: str
    scenario_id: str
    scenario_name: str
    status: str
    evidence_ids: list[str]
    created_at_utc: str
    updated_at_utc: str
    notes: Optional[str] = None


class ScenarioIntegrityCheckSchema(BaseModel):
    evidence_id: str
    original_filename: str
    source_type: str
    sha256_hash: str
    integrity_status: str
    verified: bool


class ScenarioEventCheckSchema(BaseModel):
    label: str
    source_type: str
    source_line_number: int
    event_type: str
    source_ip: Optional[str] = None
    found: bool
    matched_event_id: Optional[str] = None


class ScenarioCorrelationCheckSchema(BaseModel):
    rule_name: str
    shared_ip: str
    found: bool
    matched_correlation_id: Optional[str] = None


class ScenarioTimestampCheckSchema(BaseModel):
    label: str
    passed: bool
    detail: str


class ScenarioValidationResultsResponse(BaseModel):
    """Actual-vs-expected ground truth validation report for one scenario run."""

    run_id: str
    scenario_id: str
    scenario_name: str
    validation_status: str
    evidence_ids: list[str]
    expected_events_found: list[ScenarioEventCheckSchema]
    expected_events_missing: list[ScenarioEventCheckSchema]
    expected_parsing_gaps_count: int
    actual_parsing_gaps_count: int
    unexpected_parsing_gaps_count: int
    expected_correlations_found: list[ScenarioCorrelationCheckSchema]
    expected_correlations_missing: list[ScenarioCorrelationCheckSchema]
    unresolved_timestamps_count: int
    earliest_resolved_timestamp_utc: Optional[str] = None
    latest_resolved_timestamp_utc: Optional[str] = None
    timestamp_checks: list[ScenarioTimestampCheckSchema]
    integrity_checks: list[ScenarioIntegrityCheckSchema]
    disclaimer: str


# --- Parsing-Gap Analytics & Triage Evaluation (Phase 8) ---


class EvidenceGapCountSchema(BaseModel):
    evidence_id: str
    original_filename: str
    source_type: str
    parsing_gaps: int
    normalization_gaps: int
    total_gaps: int


class GapSummaryResponse(BaseModel):
    total_evidence_files: int
    total_attempted_records: int
    total_parsed_events: int
    total_resolved_events: int
    total_parsing_gaps: int
    total_normalization_gaps: int
    parsing_success_percentage: Optional[float] = None
    gap_percentage: Optional[float] = None
    normalization_success_percentage: Optional[float] = None
    highest_gap_evidence: list[EvidenceGapCountSchema]
    note: str


class GapBySourceItemSchema(BaseModel):
    source_type: str
    parser_name: Optional[str] = None
    parsed_events: int
    parsing_gaps: int
    normalization_gaps: int
    attempted_records: int
    parsing_success_percentage: Optional[float] = None
    gap_percentage: Optional[float] = None


class GapBySourceResponse(BaseModel):
    by_source_type: list[GapBySourceItemSchema]
    by_parser: list[GapBySourceItemSchema]


class GapByCategoryItemSchema(BaseModel):
    gap_type: str
    category: str
    error_code: str
    count: int


class GapByCategoryResponse(BaseModel):
    parsing_gap_categories: list[GapByCategoryItemSchema]
    normalization_gap_categories: list[GapByCategoryItemSchema]
    normalization_failure_reasons: list[dict[str, Any]]


class GapDetailItemSchema(BaseModel):
    gap_id: int
    gap_type: str
    evidence_id: str
    original_filename: str
    source_type: str
    parser_name: Optional[str] = None
    source_line_number: int
    raw_record: Optional[str] = None
    original_timestamp: Optional[str] = None
    error_code: str
    category: str
    reason: str
    detected_at_utc: Optional[str] = None


class GapDetailsListResponse(BaseModel):
    items: list[GapDetailItemSchema]
    total: int
    page: int
    page_size: int
    total_pages: int


class TriageQuestionSchema(BaseModel):
    question_id: str
    prompt: str
    scoring_type: str


class TriageTaskResponse(BaseModel):
    task_id: str
    scenario_id: str
    scenario_name: str
    description: str
    required_evidence: list[str]
    expected_correlation_rules: list[str]
    scoring_criteria: str
    questions: list[TriageQuestionSchema]
    manual_procedure_note: str


class TriageMeasurementSubmissionRequest(BaseModel):
    task_id: str = Field(..., min_length=1, max_length=64)
    scenario_id: str = Field(..., min_length=1, max_length=64)
    measurement_mode: str = Field(..., min_length=1, max_length=32)
    investigator_label: str = Field(default="anonymous", min_length=1, max_length=128)
    scenario_run_id: Optional[str] = Field(default=None, max_length=64)
    started_at_utc: datetime
    completed_at_utc: datetime
    answers: dict[str, str] = Field(default_factory=dict)
    is_test_data: bool = False
    notes: Optional[str] = Field(default=None, max_length=1000)


class TriageMeasurementDetailResponse(BaseModel):
    measurement_id: str
    task_id: str
    scenario_id: str
    scenario_run_id: Optional[str] = None
    measurement_mode: str
    investigator_label: str
    started_at_utc: str
    completed_at_utc: str
    elapsed_seconds: float
    correct_answers: int
    incorrect_answers: int
    missed_observations: int
    total_scored_answers: int
    investigation_accuracy: Optional[float] = None
    is_test_data: bool
    notes: Optional[str] = None
    measured_at_utc: str


class TriageTaskComparisonResponse(BaseModel):
    task_id: str
    scenario_id: str
    scenario_name: str
    comparison_status: str
    include_test_data: bool
    manual_sample_size: int
    assisted_sample_size: int
    manual_avg_seconds: Optional[float] = None
    assisted_avg_seconds: Optional[float] = None
    time_saved_seconds: Optional[float] = None
    time_saved_percentage: Optional[float] = None
    manual_avg_accuracy: Optional[float] = None
    assisted_avg_accuracy: Optional[float] = None
    note: str


# --- PDF Incident Report Generation (Phase 10) ---


class ReportGenerateRequest(BaseModel):
    """Explicit investigator request for generating a PDF incident report."""

    title: Optional[str] = Field(default=None, max_length=200)
    scenario_run_id: Optional[str] = Field(default=None, max_length=64)
    evidence_ids: Optional[list[str]] = Field(default=None, max_length=500)
    start_utc: Optional[str] = Field(default=None, max_length=64)
    end_utc: Optional[str] = Field(default=None, max_length=64)
    include_unresolved: bool = True
    time_window_seconds: int = Field(default=300, ge=30, le=3600)
    investigator_label: Optional[str] = Field(default=None, max_length=128)
    investigator_notes: Optional[str] = Field(default=None, max_length=5000)


class GeneratedReportResponse(BaseModel):
    """Safe metadata response for a generated PDF report (no internal filesystem paths)."""

    report_id: str
    title: str
    scenario_run_id: Optional[str] = None
    scenario_name: Optional[str] = None
    status: str
    investigator_label: Optional[str] = None
    investigator_notes: Optional[str] = None
    evidence_count: int
    event_count: int
    unresolved_count: int
    correlation_count: int
    parsing_gap_count: int
    normalization_gap_count: int
    include_unresolved: bool
    start_utc: Optional[str] = None
    end_utc: Optional[str] = None
    pdf_sha256: str
    file_size_bytes: int
    generated_at_utc: str
    download_url: str


# --- System Inspection ---


class DatabaseStatusResponse(BaseModel):
    """Safe database inspection response without filesystem path disclosure."""

    connection_status: str
    engine: str
    tables: list[str]
    expected_tables: list[str]
    initialized: bool
    detail: Optional[str] = None
