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


# --- System Inspection ---


class DatabaseStatusResponse(BaseModel):
    """Safe database inspection response without filesystem path disclosure."""

    connection_status: str
    engine: str
    tables: list[str]
    expected_tables: list[str]
    initialized: bool
    detail: Optional[str] = None
