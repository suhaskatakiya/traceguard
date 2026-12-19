"""Pydantic v2 request and response schemas for TraceGuard."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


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
    message: str
    raw_record: str
    source_line_number: int = Field(..., ge=1)


class NormalizedEventCreate(NormalizedEventBase):
    """Schema for creating a normalized event record."""


class NormalizedEventResponse(NormalizedEventBase):
    """Public normalized event response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime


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


# --- SourceConfiguration ---


class SourceConfigurationBase(BaseModel):
    source_name: str = Field(..., min_length=1, max_length=128)
    source_type: str = Field(..., min_length=1, max_length=64)
    timezone: str = Field(default="UTC", min_length=1, max_length=64)
    clock_offset_seconds: int = 0
    description: Optional[str] = None


class SourceConfigurationCreate(SourceConfigurationBase):
    """Schema for registering an explicit investigator-configured source."""


class SourceConfigurationUpdate(BaseModel):
    """Schema for updating an existing source's timezone or explicit clock offset."""

    source_type: Optional[str] = Field(default=None, min_length=1, max_length=64)
    timezone: Optional[str] = Field(default=None, min_length=1, max_length=64)
    clock_offset_seconds: Optional[int] = None
    description: Optional[str] = None


class SourceConfigurationResponse(SourceConfigurationBase):
    """Public source configuration response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime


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
