"""Dataclass definitions for TraceGuard's synthetic investigation scenarios."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True, slots=True)
class ScenarioEvidenceSpec:
    """Fixture evidence file and explicit investigator normalization settings."""

    filename: str
    source_type: str
    timezone: Optional[str]
    reference_year: Optional[int]
    clock_offset_seconds: int
    description: str


@dataclass(frozen=True, slots=True)
class ExpectedEventSpec:
    """Independent ground-truth event expectation matched against processed DB rows."""

    label: str
    source_type: str
    source_line_number: int
    event_type: str
    source_ip: Optional[str] = None


@dataclass(frozen=True, slots=True)
class ExpectedCorrelationSpec:
    """Expected deterministic correlation rule and shared IP."""

    rule_name: str
    shared_ip: str


@dataclass(frozen=True, slots=True)
class ExpectedTimestampOrderingSpec:
    """Expected chronological ordering assertion using UTC/corrected timestamps."""

    label: str
    first_source_type: str
    first_line_number: int
    second_source_type: str
    second_line_number: int
    expected_first_utc: Optional[str] = None


@dataclass(frozen=True, slots=True)
class ScenarioDefinition:
    """Complete definition for a repeatable synthetic DFIR investigation scenario."""

    scenario_id: str
    name: str
    short_description: str
    difficulty: str
    objectives: tuple[str, ...]
    evidence_files: tuple[ScenarioEvidenceSpec, ...]
    expected_observations: tuple[str, ...]
    expected_events: tuple[ExpectedEventSpec, ...]
    expected_correlations: tuple[ExpectedCorrelationSpec, ...]
    expected_parsing_gaps_count: int
    expected_timestamp_notes: tuple[str, ...]
    ordering_checks: tuple[ExpectedTimestampOrderingSpec, ...] = field(default_factory=tuple)
    disclaimer: str = (
        "All scenario data is synthetic and fictional. Validation statuses (PASS, PARTIAL, "
        "NEEDS REVIEW) reflect evidence-processing checks only—not confirmed attacks or compromises."
    )
