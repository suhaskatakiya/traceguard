"""FastAPI routes for synthetic incident scenario catalogue, execution, and validation."""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.scenarios.registry import ScenarioNotFoundError, get_scenario, list_scenarios
from app.scenarios.scenario_service import (
    ScenarioFixtureError,
    ScenarioRunNotFoundError,
    get_scenario_run,
    get_scenario_run_results,
    list_scenario_runs,
    prepare_and_run_scenario,
)
from app.schemas import (
    ScenarioDetailResponse,
    ScenarioEvidenceSummarySchema,
    ScenarioRunResponse,
    ScenarioSummaryResponse,
    ScenarioValidationResultsResponse,
)

router = APIRouter(prefix="/api/scenarios", tags=["scenarios"])
logger = logging.getLogger(__name__)


@router.get("", response_model=list[ScenarioSummaryResponse])
def get_scenario_catalogue() -> list[ScenarioSummaryResponse]:
    """List all available synthetic incident investigation scenarios."""
    return [
        ScenarioSummaryResponse(
            scenario_id=s.scenario_id,
            name=s.name,
            short_description=s.short_description,
            difficulty=s.difficulty,
            source_types=sorted({ef.source_type for ef in s.evidence_files}),
            evidence_count=len(s.evidence_files),
        )
        for s in list_scenarios()
    ]


# Register /runs routes BEFORE /{scenario_id} so 'runs' is never matched as a scenario_id.
@router.get("/runs", response_model=list[ScenarioRunResponse])
def get_runs(
    scenario_id: Optional[str] = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
) -> list[ScenarioRunResponse]:
    """List recorded scenario runs, optionally filtered by scenario_id."""
    return [ScenarioRunResponse(**item) for item in list_scenario_runs(db, scenario_id)]


@router.get("/runs/{run_id}", response_model=ScenarioRunResponse)
def get_run(run_id: str, db: Session = Depends(get_db)) -> ScenarioRunResponse:
    """Return metadata for a single scenario run."""
    try:
        item = get_scenario_run(db, run_id)
    except ScenarioRunNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return ScenarioRunResponse(**item)


@router.get("/runs/{run_id}/results", response_model=ScenarioValidationResultsResponse)
def get_run_results(
    run_id: str,
    db: Session = Depends(get_db),
) -> ScenarioValidationResultsResponse:
    """Return ground-truth validation results comparing actual processed data vs expectations."""
    try:
        result = get_scenario_run_results(db, run_id)
    except (ScenarioRunNotFoundError, ScenarioNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return ScenarioValidationResultsResponse(**result)


@router.get("/{scenario_id}", response_model=ScenarioDetailResponse)
def get_scenario_details(scenario_id: str) -> ScenarioDetailResponse:
    """Return detailed objectives, evidence specs, and expected observations for one scenario."""
    try:
        s = get_scenario(scenario_id)
    except ScenarioNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return ScenarioDetailResponse(
        scenario_id=s.scenario_id,
        name=s.name,
        short_description=s.short_description,
        difficulty=s.difficulty,
        source_types=sorted({ef.source_type for ef in s.evidence_files}),
        evidence_count=len(s.evidence_files),
        objectives=list(s.objectives),
        evidence_files=[
            ScenarioEvidenceSummarySchema(
                filename=ef.filename,
                source_type=ef.source_type,
                timezone=ef.timezone,
                reference_year=ef.reference_year,
                clock_offset_seconds=ef.clock_offset_seconds,
                description=ef.description,
            )
            for ef in s.evidence_files
        ],
        expected_observations=list(s.expected_observations),
        expected_correlation_rules=sorted({c.rule_name for c in s.expected_correlations}),
        expected_parsing_gaps_count=s.expected_parsing_gaps_count,
        expected_timestamp_notes=list(s.expected_timestamp_notes),
        disclaimer=s.disclaimer,
    )


@router.post(
    "/{scenario_id}/prepare",
    response_model=ScenarioRunResponse,
    status_code=status.HTTP_201_CREATED,
)
async def prepare_scenario(
    scenario_id: str,
    db: Session = Depends(get_db),
) -> ScenarioRunResponse:
    """Create a repeatable scenario run using real collection, parsing, normalization, and verification."""
    try:
        run = await prepare_and_run_scenario(db, scenario_id)
    except ScenarioNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ScenarioFixtureError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc
    except Exception:
        logger.exception("Unexpected failure while preparing scenario '%s'.", scenario_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Scenario preparation failed due to an internal error.",
        )

    return ScenarioRunResponse(**run)
