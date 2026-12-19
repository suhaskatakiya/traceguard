"""Deterministic, explainable cross-source correlation engine for TraceGuard."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import hashlib
from typing import Optional

from sqlalchemy.orm import Session

from app.config import (
    DEFAULT_CORRELATION_WINDOW_SECONDS,
    MAX_CORRELATION_WINDOW_SECONDS,
    MIN_CORRELATION_WINDOW_SECONDS,
)
from app.correlation.timeline_service import serialize_timeline_event
from app.models import EvidenceRecord, NormalizedEvent
from app.normalization.timestamp_normalizer import format_utc_iso_z

CORRELATION_DISCLAIMER = (
    "Investigative observation based on deterministic matching rules. "
    "Correlation and match_strength reflect rule criteria only—not proof of an attack or compromise."
)

SUPPORTED_CORRELATION_RULES: tuple[str, ...] = (
    "shared_source_ip",
    "shared_ip_time_proximity",
    "event_sequence_observation",
)


class InvalidCorrelationParameterError(ValueError):
    """Raised when correlation parameters (window or rule filter) are invalid."""


def _effective_utc(event: NormalizedEvent) -> Optional[datetime]:
    ts = (
        event.corrected_timestamp_utc
        if event.corrected_timestamp_utc is not None
        else event.normalized_timestamp_utc
    )
    if ts is None:
        return None
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)


def _deterministic_correlation_id(
    rule_name: str,
    shared_ip: str,
    event_ids: list[str],
    time_window_seconds: Optional[int],
    subtype: str = "",
) -> str:
    payload = "|".join(
        [
            rule_name,
            subtype,
            shared_ip,
            str(time_window_seconds if time_window_seconds is not None else "none"),
            ",".join(sorted(event_ids)),
        ]
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16].upper()
    return f"CORR-{digest}"


def _event_sort_key(event: NormalizedEvent) -> tuple[int, datetime, str, int]:
    ts = _effective_utc(event)
    if ts is None:
        return (1, datetime.max.replace(tzinfo=timezone.utc), event.evidence_id, event.source_line_number)
    return (0, ts, event.evidence_id, event.source_line_number)


def _build_correlation(
    *,
    rule_name: str,
    title: str,
    explanation: str,
    shared_ip: str,
    events: list[NormalizedEvent],
    time_window_seconds: Optional[int],
    match_strength: str,
    subtype: str = "",
) -> dict[str, object]:
    ordered = sorted(events, key=_event_sort_key)
    event_ids = [ev.event_id for ev in ordered]
    evidence_ids = sorted({ev.evidence_id for ev in ordered})
    source_types = sorted({ev.source_type for ev in ordered})
    resolved_ts = [ts for ev in ordered if (ts := _effective_utc(ev)) is not None]

    first_ts = format_utc_iso_z(min(resolved_ts)) if resolved_ts else None
    last_ts = format_utc_iso_z(max(resolved_ts)) if resolved_ts else None

    return {
        "correlation_id": _deterministic_correlation_id(
            rule_name=rule_name,
            shared_ip=shared_ip,
            event_ids=event_ids,
            time_window_seconds=time_window_seconds,
            subtype=subtype,
        ),
        "rule_name": rule_name,
        "title": title,
        "explanation": explanation,
        "shared_ip": shared_ip,
        "time_window_seconds": time_window_seconds,
        "related_event_ids": event_ids,
        "related_evidence_ids": evidence_ids,
        "source_types": source_types,
        "first_timestamp_utc": first_ts,
        "last_timestamp_utc": last_ts,
        "event_count": len(ordered),
        "match_strength": match_strength,
        "disclaimer": CORRELATION_DISCLAIMER,
    }


def _validate_window(time_window_seconds: int) -> int:
    if not (
        MIN_CORRELATION_WINDOW_SECONDS <= time_window_seconds <= MAX_CORRELATION_WINDOW_SECONDS
    ):
        raise InvalidCorrelationParameterError(
            f"time_window_seconds must be between {MIN_CORRELATION_WINDOW_SECONDS} "
            f"and {MAX_CORRELATION_WINDOW_SECONDS} seconds."
        )
    return time_window_seconds


def compute_correlations(
    db: Session,
    *,
    time_window_seconds: int = DEFAULT_CORRELATION_WINDOW_SECONDS,
    ip: Optional[str] = None,
    evidence_id: Optional[str] = None,
    evidence_ids: Optional[list[str]] = None,
    rule_name: Optional[str] = None,
) -> tuple[list[dict[str, object]], dict[str, tuple[NormalizedEvent, Optional[str]]]]:
    """Compute deterministic cross-source correlations directly from stored events.

    When `evidence_ids` is provided, correlations are scoped strictly to events
    belonging to that set of evidence records (used for isolated scenario runs).
    Returns (correlations_list, event_lookup_map).
    """
    window = _validate_window(time_window_seconds)
    normalized_rule: Optional[str] = None
    if rule_name is not None and rule_name.strip():
        candidate = rule_name.strip().lower()
        if candidate not in SUPPORTED_CORRELATION_RULES:
            allowed = ", ".join(SUPPORTED_CORRELATION_RULES)
            raise InvalidCorrelationParameterError(
                f"Unsupported rule_name '{candidate}'. Allowed values: {allowed}."
            )
        normalized_rule = candidate

    query = (
        db.query(NormalizedEvent, EvidenceRecord.original_filename)
        .join(EvidenceRecord, EvidenceRecord.evidence_id == NormalizedEvent.evidence_id)
    )
    if evidence_ids is not None:
        if not evidence_ids:
            return [], {}
        query = query.filter(NormalizedEvent.evidence_id.in_(evidence_ids))

    rows = query.all()
    event_map: dict[str, tuple[NormalizedEvent, Optional[str]]] = {
        event.event_id: (event, filename) for event, filename in rows
    }

    by_source_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for event, _ in rows:
        if event.source_ip:
            by_source_ip[event.source_ip].append(event)

    results: list[dict[str, object]] = []

    for src_ip in sorted(by_source_ip.keys()):
        ip_events = sorted(by_source_ip[src_ip], key=_event_sort_key)
        distinct_ev_ids = {ev.evidence_id for ev in ip_events}
        distinct_src_types = {ev.source_type for ev in ip_events}

        # --- Rule A: Shared source IP across different evidence files or source types ---
        if len(distinct_ev_ids) >= 2 or len(distinct_src_types) >= 2:
            strength = "high" if len(distinct_src_types) >= 3 else "medium"
            results.append(
                _build_correlation(
                    rule_name="shared_source_ip",
                    title=f"Shared source IP {src_ip} across {len(distinct_ev_ids)} evidence files",
                    explanation=(
                        f"Source IP {src_ip} appears in {len(ip_events)} events across "
                        f"{len(distinct_src_types)} source type(s) ({', '.join(sorted(distinct_src_types))}) "
                        f"and {len(distinct_ev_ids)} evidence record(s). "
                        "Grouped as potentially related observations; does not prove identical actor or attack."
                    ),
                    shared_ip=src_ip,
                    events=ip_events,
                    time_window_seconds=None,
                    match_strength=strength,
                )
            )

        # Only events with resolved UTC timestamps participate in time-based Rules B & C.
        timed_events = [ev for ev in ip_events if _effective_utc(ev) is not None]
        if not timed_events:
            continue

        # --- Rule B: Shared IP and time proximity across distinct evidence/source types ---
        cluster: list[NormalizedEvent] = [timed_events[0]]
        clusters: list[list[NormalizedEvent]] = []
        for ev in timed_events[1:]:
            prev_ts = _effective_utc(cluster[-1])
            curr_ts = _effective_utc(ev)
            assert prev_ts is not None and curr_ts is not None
            if (curr_ts - prev_ts).total_seconds() <= window:
                cluster.append(ev)
            else:
                clusters.append(cluster)
                cluster = [ev]
        clusters.append(cluster)

        for idx, grp in enumerate(clusters):
            grp_ev_ids = {ev.evidence_id for ev in grp}
            grp_src_types = {ev.source_type for ev in grp}
            if len(grp_ev_ids) >= 2 or len(grp_src_types) >= 2:
                strength = "high" if len(grp_src_types) >= 3 else "medium"
                results.append(
                    _build_correlation(
                        rule_name="shared_ip_time_proximity",
                        title=f"Time-proximate activity for {src_ip} within {window}s window",
                        explanation=(
                            f"{len(grp)} events sharing source IP {src_ip} occurred across "
                            f"{len(grp_src_types)} source type(s) ({', '.join(sorted(grp_src_types))}) "
                            f"with consecutive timestamps within {window} seconds."
                        ),
                        shared_ip=src_ip,
                        events=grp,
                        time_window_seconds=window,
                        match_strength=strength,
                        subtype=f"cluster_{idx}",
                    )
                )

        # --- Rule C: Descriptive event sequence observations ---
        # C1: Multiple SSH failures followed by an accepted SSH login from the same IP.
        ssh_fails: list[NormalizedEvent] = []
        for ev in timed_events:
            if ev.event_type == "ssh_failed_login":
                ssh_fails.append(ev)
            elif ev.event_type == "ssh_accepted_login" and len(ssh_fails) >= 2:
                seq = [*ssh_fails, ev]
                results.append(
                    _build_correlation(
                        rule_name="event_sequence_observation",
                        title=f"SSH failures followed by accepted login from {src_ip}",
                        explanation=(
                            f"Observed {len(ssh_fails)} ssh_failed_login event(s) followed chronologically "
                            f"by ssh_accepted_login from {src_ip}. Descriptive sequence only; does not prove compromise."
                        ),
                        shared_ip=src_ip,
                        events=seq,
                        time_window_seconds=None,
                        match_strength="medium",
                        subtype=f"ssh_fail_then_accept_{ev.event_id}",
                    )
                )
                ssh_fails = []

        # C2: Multiple HTTP 401 responses followed by a successful HTTP login/request response.
        http_401s: list[NormalizedEvent] = []
        for ev in timed_events:
            if ev.event_type == "http_auth_failure":
                http_401s.append(ev)
            elif ev.event_type in ("http_login_request", "http_request") and len(http_401s) >= 2:
                seq = [*http_401s, ev]
                results.append(
                    _build_correlation(
                        rule_name="event_sequence_observation",
                        title=f"Repeated HTTP 401 responses followed by HTTP 2xx/3xx from {src_ip}",
                        explanation=(
                            f"Observed {len(http_401s)} http_auth_failure (401) event(s) followed chronologically "
                            f"by {ev.event_type} from {src_ip}. Descriptive sequence only; does not prove compromise."
                        ),
                        shared_ip=src_ip,
                        events=seq,
                        time_window_seconds=None,
                        match_strength="medium",
                        subtype=f"http_401_then_ok_{ev.event_id}",
                    )
                )
                http_401s = []

        # C3: Firewall BLOCK/DROP followed by subsequent cross-source activity within window.
        for idx, fw_ev in enumerate(timed_events):
            if fw_ev.event_type not in ("firewall_block", "firewall_drop"):
                continue
            fw_ts = _effective_utc(fw_ev)
            assert fw_ts is not None
            followups = [
                other
                for other in timed_events[idx + 1 :]
                if (
                    (other.source_type != fw_ev.source_type or other.evidence_id != fw_ev.evidence_id)
                    and (other_ts := _effective_utc(other)) is not None
                    and 0 <= (other_ts - fw_ts).total_seconds() <= window
                )
            ]
            if followups:
                seq = [fw_ev, *followups]
                results.append(
                    _build_correlation(
                        rule_name="event_sequence_observation",
                        title=f"Firewall block/drop followed by cross-source activity for {src_ip}",
                        explanation=(
                            f"Observed {fw_ev.event_type} involving {src_ip} followed by {len(followups)} "
                            f"event(s) in other source(s) within {window} seconds. "
                            "Descriptive sequence only; does not prove bypass or attack."
                        ),
                        shared_ip=src_ip,
                        events=seq,
                        time_window_seconds=window,
                        match_strength="medium",
                        subtype=f"fw_block_followup_{fw_ev.event_id}",
                    )
                )

    # Apply optional filters deterministically.
    if ip and ip.strip():
        target_ip = ip.strip()
        results = [item for item in results if item["shared_ip"] == target_ip]
    if evidence_id and evidence_id.strip():
        target_ev = evidence_id.strip()
        results = [item for item in results if target_ev in item["related_evidence_ids"]]
    if normalized_rule is not None:
        results = [item for item in results if item["rule_name"] == normalized_rule]

    results.sort(
        key=lambda item: (
            str(item["rule_name"]),
            str(item["shared_ip"] or ""),
            str(item["first_timestamp_utc"] or ""),
            str(item["correlation_id"]),
        )
    )
    return results, event_map


def get_correlation_detail(
    db: Session,
    correlation_id: str,
    *,
    time_window_seconds: int = DEFAULT_CORRELATION_WINDOW_SECONDS,
) -> Optional[dict[str, object]]:
    """Return one deterministic correlation enriched with its traceable underlying events."""
    results, event_map = compute_correlations(db, time_window_seconds=time_window_seconds)
    match = next((item for item in results if item["correlation_id"] == correlation_id), None)
    if match is None:
        return None

    events_detail = []
    for event_id in match["related_event_ids"]:
        pair = event_map.get(event_id)
        if pair is not None:
            events_detail.append(serialize_timeline_event(pair[0], pair[1]))

    return {**match, "events": events_detail}
