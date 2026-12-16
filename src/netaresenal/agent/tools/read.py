"""Read-only defensive tools exposed to the agent.

Every handler only reads the local SQLite database and returns a bounded,
JSON-safe observation. No tool in this module changes the host or the network.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ...config.models import severity_rank
from ..incidents import Incident, build_incidents, since_from_minutes
from .base import ToolContext, ToolResult


class QueryEventsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    detector: str | None = Field(default=None, max_length=64)
    since_minutes: int = Field(default=60, ge=1, le=10_080)
    limit: int = Field(default=50, ge=1, le=200)


class ListIncidentsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    since_minutes: int = Field(default=1_440, ge=1, le=10_080)
    limit: int = Field(default=20, ge=1, le=100)


class GetIncidentArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1, max_length=64)
    since_minutes: int = Field(default=1_440, ge=1, le=10_080)


class FlowSummaryArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    since_minutes: int = Field(default=60, ge=1, le=10_080)
    limit: int = Field(default=500, ge=1, le=500)


class SimilarIncidentsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1, max_length=64)
    since_minutes: int = Field(default=10_080, ge=1, le=10_080)
    limit: int = Field(default=5, ge=1, le=20)


class DraftReportArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(default="", max_length=64)
    since_minutes: int = Field(default=1_440, ge=1, le=10_080)
    limit: int = Field(default=100, ge=1, le=200)


def _events(
    ctx: ToolContext,
    *,
    since_minutes: int,
    limit: int,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    detector: str | None = None,
) -> list[dict[str, Any]]:
    cutoff = since_from_minutes(since_minutes).isoformat()
    return ctx.db.search_events(
        src_ip=src_ip or None,
        dst_ip=dst_ip or None,
        detector=detector or None,
        since=cutoff,
        limit=limit,
    )


def _incidents_for(
    ctx: ToolContext,
    *,
    since_minutes: int,
    limit: int = 100,
) -> list[Incident]:
    events = _events(ctx, since_minutes=since_minutes, limit=500)
    return build_incidents(
        events,
        window_seconds=ctx.config.agent.incident_window_seconds,
        quiet_seconds=ctx.config.agent.incident_quiet_seconds,
    )[:limit]


def query_events(args: QueryEventsArgs, ctx: ToolContext) -> ToolResult:
    events = _events(
        ctx,
        since_minutes=args.since_minutes,
        limit=args.limit,
        src_ip=args.src_ip,
        dst_ip=args.dst_ip,
        detector=args.detector,
    )
    if not events:
        return ToolResult(
            summary=(
                f"No events matched in the last {args.since_minutes} minute(s). "
                "The monitor may not be running, or the filter is too narrow."
            ),
            data={"events": [], "filters": args.model_dump()},
        )

    detectors = Counter(str(event.get("detector") or "unknown") for event in events)
    summary = (
        f"{len(events)} event(s) in the last {args.since_minutes} minute(s); "
        + ", ".join(f"{name}={count}" for name, count in detectors.most_common())
        + "."
    )
    return ToolResult(
        summary=summary,
        data={"events": events, "filters": args.model_dump()},
    )


def list_incidents(args: ListIncidentsArgs, ctx: ToolContext) -> ToolResult:
    incidents = _incidents_for(
        ctx, since_minutes=args.since_minutes, limit=args.limit
    )
    if not incidents:
        return ToolResult(
            summary=f"No incidents in the last {args.since_minutes} minute(s).",
            data={"incidents": []},
        )
    summary = (
        f"{len(incidents)} incident(s) in the last {args.since_minutes} minute(s); "
        f"most recent: {incidents[0].summary}"
    )
    return ToolResult(
        summary=summary,
        data={"incidents": [incident.as_context() for incident in incidents]},
    )


def get_incident(args: GetIncidentArgs, ctx: ToolContext) -> ToolResult:
    events = _events(ctx, since_minutes=args.since_minutes, limit=500)
    incidents = build_incidents(
        events,
        window_seconds=ctx.config.agent.incident_window_seconds,
        quiet_seconds=ctx.config.agent.incident_quiet_seconds,
    )
    target = next(
        (incident for incident in incidents if incident.id == args.incident_id), None
    )
    if target is None:
        return ToolResult(
            summary=(
                f"Incident {args.incident_id!r} was not found in the last "
                f"{args.since_minutes} minute(s)."
            ),
            error="incident not found",
            data={"incidents": [incident.id for incident in incidents[:10]]},
        )
    by_id = {str(event.get("id") or ""): event for event in events}
    related = [by_id[event_id] for event_id in target.event_ids if event_id in by_id]
    return ToolResult(
        summary=target.summary,
        data={"incident": target.as_context(), "events": related},
    )


def flow_summary(args: FlowSummaryArgs, ctx: ToolContext) -> ToolResult:
    events = _events(ctx, since_minutes=args.since_minutes, limit=args.limit)
    if not events:
        return ToolResult(
            summary=f"No traffic events in the last {args.since_minutes} minute(s).",
            data={"total": 0},
        )

    detectors = Counter(str(event.get("detector") or "unknown") for event in events)
    sources = Counter(
        str(event.get("src_ip") or "-")
        for event in events
        if event.get("src_ip")
    )
    destinations = Counter(
        str(event.get("dst_ip") or "-")
        for event in events
        if event.get("dst_ip")
    )
    severities = Counter(str(event.get("severity_hint") or "low") for event in events)
    highest = max(severities, key=severity_rank)

    data = {
        "total": len(events),
        "by_detector": dict(detectors.most_common()),
        "by_severity": dict(severities.most_common()),
        "top_sources": [
            {"ip": ip, "events": count} for ip, count in sources.most_common(5)
        ],
        "top_destinations": [
            {"ip": ip, "events": count} for ip, count in destinations.most_common(5)
        ],
    }
    summary = (
        f"{len(events)} event(s) in the last {args.since_minutes} minute(s); "
        f"highest severity {highest}; "
        f"top source {sources.most_common(1)[0][0] if sources else 'none'}."
    )
    return ToolResult(summary=summary, data=data)


def similar_incidents(args: SimilarIncidentsArgs, ctx: ToolContext) -> ToolResult:
    incidents = _incidents_for(ctx, since_minutes=args.since_minutes, limit=500)
    target = next(
        (incident for incident in incidents if incident.id == args.incident_id), None
    )
    if target is None:
        return ToolResult(
            summary=f"Incident {args.incident_id!r} was not found.",
            error="incident not found",
            data={"incidents": []},
        )

    target_detectors = set(target.detectors)
    scored: list[tuple[int, Incident]] = []
    for incident in incidents:
        if incident.id == target.id:
            continue
        score = 0
        if incident.src_ip and incident.src_ip == target.src_ip:
            score += 3
        if incident.dst_ip and incident.dst_ip == target.dst_ip:
            score += 2
        shared = target_detectors & set(incident.detectors)
        score += len(shared) * 2
        if incident.severity is target.severity:
            score += 1
        if score:
            scored.append((score, incident))
    scored.sort(key=lambda item: (item[0], item[1].updated_at), reverse=True)

    matches = [
        {"score": score, "incident": incident.as_context()}
        for score, incident in scored[: args.limit]
    ]
    if not matches:
        return ToolResult(
            summary=f"No similar incidents found for {target.id}.",
            data={"target": target.as_context(), "matches": []},
        )
    return ToolResult(
        summary=f"{len(matches)} similar incident(s) for {target.id}.",
        data={"target": target.as_context(), "matches": matches},
    )


def _report(incident: Incident, events: list[dict[str, Any]]) -> str:
    lines = [
        f"# Incident report: {incident.id}",
        "",
        f"- Severity: {incident.severity.value}",
        f"- Window: {incident.created_at.isoformat()} to {incident.updated_at.isoformat()}",
        f"- Source: {incident.src_ip or 'unknown'}",
        f"- Destination: {incident.dst_ip or 'unknown'}",
        f"- Detectors: {', '.join(incident.detectors)}",
        f"- Events: {incident.count}",
        "",
        "## Summary",
        "",
        incident.summary,
        "",
        "## Events",
        "",
    ]
    for event in events:
        features = event.get("raw_features") or {}
        lines.append(
            f"- {event.get('timestamp', '?')} `{event.get('detector', '?')}` "
            f"{event.get('severity_hint', '?')}: {features}"
        )
    lines.extend(
        [
            "",
            "## Assessment",
            "",
            "Generated by the read-only defensive agent from stored events. "
            "No response action was taken. Validate the evidence and confirm "
            "host ownership before blocking or isolating anything.",
            "",
        ]
    )
    return "\n".join(lines)


def draft_report(args: DraftReportArgs, ctx: ToolContext) -> ToolResult:
    events = _events(ctx, since_minutes=args.since_minutes, limit=args.limit)
    incidents = build_incidents(
        events,
        window_seconds=ctx.config.agent.incident_window_seconds,
        quiet_seconds=ctx.config.agent.incident_quiet_seconds,
    )
    if args.incident_id:
        target = next(
            (incident for incident in incidents if incident.id == args.incident_id),
            None,
        )
        if target is None:
            return ToolResult(
                summary=f"Incident {args.incident_id!r} was not found.",
                error="incident not found",
                data={"report": ""},
            )
        report = _report(target, events)
        return ToolResult(
            summary=f"Report drafted for incident {target.id}.",
            data={"report": report, "incident": target.as_context()},
        )

    if not incidents:
        report = (
            "# Incident report\n\n"
            f"No events were recorded in the last {args.since_minutes} minute(s). "
            "Start the monitor with `monitor run` and try again.\n"
        )
        return ToolResult(summary="Empty report: no stored events.", data={"report": report})

    sections = [
        "# Defensive incident report",
        "",
        f"Window: last {args.since_minutes} minute(s); "
        f"{len(incidents)} incident(s); {len(events)} event(s).",
        "",
    ]
    for incident in incidents[:10]:
        sections.extend(
            [
                f"## {incident.id} — {incident.severity.value}",
                "",
                incident.summary,
                "",
            ]
        )
    sections.extend(
        [
            "## Assessment",
            "",
            "Generated by the read-only defensive agent from stored events. "
            "No response action was taken. Confirm the evidence before acting.",
            "",
        ]
    )
    return ToolResult(
        summary=f"Report drafted covering {len(incidents)} incident(s).",
        data={
            "report": "\n".join(sections),
            "incidents": [incident.as_context() for incident in incidents[:10]],
        },
    )


__all__ = [
    "DraftReportArgs",
    "FlowSummaryArgs",
    "GetIncidentArgs",
    "ListIncidentsArgs",
    "QueryEventsArgs",
    "SimilarIncidentsArgs",
    "draft_report",
    "flow_summary",
    "get_incident",
    "list_incidents",
    "query_events",
    "similar_incidents",
]
