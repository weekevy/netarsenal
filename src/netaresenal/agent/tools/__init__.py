"""Tool registry construction for agent profiles."""

from __future__ import annotations

from ..models import Risk
from ..registry import ToolRegistry, ToolSpec
from .read import (
    DraftReportArgs,
    FlowSummaryArgs,
    GetIncidentArgs,
    ListIncidentsArgs,
    QueryEventsArgs,
    SimilarIncidentsArgs,
    draft_report,
    flow_summary,
    get_incident,
    list_incidents,
    query_events,
    similar_incidents,
)

_READ_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="query_events",
        description=(
            "Search stored detector events by source IP, destination IP, "
            "detector name, and time window. Use this first to ground an answer."
        ),
        risk=Risk.READ,
        args_model=QueryEventsArgs,
        handler=query_events,
    ),
    ToolSpec(
        name="list_incidents",
        description="List correlated incidents for a time window, newest first.",
        risk=Risk.READ,
        args_model=ListIncidentsArgs,
        handler=list_incidents,
    ),
    ToolSpec(
        name="get_incident",
        description="Fetch one incident and the events that belong to it.",
        risk=Risk.READ,
        args_model=GetIncidentArgs,
        handler=get_incident,
    ),
    ToolSpec(
        name="flow_summary",
        description=(
            "Summarize stored traffic events by detector, severity, top sources, "
            "and top destinations."
        ),
        risk=Risk.READ,
        args_model=FlowSummaryArgs,
        handler=flow_summary,
    ),
    ToolSpec(
        name="similar_incidents",
        description="Find earlier incidents that share hosts or detectors.",
        risk=Risk.READ,
        args_model=SimilarIncidentsArgs,
        handler=similar_incidents,
    ),
    ToolSpec(
        name="draft_report",
        description=(
            "Draft a Markdown incident report from stored evidence. Use it when "
            "the operator asks for a report or a handoff summary."
        ),
        risk=Risk.READ,
        args_model=DraftReportArgs,
        handler=draft_report,
    ),
)


def build_defensive_registry() -> ToolRegistry:
    """Return the M1 read-only tool registry.

    Active response, capture, and engagement tools are deliberately absent;
    they land behind the same registry and policy gate in later milestones.
    """

    registry = ToolRegistry()
    for spec in _READ_TOOLS:
        registry.register(spec)
    return registry


__all__ = ["build_defensive_registry"]
