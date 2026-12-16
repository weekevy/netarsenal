"""Read-only agent tool tests against a temporary SQLite database."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from netaresenal.agent.audit import AuditSink
from netaresenal.agent.models import Risk, SessionState
from netaresenal.agent.tools import build_defensive_registry
from netaresenal.agent.tools.base import ToolContext
from netaresenal.agent.tools.read import (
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
from netaresenal.config.models import AppConfig, Severity
from netaresenal.detectors.base import Event
from netaresenal.storage.db import Database


@pytest.fixture()
def db(tmp_path: Path) -> Iterator[Database]:
    database = Database(tmp_path / "events.db")
    now = datetime.now(UTC)
    rows = [
        Event(
            timestamp=now - timedelta(minutes=30),
            detector="port_scan",
            src_ip="10.0.0.66",
            dst_ip="10.0.0.10",
            severity_hint=Severity.HIGH,
            raw_features={"unique_ports": 25},
        ),
        Event(
            timestamp=now - timedelta(minutes=30) + timedelta(seconds=10),
            detector="dns_tunnel",
            src_ip="10.0.0.66",
            dst_ip="10.0.0.10",
            severity_hint=Severity.CRITICAL,
            raw_features={"high_entropy_queries": 12},
        ),
        Event(
            timestamp=now - timedelta(minutes=10),
            detector="beaconing",
            src_ip="10.0.0.20",
            dst_ip="203.0.113.9",
            severity_hint=Severity.MEDIUM,
            raw_features={"beacons": 8},
        ),
    ]
    for row in rows:
        database.insert_event(row)
    yield database
    database.close()


def context(db: Database, tmp_path: Path) -> ToolContext:
    return ToolContext(
        config=AppConfig(),
        db=db,
        audit=AuditSink(tmp_path / "audit.jsonl"),
        session=SessionState(),
    )


def test_registry_exposes_only_read_tools() -> None:
    registry = build_defensive_registry()

    assert registry.names() == (
        "draft_report",
        "flow_summary",
        "get_incident",
        "list_incidents",
        "query_events",
        "similar_incidents",
    )
    for name in registry.names():
        spec = registry.require(name)
        assert spec.risk is Risk.READ
        assert spec.handler is not None
        assert spec.args_model is not None


def test_query_events_empty_result(db: Database, tmp_path: Path) -> None:
    result = query_events(
        QueryEventsArgs(src_ip="192.0.2.99"), context(db, tmp_path)
    )

    assert result.ok
    assert result.data["events"] == []
    assert "No events matched" in result.summary


def test_query_events_filters_by_host_and_detector(
    db: Database, tmp_path: Path
) -> None:
    result = query_events(
        QueryEventsArgs(src_ip="10.0.0.66", detector="port_scan"),
        context(db, tmp_path),
    )

    assert result.ok
    events = result.data["events"]
    assert len(events) == 1
    assert events[0]["detector"] == "port_scan"
    assert events[0]["raw_features"]["unique_ports"] == 25


def test_query_events_honours_time_window(db: Database, tmp_path: Path) -> None:
    result = query_events(
        QueryEventsArgs(since_minutes=15), context(db, tmp_path)
    )

    assert len(result.data["events"]) == 1
    assert result.data["events"][0]["detector"] == "beaconing"


def test_list_and_get_incident(db: Database, tmp_path: Path) -> None:
    ctx = context(db, tmp_path)
    listed = list_incidents(ListIncidentsArgs(since_minutes=60), ctx)

    assert listed.ok
    incidents = listed.data["incidents"]
    assert len(incidents) == 2
    first = incidents[0]

    fetched = get_incident(
        GetIncidentArgs(incident_id=first["id"], since_minutes=60), ctx
    )
    assert fetched.ok
    assert fetched.data["incident"]["id"] == first["id"]
    assert fetched.data["events"]


def test_get_incident_missing_returns_error(db: Database, tmp_path: Path) -> None:
    result = get_incident(
        GetIncidentArgs(incident_id="deadbeef", since_minutes=60),
        context(db, tmp_path),
    )

    assert not result.ok
    assert result.error == "incident not found"
    assert "not found" in result.summary


def test_flow_summary_aggregates_sources(db: Database, tmp_path: Path) -> None:
    result = flow_summary(FlowSummaryArgs(since_minutes=60), context(db, tmp_path))

    assert result.ok
    assert result.data["total"] == 3
    assert result.data["by_detector"]["port_scan"] == 1
    assert result.data["by_severity"]["critical"] == 1
    assert result.data["top_sources"][0]["ip"] == "10.0.0.66"
    assert result.data["top_sources"][0]["events"] == 2


def test_similar_incidents_reports_no_peer(db: Database, tmp_path: Path) -> None:
    ctx = context(db, tmp_path)
    incidents = list_incidents(ListIncidentsArgs(since_minutes=60), ctx).data[
        "incidents"
    ]
    target = next(
        incident
        for incident in incidents
        if incident["src_ip"] == "10.0.0.66"
    )

    result = similar_incidents(
        SimilarIncidentsArgs(incident_id=target["id"], since_minutes=60), ctx
    )

    assert result.ok
    assert result.data["matches"] == []
    assert "No similar incidents" in result.summary


def test_draft_report_contains_incidents_and_caveat(
    db: Database, tmp_path: Path
) -> None:
    result = draft_report(DraftReportArgs(since_minutes=60), context(db, tmp_path))

    assert result.ok
    report = result.data["report"]
    assert "# Defensive incident report" in report
    assert "No response action was taken" in report
    assert "port_scan" in report


def test_draft_report_without_events(db: Database, tmp_path: Path) -> None:
    result = draft_report(
        DraftReportArgs(since_minutes=1, incident_id="missing"),
        context(db, tmp_path),
    )

    assert not result.ok
    assert result.error == "incident not found"


def test_tool_result_message_is_bounded(db: Database, tmp_path: Path) -> None:
    result = query_events(QueryEventsArgs(since_minutes=60), context(db, tmp_path))

    message = result.as_message(max_chars=80)
    assert len(message) <= 80 + len("...[truncated]")
