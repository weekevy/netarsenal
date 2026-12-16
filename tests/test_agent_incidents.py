"""Incident correlation tests for the read-only agent."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from netaresenal.agent.incidents import (
    Incident,
    build_incidents,
    filter_incidents,
    since_from_minutes,
)
from netaresenal.config.models import Severity

BASE = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def event(
    event_id: str,
    offset: float,
    *,
    detector: str = "port_scan",
    src: str = "10.0.0.5",
    dst: str = "10.0.0.10",
    severity: str = "high",
) -> dict[str, object]:
    return {
        "id": event_id,
        "timestamp": (BASE + timedelta(seconds=offset)).isoformat(),
        "detector": detector,
        "src_ip": src,
        "dst_ip": dst,
        "severity_hint": severity,
        "raw_features": {},
    }


def test_empty_events_produce_no_incidents() -> None:
    assert build_incidents([]) == []


def test_events_close_in_time_form_one_incident() -> None:
    incidents = build_incidents(
        [
            event("a", 0, detector="port_scan"),
            event("b", 10, detector="dns_tunnel", severity="critical"),
            event("c", 20),
        ],
        window_seconds=120,
        quiet_seconds=30,
    )

    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.count == 3
    assert incident.event_ids == ["a", "b", "c"]
    assert incident.detectors == ["dns_tunnel", "port_scan"]
    assert incident.severity is Severity.CRITICAL
    assert incident.src_ip == "10.0.0.5"
    assert incident.dst_ip == "10.0.0.10"


def test_quiet_gap_starts_a_new_incident() -> None:
    incidents = build_incidents(
        [event("a", 0), event("b", 120)],
        window_seconds=300,
        quiet_seconds=30,
    )

    assert len(incidents) == 2
    assert {incident.event_ids[0] for incident in incidents} == {"a", "b"}


def test_window_limit_splits_a_long_cluster() -> None:
    incidents = build_incidents(
        [event("a", 0), event("b", 40), event("c", 80)],
        window_seconds=60,
        quiet_seconds=60,
    )

    assert len(incidents) == 2
    assert incidents[0].event_ids == ["c"]
    assert incidents[1].event_ids == ["a", "b"]


def test_different_host_pairs_are_separate() -> None:
    incidents = build_incidents(
        [
            event("a", 0, src="10.0.0.5", dst="10.0.0.10"),
            event("b", 5, src="10.0.0.6", dst="10.0.0.10"),
        ]
    )

    assert len(incidents) == 2
    assert incidents[0].updated_at >= incidents[1].updated_at


def test_incident_ids_are_stable_for_the_same_event_set() -> None:
    events = [event("a", 0), event("b", 5)]

    first = build_incidents(events)
    second = build_incidents(list(reversed(events)))

    assert [incident.id for incident in first] == [incident.id for incident in second]


def test_incidents_are_sorted_newest_first() -> None:
    incidents = build_incidents(
        [event("old", 0), event("new", 600)],
        window_seconds=60,
        quiet_seconds=30,
    )

    assert incidents[0].event_ids == ["new"]
    assert incidents[1].event_ids == ["old"]


def test_invalid_timestamp_is_skipped() -> None:
    incidents = build_incidents(
        [
            {**event("a", 0), "timestamp": "not-a-date"},
            event("b", 5),
        ]
    )

    assert [incident.event_ids for incident in incidents] == [["b"]]


def test_missing_hosts_use_placeholders() -> None:
    incidents = build_incidents(
        [
            {
                "id": "a",
                "timestamp": BASE.isoformat(),
                "detector": "beaconing",
                "src_ip": None,
                "dst_ip": None,
                "severity_hint": "medium",
            }
        ]
    )

    assert incidents[0].src_ip is None
    assert incidents[0].dst_ip is None
    assert " - " in incidents[0].summary


def test_filter_incidents_drops_old_entries() -> None:
    incidents = build_incidents([event("a", 0)], window_seconds=60)
    assert filter_incidents(incidents, since=BASE + timedelta(seconds=1)) == []
    assert len(filter_incidents(incidents, since=BASE - timedelta(seconds=1))) == 1


def test_incident_context_is_json_safe() -> None:
    incident = build_incidents([event("a", 0)])[0]

    assert isinstance(incident, Incident)
    payload = incident.as_context()
    assert payload["severity"] == "high"
    assert isinstance(payload["created_at"], str)


def test_since_from_minutes_is_in_the_past() -> None:
    cutoff = since_from_minutes(60)
    assert cutoff < datetime.now(UTC)
