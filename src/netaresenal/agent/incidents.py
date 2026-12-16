"""Correlate stored events into incidents for the read-only agent.

Incidents are built on demand from the events table. M0 created the table but
nothing writes to it yet; keeping correlation pure means the monitor stays
unchanged and the agent can still reason over stored telemetry.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ..config.models import Severity, max_severity

DEFAULT_WINDOW_SECONDS = 120.0
DEFAULT_QUIET_SECONDS = 30.0


class Incident(BaseModel):
    """A time-bounded cluster of events sharing a source/destination pair."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    created_at: datetime
    updated_at: datetime
    severity: Severity
    detectors: list[str] = Field(default_factory=list)
    src_ip: str | None = None
    dst_ip: str | None = None
    summary: str = Field(min_length=1)
    count: int = Field(ge=1)
    event_ids: list[str] = Field(default_factory=list)

    def as_context(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value or "").strip()
        if not text:
            return datetime.now(UTC)
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def _incident_id(src: str, dst: str, start: datetime) -> str:
    seed = f"{src}|{dst}|{start.isoformat()}"
    return hashlib.sha1(seed.encode("utf-8")).hexdigest()[:12]


def _summary(events: list[dict[str, Any]], src: str, dst: str) -> str:
    detectors = sorted({str(event.get("detector") or "unknown") for event in events})
    names = " + ".join(detectors)
    return (
        f"{len(events)} {names} event(s) involving {src} and {dst}; "
        f"first seen {events[0].get('timestamp', '?')}, "
        f"last seen {events[-1].get('timestamp', '?')}."
    )


def build_incidents(
    events: list[dict[str, Any]],
    *,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    quiet_seconds: float = DEFAULT_QUIET_SECONDS,
) -> list[Incident]:
    """Group events by host pair and time proximity, newest incident first.

    A new incident starts when the same source/destination pair goes quiet for
    longer than ``quiet_seconds`` or when the cluster exceeds
    ``window_seconds``. The grouping is deterministic for a fixed event set.
    """

    if not events:
        return []

    parsed: list[tuple[datetime, dict[str, Any]]] = []
    for event in events:
        try:
            parsed.append((_parse_timestamp(event.get("timestamp")), event))
        except ValueError:
            continue
    parsed.sort(key=lambda item: item[0])

    open_groups: dict[tuple[str, str], list[tuple[datetime, dict[str, Any]]]] = {}
    incidents: list[Incident] = []

    def flush(key: tuple[str, str]) -> None:
        group = open_groups.pop(key, [])
        if not group:
            return
        start = group[0][0]
        end = group[-1][0]
        raw_events = [event for _, event in group]
        severities = [str(event.get("severity_hint") or "low") for event in raw_events]
        detectors = sorted(
            {str(event.get("detector") or "unknown") for event in raw_events}
        )
        src, dst = key
        incidents.append(
            Incident(
                id=_incident_id(src, dst, start),
                created_at=start,
                updated_at=end,
                severity=max_severity(*severities),
                detectors=detectors,
                src_ip=None if src == "-" else src,
                dst_ip=None if dst == "-" else dst,
                summary=_summary(raw_events, src, dst),
                count=len(raw_events),
                event_ids=[str(event.get("id") or "") for event in raw_events],
            )
        )

    for moment, event in parsed:
        src = str(event.get("src_ip") or "-")
        dst = str(event.get("dst_ip") or "-")
        key = (src, dst)
        group = open_groups.get(key)
        if group is not None:
            last = group[-1][0]
            too_quiet = (moment - last).total_seconds() > quiet_seconds
            too_long = (moment - group[0][0]).total_seconds() > window_seconds
            if too_quiet or too_long:
                flush(key)
                group = None
        if group is None:
            group = []
            open_groups[key] = group
        group.append((moment, event))

    for key in list(open_groups):
        flush(key)

    incidents.sort(key=lambda incident: incident.updated_at, reverse=True)
    return incidents


def filter_incidents(
    incidents: list[Incident], *, since: datetime | None = None
) -> list[Incident]:
    """Drop incidents that ended before ``since``."""

    if since is None:
        return incidents
    cutoff = since.astimezone(UTC)
    return [incident for incident in incidents if incident.updated_at >= cutoff]


def since_from_minutes(minutes: int) -> datetime:
    """Return a UTC cutoff for a positive number of minutes."""

    return datetime.now(UTC) - timedelta(minutes=max(1, minutes))


__all__ = [
    "DEFAULT_QUIET_SECONDS",
    "DEFAULT_WINDOW_SECONDS",
    "Incident",
    "build_incidents",
    "filter_incidents",
    "since_from_minutes",
]
