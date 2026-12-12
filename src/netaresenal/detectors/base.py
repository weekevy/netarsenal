"""Detector base class and the structured Event model."""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field

from ..capture.packet_parser import Packet
from ..config.models import Severity


class Event(BaseModel):
    """A deterministic detection result, before LLM analysis."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    detector: str
    src_ip: str | None = None
    dst_ip: str | None = None
    severity_hint: Severity
    raw_features: dict[str, Any] = Field(default_factory=dict)


class Detector(ABC):
    """Base class for pure-ish window detectors.

    Detectors receive an immutable snapshot of a packet window in timestamp
    order and return zero or more Events.  They may keep small bounded
    baselines between windows (traffic_spike, arp_spoof), but must never touch
    global state.
    """

    name: ClassVar[str] = "base"

    def __init__(
        self,
        *,
        rule_name: str,
        severity: Severity,
        params: Mapping[str, Any] | None = None,
    ) -> None:
        self.rule_name = rule_name
        self.severity = severity
        self.params: dict[str, Any] = dict(params or {})

    def param(self, key: str, default: Any) -> Any:
        return self.params.get(key, default)

    def _packets(self, window: Sequence[Packet]) -> list[Packet]:
        """Return the window in capture order.

        ``Monitor`` sorts each window once before it reaches the detectors, so
        this helper only materializes the sequence and never re-sorts it.
        """
        return list(window)

    def _event(
        self,
        *,
        timestamp: float | None,
        src_ip: str | None,
        dst_ip: str | None,
        features: dict[str, Any],
    ) -> Event:
        when = (
            datetime.fromtimestamp(timestamp, tz=UTC)
            if timestamp is not None
            else datetime.now(UTC)
        )
        payload = dict(features)
        payload.setdefault("rule", self.rule_name)
        return Event(
            timestamp=when,
            detector=self.name,
            src_ip=src_ip,
            dst_ip=dst_ip,
            severity_hint=self.severity,
            raw_features=payload,
        )

    @abstractmethod
    def analyze(self, window: Sequence[Packet]) -> list[Event]:
        """Analyze one packet window and return detected events."""
