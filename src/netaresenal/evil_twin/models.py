"""Runtime value objects for an Evil Twin session."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..config.models import EvilTwinStrategy
from .state import EvilTwinEvent, EvilTwinState


@dataclass(frozen=True, slots=True)
class TargetAP:
    """The access point being impersonated."""

    bssid: str
    ssid: str
    channel: int


@dataclass(frozen=True, slots=True)
class Credential:
    """One credential submitted to the captive portal."""

    password: str
    username: str = ""
    client: str = ""
    captured_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def redacted(self) -> str:
        return "***" if self.password else ""

    def to_record(self, *, reveal: bool) -> dict[str, Any]:
        """Serialize for the result sink, redacting unless explicitly allowed."""

        return {
            "captured_at": self.captured_at.isoformat(),
            "client": self.client,
            "username": self.username if reveal else ("***" if self.username else ""),
            "password": self.password if reveal else self.redacted(),
        }


@dataclass(slots=True)
class EvilTwinOptions:
    """Per-run overrides supplied by the CLI or interactive shell."""

    dry_run: bool = False
    probe: bool = False
    monitor_interface: str | None = None
    ap_interface: str | None = None
    bssid: str | None = None
    ssid: str | None = None
    channel: int | None = None
    strategy: EvilTwinStrategy | None = None
    log_credentials: bool | None = None
    open_xterm: bool | None = None
    event_callback: Callable[[EvilTwinState, str], None] | None = None


@dataclass(frozen=True, slots=True)
class TransitionRecord:
    """One state transition included in the final result."""

    previous: EvilTwinState
    current: EvilTwinState
    event: EvilTwinEvent
    detail: str


@dataclass(slots=True)
class EvilTwinResult:
    """Outcome of a dry run or a full orchestration session."""

    state: EvilTwinState
    message: str
    session_dir: Path | None = None
    credentials_captured: int = 0
    credential: Credential | None = None
    pmkid_path: Path | None = None
    history: tuple[TransitionRecord, ...] = ()
    issues: tuple[str, ...] = ()
    error: str | None = None
