"""Explicit event-driven state machine for Evil Twin orchestration.

Transitions are triggered by real tool events (hostapd/dnsmasq log lines,
process exits, portal POSTs) and hard timeouts. Nothing in this module waits
with a blind ``time.sleep()``.
"""

from __future__ import annotations

import threading
import time
from enum import StrEnum
from typing import Final

from ..errors import EvilTwinError


class EvilTwinState(StrEnum):
    """Lifecycle states for one Evil Twin session."""

    IDLE = "idle"
    RECON = "recon"
    AP_UP = "ap_up"
    DEAUTH_LOOP = "deauth_loop"
    CLIENT_ASSOC = "client_assoc"
    PORTAL_ACTIVE = "portal_active"
    CRED_CAPTURED = "cred_captured"
    TEARDOWN = "teardown"
    ERROR = "error"


class EvilTwinEvent(StrEnum):
    """Events that can advance the session state machine."""

    START = "start"
    AP_ENABLED = "ap_enabled"
    PMKID_CAPTURED = "pmkid_captured"
    START_DEAUTH = "start_deauth"
    CLIENT_CONNECTED = "client_connected"
    DHCP_LEASED = "dhcp_leased"
    REDIRECT_INSTALLED = "redirect_installed"
    PORTAL_READY = "portal_ready"
    CREDENTIAL_RECEIVED = "credential_received"
    STOP_REQUESTED = "stop_requested"
    PROCESS_EXITED = "process_exited"
    TIMEOUT = "timeout"
    FAILED = "failed"
    CLEANUP_DONE = "cleanup_done"


class InvalidTransition(EvilTwinError):
    """Raised when an event cannot be applied in the current state."""


class StateTimeout(EvilTwinError):
    """Raised when an expected event does not arrive before its deadline."""


class StopRequested(EvilTwinError):
    """Raised when the operator or a signal requests a clean stop."""


# Stateful transitions. Global failure/stop transitions are applied below.
_TRANSITIONS: Final[dict[tuple[EvilTwinState, EvilTwinEvent], EvilTwinState]] = {
    (EvilTwinState.IDLE, EvilTwinEvent.START): EvilTwinState.RECON,
    (EvilTwinState.RECON, EvilTwinEvent.AP_ENABLED): EvilTwinState.AP_UP,
    (EvilTwinState.RECON, EvilTwinEvent.PMKID_CAPTURED): EvilTwinState.CLIENT_ASSOC,
    (EvilTwinState.AP_UP, EvilTwinEvent.PMKID_CAPTURED): EvilTwinState.CLIENT_ASSOC,
    (EvilTwinState.AP_UP, EvilTwinEvent.START_DEAUTH): EvilTwinState.DEAUTH_LOOP,
    (EvilTwinState.DEAUTH_LOOP, EvilTwinEvent.CLIENT_CONNECTED): EvilTwinState.CLIENT_ASSOC,
    (EvilTwinState.CLIENT_ASSOC, EvilTwinEvent.DHCP_LEASED): EvilTwinState.CLIENT_ASSOC,
    (EvilTwinState.CLIENT_ASSOC, EvilTwinEvent.REDIRECT_INSTALLED): EvilTwinState.CLIENT_ASSOC,
    (EvilTwinState.CLIENT_ASSOC, EvilTwinEvent.PORTAL_READY): EvilTwinState.PORTAL_ACTIVE,
    (EvilTwinState.PORTAL_ACTIVE, EvilTwinEvent.CREDENTIAL_RECEIVED): EvilTwinState.CRED_CAPTURED,
    (EvilTwinState.CRED_CAPTURED, EvilTwinEvent.CREDENTIAL_RECEIVED): EvilTwinState.CRED_CAPTURED,
}

_GLOBAL_TERMINAL_EVENTS: Final[dict[EvilTwinEvent, EvilTwinState]] = {
    EvilTwinEvent.STOP_REQUESTED: EvilTwinState.TEARDOWN,
    EvilTwinEvent.PROCESS_EXITED: EvilTwinState.ERROR,
    EvilTwinEvent.TIMEOUT: EvilTwinState.ERROR,
    EvilTwinEvent.FAILED: EvilTwinState.ERROR,
}

_CLEANUP_TRANSITIONS: Final[dict[EvilTwinState, EvilTwinState]] = {
    EvilTwinState.ERROR: EvilTwinState.TEARDOWN,
    EvilTwinState.TEARDOWN: EvilTwinState.TEARDOWN,
}


class StateMachine:
    """Thread-safe state machine with event waiters.

    ``emit`` applies a transition and wakes every ``wait_for`` waiter.
    ``wait_for`` blocks on a condition variable with a real deadline; it never
    polls with fixed sleeps.
    """

    def __init__(self, initial: EvilTwinState = EvilTwinState.IDLE) -> None:
        self._state = initial
        self._condition = threading.Condition()
        self._seen: set[EvilTwinEvent] = set()
        self._history: list[tuple[EvilTwinState, EvilTwinState, EvilTwinEvent, str]] = []
        self._last_error: str | None = None

    @property
    def state(self) -> EvilTwinState:
        with self._condition:
            return self._state

    @property
    def last_error(self) -> str | None:
        with self._condition:
            return self._last_error

    @property
    def history(self) -> tuple[tuple[EvilTwinState, EvilTwinState, EvilTwinEvent, str], ...]:
        with self._condition:
            return tuple(self._history)

    def emit(self, event: EvilTwinEvent, *, detail: str = "") -> EvilTwinState:
        """Apply ``event`` and return the new state.

        Events that do not change state (for example a duplicate DHCPACK) are
        still broadcast to waiters.
        """

        with self._condition:
            current = self._state
            target: EvilTwinState | None = None

            if event is EvilTwinEvent.CLEANUP_DONE:
                target = _CLEANUP_TRANSITIONS.get(current)
                if target is None:
                    raise InvalidTransition(
                        f"cleanup cannot be applied in state {current.value!r}"
                    )
            elif event in _GLOBAL_TERMINAL_EVENTS:
                if current in {EvilTwinState.TEARDOWN}:
                    target = current
                else:
                    target = _GLOBAL_TERMINAL_EVENTS[event]
            else:
                target = _TRANSITIONS.get((current, event))
                if target is None:
                    # Non-transition events are allowed only while a waiter can
                    # consume them; an event with no meaning is a programming
                    # error and should be caught by tests.
                    raise InvalidTransition(
                        f"event {event.value!r} is not valid in state {current.value!r}"
                    )

            if target is not current:
                self._state = target
            if event in {EvilTwinEvent.FAILED, EvilTwinEvent.TIMEOUT, EvilTwinEvent.PROCESS_EXITED}:
                self._last_error = detail or event.value

            self._history.append((current, self._state, event, detail))
            self._seen.add(event)
            self._condition.notify_all()
            return self._state

    def wait_for(
        self,
        event: EvilTwinEvent,
        *,
        timeout: float,
        stop_event: threading.Event | None = None,
    ) -> None:
        """Wait for ``event``, a stop request, failure, or the deadline.

        Raises:
            StateTimeout: when the event does not arrive in time.
            StopRequested: when ``stop_event`` is set or the machine tears down.
            EvilTwinError: when the machine enters the ERROR state.
        """

        deadline = time.monotonic() + max(0.0, timeout)
        with self._condition:
            while event not in self._seen:
                if stop_event is not None and stop_event.is_set():
                    raise StopRequested("operator requested stop")
                if self._state is EvilTwinState.ERROR:
                    raise EvilTwinError(self._last_error or "session entered ERROR")
                if self._state is EvilTwinState.TEARDOWN:
                    raise StopRequested("session is tearing down")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise StateTimeout(
                        f"timed out after {timeout:.1f}s waiting for {event.value}"
                    )
                # A short bounded wait keeps signal-driven stops responsive even
                # though a signal handler cannot safely re-enter this lock.
                self._condition.wait(timeout=min(remaining, 0.2))
            self._seen.discard(event)

    def mark_seen(self, event: EvilTwinEvent) -> None:
        """Record an event without changing state (used by preflight paths)."""

        with self._condition:
            self._seen.add(event)
            self._condition.notify_all()
