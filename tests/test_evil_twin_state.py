"""Event-driven Evil Twin state machine tests."""

from __future__ import annotations

import threading

import pytest

from netaresenal.evil_twin.state import (
    EvilTwinEvent,
    EvilTwinState,
    InvalidTransition,
    StateMachine,
    StateTimeout,
    StopRequested,
)


def test_happy_path_reaches_credential_capture() -> None:
    machine = StateMachine()

    assert machine.emit(EvilTwinEvent.START) is EvilTwinState.RECON
    assert machine.emit(EvilTwinEvent.AP_ENABLED) is EvilTwinState.AP_UP
    assert machine.emit(EvilTwinEvent.START_DEAUTH) is EvilTwinState.DEAUTH_LOOP
    assert machine.emit(EvilTwinEvent.CLIENT_CONNECTED) is EvilTwinState.CLIENT_ASSOC
    assert machine.emit(EvilTwinEvent.DHCP_LEASED) is EvilTwinState.CLIENT_ASSOC
    assert machine.emit(EvilTwinEvent.REDIRECT_INSTALLED) is EvilTwinState.CLIENT_ASSOC
    assert machine.emit(EvilTwinEvent.PORTAL_READY) is EvilTwinState.PORTAL_ACTIVE
    assert machine.emit(EvilTwinEvent.CREDENTIAL_RECEIVED) is EvilTwinState.CRED_CAPTURED
    assert machine.emit(EvilTwinEvent.STOP_REQUESTED) is EvilTwinState.TEARDOWN
    assert machine.emit(EvilTwinEvent.CLEANUP_DONE) is EvilTwinState.TEARDOWN


def test_pmkid_capture_path_skips_deauth_state() -> None:
    machine = StateMachine()
    machine.emit(EvilTwinEvent.START)
    machine.emit(EvilTwinEvent.PMKID_CAPTURED)

    assert machine.state is EvilTwinState.CLIENT_ASSOC
    assert machine.emit(EvilTwinEvent.PORTAL_READY) is EvilTwinState.PORTAL_ACTIVE


def test_invalid_transition_is_rejected() -> None:
    machine = StateMachine()
    with pytest.raises(InvalidTransition):
        machine.emit(EvilTwinEvent.CREDENTIAL_RECEIVED)

    machine.emit(EvilTwinEvent.START)
    with pytest.raises(InvalidTransition):
        machine.emit(EvilTwinEvent.START_DEAUTH)


def test_failure_from_any_live_state_enters_error() -> None:
    for setup_events in (
        (),
        (EvilTwinEvent.START,),
        (EvilTwinEvent.START, EvilTwinEvent.AP_ENABLED),
    ):
        machine = StateMachine()
        for event in setup_events:
            machine.emit(event)
        assert machine.emit(EvilTwinEvent.FAILED, detail="boom") is EvilTwinState.ERROR
        assert machine.last_error == "boom"
        assert machine.emit(EvilTwinEvent.CLEANUP_DONE) is EvilTwinState.TEARDOWN


def test_wait_for_consumes_a_previously_seen_event() -> None:
    machine = StateMachine()
    machine.emit(EvilTwinEvent.START)
    machine.emit(EvilTwinEvent.AP_ENABLED)

    machine.wait_for(EvilTwinEvent.AP_ENABLED, timeout=0.01)


def test_wait_for_times_out_without_sleep_polling() -> None:
    machine = StateMachine()
    with pytest.raises(StateTimeout):
        machine.wait_for(EvilTwinEvent.START, timeout=0.01)


def test_wait_for_honours_the_stop_event() -> None:
    machine = StateMachine()
    stop = threading.Event()
    stop.set()

    with pytest.raises(StopRequested):
        machine.wait_for(EvilTwinEvent.START, timeout=1.0, stop_event=stop)
