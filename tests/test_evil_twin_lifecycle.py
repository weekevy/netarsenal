"""Orchestrator preflight and teardown tests without root or radios."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from netaresenal.config.models import (
    AppConfig,
    EvilTwinConfig,
    EvilTwinTarget,
)
from netaresenal.evil_twin import EvilTwinOptions
from netaresenal.evil_twin.orchestrator import EvilTwinOrchestrator
from netaresenal.evil_twin.state import EvilTwinState


def app_config(tmp_path: Path, *, authorized: bool = True) -> AppConfig:
    return AppConfig(
        evil_twin=EvilTwinConfig(
            authorized=authorized,
            monitor_interface="wlan1",
            ap_interface="wlan2",
            target=EvilTwinTarget(
                bssid="aa:bb:cc:dd:ee:ff",
                ssid="Authorized-Test",
                channel=6,
            ),
            open_xterm=False,
            output_dir=str(tmp_path / "sessions"),
            result_path=str(tmp_path / "evil_twin.jsonl"),
        )
    )


def test_dry_run_passes_without_spawning_anything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orchestrator = EvilTwinOrchestrator(app_config(tmp_path))
    monkeypatch.setattr(orchestrator, "_interface_issues", lambda config: [])
    monkeypatch.setattr(orchestrator, "_tool_issues", lambda config: [])
    monkeypatch.setattr(orchestrator, "_privilege_issues", lambda: [])

    result = orchestrator.dry_run()

    assert result.state is EvilTwinState.IDLE
    assert result.issues == ()
    assert "no tool was spawned" in result.message
    assert not (tmp_path / "sessions").exists()


def test_dry_run_reports_blocking_issues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orchestrator = EvilTwinOrchestrator(app_config(tmp_path))
    monkeypatch.setattr(
        orchestrator,
        "_interface_issues",
        lambda config: ["monitor interface is not in monitor mode"],
    )
    monkeypatch.setattr(orchestrator, "_tool_issues", lambda config: [])
    monkeypatch.setattr(orchestrator, "_privilege_issues", lambda: [])

    result = orchestrator.dry_run()

    assert result.state is EvilTwinState.IDLE
    assert "monitor mode" in result.issues[0]
    assert "blocking issues" in result.message


def test_validate_has_no_authorization_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orchestrator = EvilTwinOrchestrator(app_config(tmp_path, authorized=False))
    monkeypatch.setattr(orchestrator, "_interface_issues", lambda config: [])
    monkeypatch.setattr(orchestrator, "_tool_issues", lambda config: [])
    monkeypatch.setattr(orchestrator, "_privilege_issues", lambda: [])

    assert orchestrator.validate() == []


def test_effective_config_derives_details_from_the_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "netaresenal.evil_twin.orchestrator.autodetect_interfaces",
        lambda monitor, ap: (monitor or "wlan9", ap or "wlan8"),
    )
    config = AppConfig(
        evil_twin=EvilTwinConfig(
            open_xterm=False,
            output_dir=str(tmp_path / "sessions"),
            result_path=str(tmp_path / "evil_twin.jsonl"),
        )
    )
    options = EvilTwinOptions(
        bssid="11:22:33:44:55:66", ssid="Cafe Guest", channel=11
    )
    orchestrator = EvilTwinOrchestrator(config, options=options)

    effective = orchestrator._effective_config()

    assert effective.target.bssid == "11:22:33:44:55:66"
    assert effective.target.ssid == "Cafe Guest"
    assert effective.target.channel == 11
    assert effective.portal.server_name == "Cafe Guest"
    assert effective.monitor_interface == "wlan9"
    assert effective.ap_interface == "wlan8"


class _FakeStoppable:
    def __init__(self) -> None:
        self.stopped = False

    def stop(self) -> None:
        self.stopped = True


class _FakeIptables:
    def __init__(self) -> None:
        self.removed = False

    def remove(self) -> None:
        self.removed = True


def test_exception_still_tears_down_processes_rules_and_viewers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orchestrator = EvilTwinOrchestrator(app_config(tmp_path))
    monkeypatch.setattr(orchestrator, "validate", lambda: [])
    monkeypatch.setattr(orchestrator, "_install_signals", lambda: None)
    monkeypatch.setattr(orchestrator, "_restore_signals", lambda: None)

    process = _FakeStoppable()
    viewer = _FakeStoppable()
    tailer = _FakeStoppable()
    iptables = _FakeIptables()

    def fail_session(config: Any) -> None:
        orchestrator._processes.append(process)  # type: ignore[arg-type]
        orchestrator._viewers.append(viewer)  # type: ignore[arg-type]
        orchestrator._tailers.append(tailer)  # type: ignore[arg-type]
        orchestrator._iptables = iptables  # type: ignore[assignment]
        raise RuntimeError("simulated orchestration failure")

    monkeypatch.setattr(orchestrator, "_run_session", fail_session)

    with pytest.raises(RuntimeError, match="simulated"):
        orchestrator.run()

    assert process.stopped is True
    assert viewer.stopped is True
    assert tailer.stopped is True
    assert iptables.removed is True
    assert orchestrator.machine.state is EvilTwinState.TEARDOWN
    assert orchestrator._tempdir is None

    # cleanup is safe to invoke again (finally + atexit/signal ordering).
    orchestrator.cleanup()
