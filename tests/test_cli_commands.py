"""Smoke tests for CLI commands that inspect the host rather than run it.

The host-facing helpers are monkeypatched, so these tests verify wiring,
output, and exit codes without needing root, packet capture, or a radio.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from netaresenal import cli
from netaresenal.capture.interfaces import InterfaceInfo
from netaresenal.cli import app

MONITOR = {"wireless": True, "monitor_mode": True}
MANAGED = {"wireless": True, "monitor_mode": False}


def test_version_prints_the_package_version() -> None:
    from netaresenal import __version__

    result = CliRunner().invoke(app, ["version"])

    assert result.exit_code == 0
    assert result.output.strip() == f"netaresenal {__version__}"


def test_setup_explains_that_it_needs_a_tty(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app, ["setup", "--config", str(tmp_path / "config.yaml")]
    )

    assert result.exit_code == 1
    assert "needs a TTY" in result.output
    assert "netaresenal run" in result.output


def test_shell_explains_that_it_needs_a_tty(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app, ["shell", "--config", str(tmp_path / "config.yaml")]
    )

    assert result.exit_code == 1
    assert "needs a TTY" in result.output


def test_doctor_json_reports_ready_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(cli, "capture_permission_problem", lambda: None)

    result = CliRunner().invoke(app, ["doctor", "--json"])

    assert result.exit_code == 0, result.output
    rows = {row["tool"]: row for row in json.loads(result.stdout)}
    assert {"tshark", "dumpcap", "iw", "capture-permission"} <= set(rows)
    assert all(row["ok"] for row in rows.values())


def test_doctor_json_marks_missing_required_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    monkeypatch.setattr(
        cli, "capture_permission_problem", lambda: "tshark lacks capture capability"
    )

    result = CliRunner().invoke(app, ["doctor", "--json"])

    assert result.exit_code == 1
    rows = {row["tool"]: row for row in json.loads(result.stdout)}
    assert rows["tshark"]["ok"] is False
    assert rows["tshark"]["required"] is True
    assert rows["capture-permission"]["ok"] is False


def test_doctor_accepts_missing_optional_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    required = {"tshark", "dumpcap"}
    monkeypatch.setattr(
        cli.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in required else None,
    )
    monkeypatch.setattr(cli, "capture_permission_problem", lambda: None)

    result = CliRunner().invoke(app, ["doctor"])

    assert result.exit_code == 0, result.output
    assert "Host capture is ready" in result.output
    assert "optional" in result.output


def test_interfaces_lists_state_and_marks_the_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        cli,
        "list_interfaces",
        lambda include_virtual=False: [
            InterfaceInfo(
                "wlx-usb",
                ("192.168.1.20",),
                True,
                is_usb=True,
                usb_name="Realtek 802.11n",
            )
        ],
    )
    monkeypatch.setattr(cli, "interface_wireless_info", lambda name: MONITOR)

    result = CliRunner().invoke(app, ["interfaces"])

    assert result.exit_code == 0, result.output
    assert "wlx-usb" in result.output
    assert "monitor" in result.output
    assert "Realtek" in result.output
    assert "802.11n" in result.output


def test_interfaces_handles_an_empty_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "list_interfaces", lambda include_virtual=False: [])

    result = CliRunner().invoke(app, ["interfaces"])

    assert result.exit_code == 0
    assert "No network interfaces detected" in result.output


def test_monitor_mode_status_reports_mode_and_driver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "interface_wireless_info", lambda name: MONITOR)
    monkeypatch.setattr(cli, "interface_driver", lambda name: "8188eu")

    result = CliRunner().invoke(app, ["monitor-mode", "wlx-usb", "--status"])

    assert result.exit_code == 0, result.output
    assert "wlx-usb" in result.output
    assert "monitor" in result.output
    assert "8188eu" in result.output


def test_monitor_mode_status_rejects_a_wired_interface(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        cli, "interface_wireless_info", lambda name: {"wireless": False, "monitor_mode": False}
    )

    result = CliRunner().invoke(app, ["monitor-mode", "eth0", "--status"])

    assert result.exit_code == 1
    assert "not a wireless interface" in result.output


def test_monitor_mode_toggles_without_root_when_the_helper_succeeds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, bool]] = []
    monkeypatch.setattr(cli, "interface_wireless_info", lambda name: MANAGED)
    monkeypatch.setattr(cli, "find_iw", lambda: "/usr/sbin/iw")

    def fake_set(interface: str, *, enable: bool) -> tuple[bool, str]:
        calls.append((interface, enable))
        return True, f"{interface}: monitor mode enabled"

    monkeypatch.setattr(cli, "set_monitor_mode", fake_set)

    result = CliRunner().invoke(app, ["monitor-mode", "wlx-usb"])

    assert result.exit_code == 0, result.output
    assert calls == [("wlx-usb", True)]
    assert "monitor mode enabled" in result.output


def test_monitor_mode_prints_a_sudo_hint_when_it_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "interface_wireless_info", lambda name: MANAGED)
    monkeypatch.setattr(cli, "find_iw", lambda: "/usr/sbin/iw")
    monkeypatch.setattr(
        cli,
        "set_monitor_mode",
        lambda interface, *, enable: (False, "requires root"),
    )

    result = CliRunner().invoke(app, ["monitor-mode", "wlx-usb", "--off"])

    assert result.exit_code == 1
    assert "requires root" in result.output
    assert "Run with sudo" in result.output
    assert "--off" in result.output


def test_monitor_mode_requires_iw(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "interface_wireless_info", lambda name: MANAGED)
    monkeypatch.setattr(cli, "find_iw", lambda: None)

    result = CliRunner().invoke(app, ["monitor-mode", "wlx-usb"])

    assert result.exit_code == 1
    assert "iw is not installed" in result.output


def _agent_config(tmp_path: Path) -> tuple[Path, Path, Path]:
    from datetime import UTC, datetime, timedelta

    from netaresenal.config.models import Severity
    from netaresenal.detectors.base import Event
    from netaresenal.storage.db import Database

    db_path = tmp_path / "events.db"
    database = Database(db_path)
    database.insert_event(
        Event(
            timestamp=datetime.now(UTC) - timedelta(minutes=5),
            detector="port_scan",
            src_ip="10.0.0.66",
            dst_ip="10.0.0.10",
            severity_hint=Severity.HIGH,
            raw_features={"unique_ports": 25},
        )
    )
    database.close()

    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "\n".join(
            [
                "llm:",
                "  enabled: false",
                "storage:",
                f"  db_path: {db_path}",
                "agent:",
                f"  audit_path: {tmp_path / 'agent_audit.jsonl'}",
            ]
        ),
        encoding="utf-8",
    )
    return config_path, tmp_path / ".env", db_path


def test_agent_status_json_reports_storage(tmp_path: Path) -> None:
    config_path, env_path, db_path = _agent_config(tmp_path)

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "--status",
            "--json",
            "--config",
            str(config_path),
            "--env-file",
            str(env_path),
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["profile"] == "defensive"
    assert payload["events"] == 1
    assert payload["db"] == str(db_path)


def test_agent_incidents_json(tmp_path: Path) -> None:
    config_path, env_path, _ = _agent_config(tmp_path)

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "--incidents",
            "--minutes",
            "60",
            "--json",
            "--config",
            str(config_path),
            "--env-file",
            str(env_path),
        ],
    )

    assert result.exit_code == 0, result.output
    rows = json.loads(result.stdout)
    assert len(rows) == 1
    assert rows[0]["src_ip"] == "10.0.0.66"
    assert rows[0]["detectors"] == ["port_scan"]


def test_agent_report_prints_markdown(tmp_path: Path) -> None:
    config_path, env_path, _ = _agent_config(tmp_path)

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "--report",
            "--minutes",
            "60",
            "--config",
            str(config_path),
            "--env-file",
            str(env_path),
        ],
    )

    assert result.exit_code == 0, result.output
    output = " ".join(result.stdout.split())
    assert "# Defensive incident report" in output
    assert "No response action was taken" in output


def test_agent_question_uses_local_fallback_without_provider(tmp_path: Path) -> None:
    config_path, env_path, _ = _agent_config(tmp_path)

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "what happened?",
            "--config",
            str(config_path),
            "--env-file",
            str(env_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "No LLM provider is configured" in result.stdout
    assert "port_scan" in result.stdout


def test_agent_without_arguments_prints_usage(tmp_path: Path) -> None:
    config_path, env_path, _ = _agent_config(tmp_path)

    result = CliRunner().invoke(
        app,
        ["agent", "--config", str(config_path), "--env-file", str(env_path)],
    )

    assert result.exit_code == 2
    assert "usage: netaresenal agent" in result.output
