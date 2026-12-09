"""CLI wiring tests for the Evil Twin dry run."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from netaresenal.cli import app
from netaresenal.evil_twin import EvilTwinOrchestrator


def _config(tmp_path: Path, *, authorized: bool = True) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "evil_twin": {
                    "authorized": authorized,
                    "monitor_interface": "wlan1",
                    "ap_interface": "wlan2",
                    "target": {
                        "bssid": "aa:bb:cc:dd:ee:ff",
                        "ssid": "Authorized-Test",
                        "channel": 6,
                    },
                    "open_xterm": False,
                }
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    return path


def _skip_host_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        EvilTwinOrchestrator,
        "_interface_issues",
        lambda self, config, *, probe=True: [],
    )
    monkeypatch.setattr(EvilTwinOrchestrator, "_tool_issues", lambda self, config: [])
    monkeypatch.setattr(
        EvilTwinOrchestrator,
        "_privilege_issues",
        lambda self, *, probe=True: [],
    )


def test_cli_dry_run_passes_without_authorization_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _skip_host_checks(monkeypatch)
    config_path = _config(tmp_path, authorized=False)

    result = CliRunner().invoke(
        app,
        [
            "evil-twin",
            "--dry-run",
            "--config",
            str(config_path),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "dry run passed" in result.output


def test_cli_dry_run_rejects_removed_authorization_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _skip_host_checks(monkeypatch)
    config_path = _config(tmp_path, authorized=False)

    result = CliRunner().invoke(
        app,
        [
            "evil-twin",
            "--dry-run",
            "--i-have-authorization",
            "--config",
            str(config_path),
        ],
    )

    assert result.exit_code != 0
    assert "no such option" in result.output.lower()
