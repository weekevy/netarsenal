"""Tests for the Wi-Fi toolkit's active paths without root or radio hardware.

Every command that would touch the host is replaced with a fake, so these
tests exercise argument building, error mapping, and result parsing only.
"""

from __future__ import annotations

import io
import subprocess
from pathlib import Path

import pytest

from netaresenal.capture import wifi_toolkit

MONITOR = {"wireless": True, "monitor_mode": True}
MANAGED = {"wireless": True, "monitor_mode": False}


def _completed(
    returncode: int = 0, *, stdout: str = "", stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


# -- prepare / restore -----------------------------------------------------


def test_prepare_runs_each_step_in_order(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_toolkit, "missing_dependencies", lambda: [])
    monkeypatch.setattr(
        wifi_toolkit, "check_adapter", lambda interface: (True, "adapter ready")
    )
    monkeypatch.setattr(
        wifi_toolkit, "ensure_monitor_driver", lambda interface, **kwargs: (True, "driver ok")
    )
    monkeypatch.setattr(
        wifi_toolkit,
        "prepare_network_manager",
        lambda interface: (True, "nm released", "yes"),
    )
    monkeypatch.setattr(
        wifi_toolkit, "set_monitor_mode", lambda interface, *, enable: (True, "monitor on")
    )

    ok, message, previous = wifi_toolkit.prepare("wlan0")

    assert ok
    assert message == "adapter ready; nm released; monitor on"
    assert previous == "yes"


def test_prepare_reports_missing_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_toolkit, "missing_dependencies", lambda: ["iw"])

    ok, message, previous = wifi_toolkit.prepare("wlan0")

    assert not ok
    assert "missing tools: iw" in message
    assert "install" in message.lower()
    assert previous == "unknown"


def test_prepare_stops_when_adapter_check_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_toolkit, "missing_dependencies", lambda: [])
    monkeypatch.setattr(
        wifi_toolkit, "check_adapter", lambda interface: (False, "not wireless")
    )
    monkeypatch.setattr(
        wifi_toolkit,
        "ensure_monitor_driver",
        lambda *args, **kwargs: pytest.fail("driver step should not run"),
    )

    ok, message, previous = wifi_toolkit.prepare("wlan0")

    assert not ok
    assert message == "not wireless"
    assert previous == "unknown"


def test_check_adapter_rejects_missing_interface() -> None:
    ok, message = wifi_toolkit.check_adapter("netaresenal-nonexistent0")

    assert not ok
    assert "not found" in message


def test_restore_without_interface_only_restores_network_manager(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        wifi_toolkit, "restore_network_manager", lambda interface, previous: "nm unchanged"
    )

    assert wifi_toolkit.restore("netaresenal-nonexistent0") == "nm unchanged"


def test_restore_network_manager_skips_unknown_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/nmcli")

    assert (
        wifi_toolkit.restore_network_manager("wlan0", "unknown")
        == "NetworkManager state unchanged"
    )


def test_restore_network_manager_reports_root_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/nmcli")
    monkeypatch.setattr(
        wifi_toolkit,
        "_run_root",
        lambda command, **kwargs: _completed(1, stderr="permission denied"),
    )

    assert (
        wifi_toolkit.restore_network_manager("wlan0", "yes")
        == "permission denied"
    )


def test_restore_network_manager_restores_previous_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/nmcli")
    monkeypatch.setattr(
        wifi_toolkit, "_run_root", lambda command, **kwargs: _completed(0)
    )

    assert (
        wifi_toolkit.restore_network_manager("wlan0", "no")
        == "NetworkManager managed=no restored"
    )


# -- channel ---------------------------------------------------------------


def test_set_channel_requires_iw(monkeypatch: pytest.MonkeyPatch) -> None:
    from netaresenal.capture import network as network_module

    monkeypatch.setattr(network_module, "find_iw", lambda: None)

    ok, message = wifi_toolkit.set_channel("wlan0", 6)

    assert not ok
    assert "iw is not installed" in message


def test_set_channel_locks_the_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    from netaresenal.capture import network as network_module

    captured: list[list[str]] = []
    monkeypatch.setattr(network_module, "find_iw", lambda: "/usr/sbin/iw")

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.append(command)
        return _completed(0)

    monkeypatch.setattr(network_module, "_run_root", fake_run)

    ok, message = wifi_toolkit.set_channel("wlan0", 6)

    assert ok
    assert message == "wlan0 locked to channel 6"
    assert captured == [["/usr/sbin/iw", "dev", "wlan0", "set", "channel", "6"]]


def test_set_channel_maps_root_and_generic_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from netaresenal.capture import network as network_module

    monkeypatch.setattr(network_module, "find_iw", lambda: "/usr/sbin/iw")
    monkeypatch.setattr(
        network_module,
        "_run_root",
        lambda command, **kwargs: _completed(1, stderr="Operation not permitted"),
    )
    ok, message = wifi_toolkit.set_channel("wlan0", 6)
    assert not ok
    assert "requires root" in message

    monkeypatch.setattr(
        network_module,
        "_run_root",
        lambda command, **kwargs: _completed(1, stderr="invalid channel"),
    )
    ok, message = wifi_toolkit.set_channel("wlan0", 999)
    assert not ok
    assert message == "invalid channel"


# -- deauth ----------------------------------------------------------------


def test_deauth_requires_aireplay(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: None)

    ok, message = wifi_toolkit.deauth("wlan0", "aa:bb:cc:dd:ee:ff")

    assert not ok
    assert "aireplay-ng is not installed" in message


def test_deauth_requires_monitor_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aireplay-ng")
    monkeypatch.setattr(wifi_toolkit, "interface_wireless_info", lambda name: MANAGED)

    ok, message = wifi_toolkit.deauth("wlan0", "aa:bb:cc:dd:ee:ff")

    assert not ok
    assert "not in monitor mode" in message


def test_deauth_runs_headless_when_no_xterm(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[list[str]] = []
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aireplay-ng")
    monkeypatch.setattr(wifi_toolkit, "interface_wireless_info", lambda name: MONITOR)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: False)

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        captured.append(command)
        return _completed(0)

    monkeypatch.setattr(wifi_toolkit, "_run_root", fake_run)

    ok, message = wifi_toolkit.deauth("wlan0", "aa:bb:cc:dd:ee:ff", count=5)

    assert ok
    assert message == "sent 5 deauth frames to aa:bb:cc:dd:ee:ff"
    assert captured == [
        [
            "/usr/bin/aireplay-ng",
            "--deauth",
            "5",
            "-a",
            "aa:bb:cc:dd:ee:ff",
            "wlan0",
        ]
    ]


def test_deauth_headless_maps_root_and_unknown_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aireplay-ng")
    monkeypatch.setattr(wifi_toolkit, "interface_wireless_info", lambda name: MONITOR)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: False)

    monkeypatch.setattr(
        wifi_toolkit,
        "_run_root",
        lambda command, **kwargs: _completed(1, stderr="sudo: a password is required"),
    )
    ok, message = wifi_toolkit.deauth("wlan0", "aa:bb:cc:dd:ee:ff")
    assert not ok
    assert "requires root" in message

    monkeypatch.setattr(
        wifi_toolkit,
        "_run_root",
        lambda command, **kwargs: _completed(1, stderr="No such device"),
    )
    ok, message = wifi_toolkit.deauth("wlan0", "aa:bb:cc:dd:ee:ff")
    assert not ok
    assert message == "No such device"


def test_deauth_uses_xterm_when_available(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aireplay-ng")
    monkeypatch.setattr(wifi_toolkit, "interface_wireless_info", lambda name: MONITOR)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: True)
    monkeypatch.setattr(wifi_toolkit, "output_dir", lambda: tmp_path / "caps")
    monkeypatch.setattr(wifi_toolkit, "_run_in_xterm", lambda *a, **k: (0, ""))

    ok, message = wifi_toolkit.deauth("wlan0", "aa:bb:cc:dd:ee:ff", count=3)

    assert ok
    assert message == "sent 3 deauth frames to aa:bb:cc:dd:ee:ff"


def test_deauth_xterm_reports_root_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aireplay-ng")
    monkeypatch.setattr(wifi_toolkit, "interface_wireless_info", lambda name: MONITOR)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: True)
    monkeypatch.setattr(
        wifi_toolkit, "_run_in_xterm", lambda *a, **k: (1, "sudo: a password is required")
    )

    ok, message = wifi_toolkit.deauth("wlan0", "aa:bb:cc:dd:ee:ff")

    assert not ok
    assert "requires root" in message


# -- capture ---------------------------------------------------------------


class _FakeProcess:
    """Minimal airodump stand-in that can create its capture file."""

    def __init__(
        self,
        *,
        poll_code: int | None = None,
        stderr: str = "",
    ) -> None:
        self._poll_code = poll_code
        self._terminated = False
        self.stderr = io.StringIO(stderr)

    def poll(self) -> int | None:
        return self._poll_code

    def terminate(self) -> None:
        self._terminated = True
        self._poll_code = 0

    def kill(self) -> None:
        self._poll_code = -9

    def wait(self, timeout: int | None = None) -> int:
        return self._poll_code or 0


def _patch_capture(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    info: dict[str, bool] = MONITOR,
) -> None:
    monkeypatch.setattr(wifi_toolkit, "find_airodump", lambda: "/usr/sbin/airodump-ng")
    monkeypatch.setattr(wifi_toolkit, "interface_wireless_info", lambda name: info)
    monkeypatch.setattr(wifi_toolkit, "set_channel", lambda interface, channel: (True, "ok"))
    monkeypatch.setattr(wifi_toolkit, "output_dir", lambda: tmp_path)
    monkeypatch.setattr(wifi_toolkit, "_timestamp", lambda: "T")


def test_capture_requires_airodump(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_toolkit, "find_airodump", lambda: None)

    path, error = wifi_toolkit.capture_pcap("wlan0", "aa:bb:cc:dd:ee:ff", None)

    assert path is None
    assert "airodump-ng is not installed" in error


def test_capture_requires_monitor_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_toolkit, "find_airodump", lambda: "/usr/sbin/airodump-ng")
    monkeypatch.setattr(wifi_toolkit, "interface_wireless_info", lambda name: MANAGED)

    path, error = wifi_toolkit.capture_handshake("wlan0", "aa:bb:cc:dd:ee:ff", 6)

    assert path is None
    assert "not in monitor mode" in error


def test_capture_headless_returns_the_new_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_capture(monkeypatch, tmp_path)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: False)
    monkeypatch.setattr(wifi_toolkit.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aireplay-ng")

    def fake_spawn(command: list[str]) -> _FakeProcess:
        (tmp_path / "pcap_T-01.cap").write_bytes(b"pcap")
        return _FakeProcess()

    monkeypatch.setattr(wifi_toolkit, "_spawn_root", fake_spawn)
    monkeypatch.setattr(
        wifi_toolkit, "_run_root", lambda command, **kwargs: _completed(0)
    )

    path, error = wifi_toolkit.capture_pcap(
        "wlan0", "aa:bb:cc:dd:ee:ff", 6, seconds=1
    )

    assert error is None
    assert path == tmp_path / "pcap_T-01.cap"


def test_capture_headless_deauths_before_returning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_capture(monkeypatch, tmp_path)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: False)
    monkeypatch.setattr(wifi_toolkit.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aireplay-ng")
    deauth_commands: list[list[str]] = []

    def fake_spawn(command: list[str]) -> _FakeProcess:
        (tmp_path / "handshake_T-01.cap").write_bytes(b"pcap")
        return _FakeProcess()

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        deauth_commands.append(command)
        return _completed(0)

    monkeypatch.setattr(wifi_toolkit, "_spawn_root", fake_spawn)
    monkeypatch.setattr(wifi_toolkit, "_run_root", fake_run)

    path, error = wifi_toolkit.capture_handshake(
        "wlan0", "aa:bb:cc:dd:ee:ff", 6, seconds=1
    )

    assert error is None
    assert path == tmp_path / "handshake_T-01.cap"
    assert deauth_commands and deauth_commands[0][1:3] == ["--deauth", "10"]


def test_capture_headless_reports_immediate_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_capture(monkeypatch, tmp_path)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: False)
    monkeypatch.setattr(
        wifi_toolkit,
        "_spawn_root",
        lambda command: _FakeProcess(
            poll_code=1, stderr="sudo: a password is required"
        ),
    )

    path, error = wifi_toolkit.capture_pcap("wlan0", "aa:bb:cc:dd:ee:ff", None)

    assert path is None
    assert "requires root" in error


def test_capture_xterm_success_and_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_capture(monkeypatch, tmp_path)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: True)

    def fake_xterm(*args: object, **kwargs: object) -> tuple[int, str]:
        (tmp_path / "pcap_T-01.cap").write_bytes(b"pcap")
        return 0, ""

    monkeypatch.setattr(wifi_toolkit, "_run_in_xterm", fake_xterm)
    path, error = wifi_toolkit.capture_pcap("wlan0", "aa:bb:cc:dd:ee:ff", None)
    assert error is None
    assert path == tmp_path / "pcap_T-01.cap"

    monkeypatch.setattr(wifi_toolkit, "_run_in_xterm", lambda *a, **k: (0, ""))
    for candidate in tmp_path.glob("*.cap"):
        candidate.unlink()
    path, error = wifi_toolkit.capture_pcap("wlan0", "aa:bb:cc:dd:ee:ff", None)
    assert path is None
    assert error == "airodump-ng produced no capture file"


def test_capture_xterm_reports_root_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_capture(monkeypatch, tmp_path)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: True)
    monkeypatch.setattr(
        wifi_toolkit, "_run_in_xterm", lambda *a, **k: (1, "sudo: a password is required")
    )

    path, error = wifi_toolkit.capture_pcap("wlan0", "aa:bb:cc:dd:ee:ff", None)

    assert path is None
    assert "requires root" in error


def test_capture_handshake_requires_aireplay_in_xterm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_capture(monkeypatch, tmp_path)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: True)
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: None)

    path, error = wifi_toolkit.capture_handshake("wlan0", "aa:bb:cc:dd:ee:ff", None)

    assert path is None
    assert error == "aireplay-ng is not installed"


# -- crack -----------------------------------------------------------------


def test_crack_requires_aircrack(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: None)

    ok, message, log_path = wifi_toolkit.crack(Path("x.cap"), "words.txt")

    assert not ok
    assert "aircrack-ng is not installed" in message
    assert log_path.name.startswith("crack_")


def test_crack_reports_missing_wordlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aircrack-ng")
    monkeypatch.setattr(wifi_toolkit, "output_dir", lambda: tmp_path)

    ok, message, _log = wifi_toolkit.crack(
        Path("x.cap"), str(tmp_path / "missing.txt")
    )

    assert not ok
    assert "wordlist not found" in message


def test_crack_finds_key_headless(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    words = tmp_path / "words.txt"
    words.write_text("secret\n", encoding="utf-8")
    commands: list[list[str]] = []
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aircrack-ng")
    monkeypatch.setattr(wifi_toolkit, "output_dir", lambda: tmp_path)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: False)

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        return _completed(0, stdout="KEY FOUND! [ secret ]\n")

    monkeypatch.setattr(wifi_toolkit, "_run_root", fake_run)

    ok, message, log_path = wifi_toolkit.crack(
        Path("x.cap"), str(words), bssid="aa:bb:cc:dd:ee:ff"
    )

    assert ok
    assert "KEY FOUND" in message
    assert commands[0][-1] == "x.cap"
    assert "-b" in commands[0]
    assert "KEY FOUND" in log_path.read_text(encoding="utf-8")


def test_crack_reports_no_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    words = tmp_path / "words.txt"
    words.write_text("secret\n", encoding="utf-8")
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aircrack-ng")
    monkeypatch.setattr(wifi_toolkit, "output_dir", lambda: tmp_path)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: False)
    monkeypatch.setattr(
        wifi_toolkit,
        "_run_root",
        lambda command, **kwargs: _completed(0, stdout="Passphrase not in dictionary"),
    )

    ok, message, _log = wifi_toolkit.crack(Path("x.cap"), str(words))

    assert not ok
    assert message == "crack finished without KEY FOUND"


def test_crack_uses_xterm_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    words = tmp_path / "words.txt"
    words.write_text("secret\n", encoding="utf-8")
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aircrack-ng")
    monkeypatch.setattr(wifi_toolkit, "output_dir", lambda: tmp_path)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: True)
    monkeypatch.setattr(
        wifi_toolkit, "_run_in_xterm", lambda *a, **k: (0, "KEY FOUND! [ hunter2 ]")
    )
    monkeypatch.setattr(
        wifi_toolkit,
        "_run_root",
        lambda *a, **k: pytest.fail("headless crack should not run"),
    )

    ok, message, _log = wifi_toolkit.crack(Path("x.cap"), str(words))

    assert ok
    assert "KEY FOUND" in message


def test_crack_maps_command_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    words = tmp_path / "words.txt"
    words.write_text("secret\n", encoding="utf-8")
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: "/usr/bin/aircrack-ng")
    monkeypatch.setattr(wifi_toolkit, "output_dir", lambda: tmp_path)
    monkeypatch.setattr(wifi_toolkit, "xterm_available", lambda: False)

    def boom(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise OSError("aircrack exploded")

    monkeypatch.setattr(wifi_toolkit, "_run_root", boom)

    ok, message, _log = wifi_toolkit.crack(Path("x.cap"), str(words))

    assert not ok
    assert message == "aircrack-ng failed: aircrack exploded"
