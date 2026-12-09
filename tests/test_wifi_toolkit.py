"""Tests for the active Wi-Fi toolkit helpers."""

from __future__ import annotations

import gzip
import re
from pathlib import Path

import pytest

from netaresenal.capture import wifi_toolkit

SCAN_CSV = (
    "BSSID, First time seen, Last time seen, channel, Speed, Privacy, "
    "Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, "
    "ESSID, Key\n"
    "AA:BB:CC:DD:EE:FF, 2026-12-02 10:00:00, 2026-12-02 10:00:10, 6, 130, "
    "WPA2, CCMP, PSK, -45, 100, 0, 0.0.0.0, 8, HomeWifi,\n"
)


def test_install_hint_maps_missing_tools() -> None:
    hint = wifi_toolkit.install_hint(
        ["iw", "airodump-ng", "aireplay-ng", "aircrack-ng", "lsusb", "modprobe"]
    )

    assert "aircrack-ng" in hint
    assert "iw" in hint
    assert "usbutils" in hint
    assert "kmod" in hint


def test_resolve_wordlist_reports_missing_file(tmp_path: Path) -> None:
    resolved, error = wifi_toolkit.resolve_wordlist(str(tmp_path / "nope.txt"))

    assert resolved is None
    assert "not found" in error


def test_resolve_wordlist_decompresses_gz(tmp_path: Path) -> None:
    archive = tmp_path / "words.txt.gz"
    with gzip.open(archive, "wt", encoding="utf-8") as handle:
        handle.write("password\n123456\n")

    resolved, error = wifi_toolkit.resolve_wordlist(str(archive))

    assert error == ""
    assert resolved == tmp_path / "words.txt"
    assert resolved is not None
    assert resolved.read_text(encoding="utf-8") == "password\n123456\n"


def test_resolve_wordlist_finds_compressed_sibling(tmp_path: Path) -> None:
    archive = tmp_path / "rockyou.txt.gz"
    with gzip.open(archive, "wt", encoding="utf-8") as handle:
        handle.write("secret\n")

    resolved, error = wifi_toolkit.resolve_wordlist(str(tmp_path / "rockyou.txt"))

    assert error == ""
    assert resolved is not None
    assert resolved.read_text(encoding="utf-8") == "secret\n"


def test_output_dir_can_be_overridden(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("NETARESENAL_WIFI_OUTDIR", str(tmp_path / "caps"))

    assert wifi_toolkit.output_dir() == tmp_path / "caps"


def test_default_paths_and_drivers(monkeypatch) -> None:
    monkeypatch.delenv("NETARESENAL_WIFI_USB_ID", raising=False)
    monkeypatch.delenv("NETARESENAL_WIFI_DRIVER", raising=False)
    monkeypatch.delenv("NETARESENAL_WIFI_FALLBACK_DRIVER", raising=False)

    assert wifi_toolkit.usb_id() == "2357:010c"
    assert wifi_toolkit.preferred_driver() == "8188eu"
    assert wifi_toolkit.fallback_driver() == "rtl8xxxu"


def test_xterm_geometry_is_medium_and_right_aligned(monkeypatch) -> None:
    monkeypatch.setattr(wifi_toolkit, "_screen_size", lambda: (1920, 1080))

    assert wifi_toolkit.xterm_geometry() == "100x30-40+60"


def test_xterm_geometry_shrinks_on_small_screens(monkeypatch) -> None:
    monkeypatch.setattr(wifi_toolkit, "_screen_size", lambda: (1024, 600))

    assert wifi_toolkit.xterm_geometry() == "85x25-40+60"


def test_xterm_font_uses_override(monkeypatch) -> None:
    monkeypatch.setenv("NETARESENAL_WIFI_XTERM_FONT", "JetBrains Mono 12")

    assert wifi_toolkit.xterm_font() == ("JetBrains Mono", 12)


def test_xterm_font_caps_auto_detected_size(monkeypatch) -> None:
    monkeypatch.delenv("NETARESENAL_WIFI_XTERM_FONT", raising=False)
    monkeypatch.setattr(
        wifi_toolkit,
        "_find_tool",
        lambda name: "/usr/bin/gsettings" if name == "gsettings" else None,
    )
    monkeypatch.setattr(
        wifi_toolkit, "_quiet_output", lambda *args, **kwargs: "'Ubuntu Mono 16'"
    )

    assert wifi_toolkit.xterm_font() == ("Ubuntu Mono", wifi_toolkit.XTERM_FONT_SIZE)


def test_xterm_font_falls_back_to_monospace(monkeypatch) -> None:
    monkeypatch.delenv("NETARESENAL_WIFI_XTERM_FONT", raising=False)
    monkeypatch.delenv("NETSENTINEL_WIFI_XTERM_FONT", raising=False)
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: None)

    assert wifi_toolkit.xterm_font() == ("Monospace", wifi_toolkit.XTERM_FONT_SIZE)


def test_parse_font_spec_splits_family_and_size() -> None:
    assert wifi_toolkit._parse_font_spec("'Ubuntu Mono 13'") == ("Ubuntu Mono", 13)
    assert wifi_toolkit._parse_font_spec("Monospace") == ("Monospace", None)


def test_xterm_script_uses_a_pty_and_holds_the_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        wifi_toolkit,
        "_find_tool",
        lambda name: "/usr/bin/script" if name == "script" else None,
    )
    log = tmp_path / "tool.log"
    script = wifi_toolkit._xterm_script("echo hello", log)

    assert "/usr/bin/script" in script
    assert "-c 'echo hello'" in script
    assert str(log) in script
    assert "read -r -t 8" in script
    assert "exit $status" in script


def test_xterm_script_keeps_live_output_without_a_pty_helper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: None)
    script = wifi_toolkit._xterm_script("echo hello", tmp_path / "tool.log")

    # Piping would hide full-screen tool output, so the fallback stays direct.
    assert "echo hello" in script
    assert "tee" not in script


def test_clean_tool_output_drops_pty_headers_and_ansi() -> None:
    raw = (
        'Script started on 2026-12-09 [COMMAND="sudo airodump-ng"]\n'
        "\x1b[2J\x1b[H\nsudo: a password is required\r\n"
        'Script done on 2026-12-09 [COMMAND_EXIT_CODE="1"]\n'
    )

    assert wifi_toolkit._clean_tool_output(raw) == "sudo: a password is required"


def test_xterm_scan_available_requires_display(monkeypatch) -> None:
    monkeypatch.setattr(
        wifi_toolkit,
        "_find_tool",
        lambda name: "/usr/bin/xterm" if name == "xterm" else None,
    )
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.delenv("NETARESENAL_WIFI_XTERM", raising=False)
    monkeypatch.delenv("NETSENTINEL_WIFI_XTERM", raising=False)

    assert wifi_toolkit.xterm_scan_available()

    monkeypatch.delenv("DISPLAY")
    assert not wifi_toolkit.xterm_scan_available()


def test_xterm_scan_can_be_disabled(monkeypatch) -> None:
    monkeypatch.setattr(
        wifi_toolkit,
        "_find_tool",
        lambda name: "/usr/bin/xterm" if name == "xterm" else None,
    )
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("NETARESENAL_WIFI_XTERM", "0")

    assert not wifi_toolkit.xterm_scan_available()


def test_scan_uses_popup_when_available(monkeypatch) -> None:
    sentinel = [{"bssid": "AA:BB:CC:DD:EE:FF"}]
    monkeypatch.setattr(wifi_toolkit, "_scan_with_xterm", lambda *a, **k: (sentinel, None))
    monkeypatch.setattr(
        wifi_toolkit, "passive_scan", lambda *a, **k: pytest.fail("headless scan used")
    )

    aps, error = wifi_toolkit.scan("wlan0", seconds=1, popup=True)

    assert error is None
    assert aps == sentinel


def test_scan_falls_back_when_popup_cannot_start(monkeypatch) -> None:
    sentinel = [{"bssid": "AA:BB:CC:DD:EE:FF"}]
    monkeypatch.setattr(wifi_toolkit, "_scan_with_xterm", lambda *a, **k: None)
    monkeypatch.setattr(wifi_toolkit, "passive_scan", lambda *a, **k: (sentinel, None))

    aps, error = wifi_toolkit.scan("wlan0", seconds=1, popup=True)

    assert error is None
    assert aps == sentinel


def test_scan_with_xterm_builds_window_and_parses_csv(
    monkeypatch, tmp_path: Path
) -> None:
    captured: dict[str, object] = {}

    class FakeProcess:
        def __init__(self, command: list[str], **kwargs: object) -> None:
            captured["command"] = command
            script = command[-1]
            write = re.search(r"--write (\S+)", script)
            assert write is not None
            Path(f"{write.group(1)}-01.csv").write_text(SCAN_CSV, encoding="utf-8")

        def wait(self, timeout: int | None = None) -> int:
            return 0

        def terminate(self) -> None:
            pass

    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(wifi_toolkit, "_screen_size", lambda: (1920, 1080))
    monkeypatch.setattr(wifi_toolkit, "xterm_font", lambda: ("Test Mono", 13))
    monkeypatch.setattr(wifi_toolkit, "find_airodump", lambda: "/usr/sbin/airodump-ng")
    monkeypatch.setattr(wifi_toolkit.subprocess, "Popen", FakeProcess)
    monkeypatch.setattr(wifi_toolkit.os, "geteuid", lambda: 0)

    aps, error = wifi_toolkit._scan_with_xterm(
        "wlan0", seconds=7, directory=tmp_path
    )

    assert error is None
    assert [ap["ssid"] for ap in aps] == ["HomeWifi"]
    command = captured["command"]
    assert isinstance(command, list)
    assert command[0] == "/usr/bin/xterm"
    assert command[command.index("-geometry") + 1] == wifi_toolkit.xterm_geometry()
    assert command[command.index("-fs") + 1] == "13"
    assert command[command.index("-fa") + 1] == "Test Mono"
    assert "airodump-ng scan" in command[command.index("-title") + 1]
    assert "timeout -s INT 7" in command[-1]
    assert not list(tmp_path.glob(".netaresenal_scan_*.err"))


def test_scan_with_xterm_reports_root_error(monkeypatch, tmp_path: Path) -> None:
    class FakeProcess:
        def __init__(self, command: list[str], **kwargs: object) -> None:
            script = command[-1]
            log = re.search(r"-c .+ (\S+\.err)$", script, re.MULTILINE)
            assert log is not None
            Path(log.group(1)).write_text(
                "Script started on now\n"
                "sudo: a password is required\n"
                'Script done on now [COMMAND_EXIT_CODE="1"]\n',
                encoding="utf-8",
            )

        def wait(self, timeout: int | None = None) -> int:
            return 1

        def terminate(self) -> None:
            pass

    monkeypatch.setattr(wifi_toolkit, "_find_tool", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(wifi_toolkit, "_screen_size", lambda: (1920, 1080))
    monkeypatch.setattr(wifi_toolkit, "xterm_font", lambda: ("Test Mono", 13))
    monkeypatch.setattr(wifi_toolkit, "find_airodump", lambda: "/usr/sbin/airodump-ng")
    monkeypatch.setattr(wifi_toolkit.subprocess, "Popen", FakeProcess)
    monkeypatch.setattr(wifi_toolkit.os, "geteuid", lambda: 1000)

    aps, error = wifi_toolkit._scan_with_xterm(
        "wlan0", seconds=7, directory=tmp_path
    )

    assert aps == []
    assert error == "requires root; grant sudo access or run as root"



def test_strongest_ap_picks_the_strongest_signal() -> None:
    aps: list[dict[str, object]] = [
        {"ssid": "weak", "signal": -80.0},
        {"ssid": "unknown", "signal": None},
        {"ssid": "strong", "signal": -40.0},
    ]

    assert wifi_toolkit.strongest_ap(aps) == {"ssid": "strong", "signal": -40.0}
    assert wifi_toolkit.strongest_ap([]) is None
