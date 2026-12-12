"""Router admin access detector and gateway auto-detection tests."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from netaresenal.capture import network
from netaresenal.capture.network import (
    _freq_to_channel,
    _parse_airodump_csv,
    _parse_iw_scan,
    default_gateway,
    ensure_monitor_driver,
    gateway_for_interface,
    interface_driver,
    interface_wireless_info,
    passive_scan,
    scan_access_points,
    set_channel,
    set_monitor_mode,
    usb_device_id,
)
from netaresenal.capture.packet_parser import Packet
from netaresenal.config.models import Severity
from netaresenal.detectors import router_admin
from netaresenal.detectors.router_admin import RouterAdminDetector

PARAMS = {
    "router_admin_ip": "192.168.1.1",
    "router_admin_ports": "22,23,80,443,8080,8443",
    "router_admin_min_attempts": 1,
}


def packet(**overrides: object) -> Packet:
    values: dict[str, object] = {
        "timestamp": 0.0,
        "src_ip": "192.168.1.50",
        "dst_ip": "192.168.1.1",
        "protocol": "TCP",
        "dst_port": 80,
        "length": 500,
        "info": "POST /login.cgi HTTP/1.1",
        "http_method": "POST",
        "http_uri": "/login.cgi",
    }
    values.update(overrides)
    return Packet(**values)  # type: ignore[arg-type]


def detector(**params: object) -> RouterAdminDetector:
    merged = {**PARAMS, **params}
    return RouterAdminDetector(
        rule_name="router-test", severity=Severity.CRITICAL, params=merged
    )


def test_router_admin_login_is_critical() -> None:
    events = detector().analyze([packet(timestamp=1.0), packet(timestamp=1.5)])

    assert len(events) == 1
    event = events[0]
    assert event.detector == "router_admin"
    assert event.severity_hint is Severity.CRITICAL
    assert event.raw_features["router_ip"] == "192.168.1.1"
    assert event.raw_features["attempts"] == 2
    assert event.raw_features["login_attempts"] == 2
    assert "/login.cgi" in event.raw_features["paths"]


def test_non_admin_port_is_ignored() -> None:
    events = detector().analyze([packet(dst_port=53, info="DNS query")])

    assert events == []


def test_router_source_is_ignored() -> None:
    events = detector().analyze([packet(src_ip="192.168.1.1")])

    assert events == []


def test_gateway_for_interface_is_auto_detected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(*args: object, **kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(
            stdout="default via 192.168.100.1 dev wlx306893553503 proto dhcp\n"
        )

    monkeypatch.setattr(network.subprocess, "run", fake_run)
    assert gateway_for_interface("wlx306893553503") == "192.168.100.1"


def test_gateway_is_auto_detected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(router_admin, "default_gateway", lambda: "10.0.0.1")
    auto = RouterAdminDetector(
        rule_name="router-test",
        severity=Severity.CRITICAL,
        params={"router_admin_ip": ""},
    )

    events = auto.analyze([packet(dst_ip="10.0.0.1")])

    assert len(events) == 1
    assert events[0].raw_features["router_ip"] == "10.0.0.1"


def test_default_gateway_parses_ip_route(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args: object, **kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(stdout="default via 192.168.1.1 dev wlp4s0\n")

    monkeypatch.setattr(network.subprocess, "run", fake_run)
    assert default_gateway() == "192.168.1.1"


def test_default_gateway_handles_missing_command(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args: object, **kwargs: object) -> SimpleNamespace:
        raise OSError("ip not found")

    monkeypatch.setattr(network.subprocess, "run", fake_run)
    assert default_gateway() is None


def test_interface_wireless_info_managed_mode(tmp_path: Path) -> None:
    iface = tmp_path / "wlx1"
    iface.mkdir()
    (iface / "wireless").mkdir()
    (iface / "type").write_text("1\n")  # ARPHRD_ETHER -> managed Wi-Fi

    info = interface_wireless_info("wlx1", sysfs_base=tmp_path)

    assert info == {"wireless": True, "monitor_mode": False}


def test_interface_wireless_info_monitor_mode(tmp_path: Path) -> None:
    iface = tmp_path / "wlan0mon"
    iface.mkdir()
    (iface / "wireless").mkdir()
    (iface / "type").write_text("803\n")  # ARPHRD_IEEE80211_RADIOTAP

    info = interface_wireless_info("wlan0mon", sysfs_base=tmp_path)

    assert info == {"wireless": True, "monitor_mode": True}


def test_interface_wireless_info_wired(tmp_path: Path) -> None:
    iface = tmp_path / "eth0"
    iface.mkdir()
    (iface / "type").write_text("1\n")

    info = interface_wireless_info("eth0", sysfs_base=tmp_path)

    assert info == {"wireless": False, "monitor_mode": False}


def test_interface_wireless_info_missing(tmp_path: Path) -> None:
    info = interface_wireless_info("ghost0", sysfs_base=tmp_path)

    assert info == {"wireless": False, "monitor_mode": False}


def test_interface_wireless_info_is_cached_until_cleared(tmp_path: Path) -> None:
    iface = tmp_path / "wlx1"
    iface.mkdir()
    (iface / "wireless").mkdir()
    (iface / "type").write_text("1\n")
    network.clear_wireless_info_cache()

    assert interface_wireless_info("wlx1", sysfs_base=tmp_path)["monitor_mode"] is False

    (iface / "type").write_text("803\n")
    assert interface_wireless_info("wlx1", sysfs_base=tmp_path)["monitor_mode"] is False

    network.clear_wireless_info_cache()
    assert interface_wireless_info("wlx1", sysfs_base=tmp_path)["monitor_mode"] is True


def test_interface_driver_resolves_symlink(tmp_path: Path) -> None:
    net = tmp_path / "net" / "wlx1"
    (net / "device").mkdir(parents=True)
    driver_dir = tmp_path / "drv" / "rtl8xxxu"
    driver_dir.mkdir(parents=True)
    (net / "device" / "driver").symlink_to(driver_dir)

    assert interface_driver("wlx1", sysfs_base=tmp_path / "net") == "rtl8xxxu"


def test_interface_driver_missing(tmp_path: Path) -> None:
    assert interface_driver("ghost0", sysfs_base=tmp_path) is None


def test_usb_device_id_resolves_device(tmp_path: Path) -> None:
    net = tmp_path / "net" / "wlx1"
    net.mkdir(parents=True)
    usb = tmp_path / "usb" / "1-2:1.0"
    usb.mkdir(parents=True)
    (net / "device").symlink_to(usb)

    assert usb_device_id("wlx1", sysfs_base=tmp_path / "net") == "1-2:1.0"


def test_ensure_monitor_driver_already_preferred(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(network, "interface_driver", lambda iface: "8188eu")
    monkeypatch.setattr(network, "_run_root", lambda *a, **k: None)

    ok, message = ensure_monitor_driver("wlx1")

    assert ok
    assert "already uses" in message


def test_ensure_monitor_driver_switches_driver(monkeypatch: pytest.MonkeyPatch) -> None:
    state = {"driver": "rtl8xxxu"}
    monkeypatch.setattr(network, "interface_driver", lambda iface: state["driver"])
    monkeypatch.setattr(network, "usb_device_id", lambda iface: "1-2:1.0")
    monkeypatch.setattr(network.time, "sleep", lambda seconds: None)

    ran: list[tuple[list[str], str | None]] = []

    def fake_run(command: list[str], *, stdin: str | None = None) -> SimpleNamespace:
        ran.append((command, stdin))
        if command and command[-1].endswith("/bind"):
            state["driver"] = "8188eu"
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(network, "_run_root", fake_run)

    ok, message = ensure_monitor_driver("wlx1")

    assert ok
    assert "switched" in message
    assert any(command[0] == "modprobe" for command, _ in ran)
    assert any(command[-1].endswith("/unbind") for command, _ in ran)
    assert any(command[-1].endswith("/bind") for command, _ in ran)


def test_set_monitor_mode_enables_after_driver(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(network, "find_iw", lambda: "/sbin/iw")
    monkeypatch.setattr(network, "ensure_monitor_driver", lambda iface: (True, "ok"))
    monkeypatch.setattr(network.os, "geteuid", lambda: 0)

    ran: list[list[str]] = []

    def fake_run(command: list[str], *, stdin: str | None = None) -> SimpleNamespace:
        ran.append(command)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(network, "_run_root", fake_run)

    ok, message = set_monitor_mode("wlx1", enable=True)

    assert ok
    assert "monitor mode enabled" in message
    assert ran == [
        ["ip", "link", "set", "wlx1", "down"],
        ["/sbin/iw", "dev", "wlx1", "set", "type", "monitor"],
        ["ip", "link", "set", "wlx1", "up"],
    ]


def test_set_monitor_mode_reports_root_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(network, "find_iw", lambda: "/sbin/iw")
    monkeypatch.setattr(network, "ensure_monitor_driver", lambda iface: (True, "ok"))
    monkeypatch.setattr(network.os, "geteuid", lambda: 1000)

    def fake_run(command: list[str], *, stdin: str | None = None) -> SimpleNamespace:
        return SimpleNamespace(returncode=1, stdout="", stderr="sudo: a password is required")

    monkeypatch.setattr(network, "_run_root", fake_run)

    ok, message = set_monitor_mode("wlx1", enable=True)

    assert not ok
    assert "requires root" in message


def test_freq_to_channel() -> None:
    assert _freq_to_channel(2412) == 1
    assert _freq_to_channel(2437) == 6
    assert _freq_to_channel(2472) == 13
    assert _freq_to_channel(2484) == 14
    assert _freq_to_channel(5180) == 36
    assert _freq_to_channel(9999) is None


def test_parse_iw_scan() -> None:
    output = """\
BSS 00:11:22:33:44:55(on wlp4s0)
\tfreq: 2437
\tbeacon interval: 100 TUs
\tsignal: -43.00 dBm
\tInformation elements from Probe Response frame:
\tSSID: HomeWifi
\tDS Parameter set: channel 6

BSS aa:bb:cc:dd:ee:ff(on wlp4s0)
\tfreq: 5180
\tsignal: -60.00 dBm
\tSSID: Office5G
\tprimary channel: 36
"""

    aps = _parse_iw_scan(output)

    assert len(aps) == 2
    first, second = aps
    assert first["bssid"] == "00:11:22:33:44:55"
    assert first["ssid"] == "HomeWifi"
    assert first["channel"] == 6
    assert first["freq"] == 2437
    assert first["signal"] == -43.0
    assert second["bssid"] == "aa:bb:cc:dd:ee:ff"
    assert second["ssid"] == "Office5G"
    assert second["channel"] == 36


def test_parse_iw_scan_hidden_ssid() -> None:
    output = """\
BSS 00:11:22:33:44:55(on wlp4s0)
\tfreq: 2412
\tSSID:
"""

    aps = _parse_iw_scan(output)

    assert len(aps) == 1
    assert aps[0]["ssid"] == "<hidden>"
    assert aps[0]["channel"] == 1


def test_scan_access_points_requires_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(network, "find_iw", lambda: "/sbin/iw")
    monkeypatch.setattr(network.os, "geteuid", lambda: 1000)

    def fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(returncode=1, stdout="", stderr="sudo: a password is required")

    monkeypatch.setattr(network, "_run_root", fake_run)

    aps, error = scan_access_points("wlx1")

    assert aps == []
    assert error is not None
    assert "requires root" in error


def test_set_channel_success(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(network, "find_iw", lambda: "/sbin/iw")
    monkeypatch.setattr(network.os, "geteuid", lambda: 0)
    ran: list[list[str]] = []

    def fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
        ran.append(command)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(network, "_run_root", fake_run)

    ok, message = set_channel("wlx1", 6)

    assert ok
    assert "channel 6" in message
    assert ran == [["/sbin/iw", "dev", "wlx1", "set", "channel", "6"]]


def test_parse_airodump_csv() -> None:
    output = (
        "BSSID, First time seen, Last time seen, channel, Speed, Privacy, "
        "Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, "
        "ESSID, Key\n"
        "AA:BB:CC:DD:EE:FF, 2026-12-02 10:00:00, 2026-12-02 10:00:10, 6, 130, "
        "WPA2, CCMP, PSK, -45, 100, 0, 0.0.0.0, 8, HomeWifi,\n"
        "11:22:33:44:55:66, 2026-12-02 10:00:00, 2026-12-02 10:00:10, 11, 130, "
        "OPN, , , -60, 80, 0, 0.0.0.0, 5, OpenNet,\n"
        "Station MAC, First time seen, Last time seen, Power, # packets, "
        "BSSID, Probed ESSIDs\n"
    )

    aps = _parse_airodump_csv(output)

    assert len(aps) == 2
    first, second = aps
    assert first["bssid"] == "AA:BB:CC:DD:EE:FF"
    assert first["ssid"] == "HomeWifi"
    assert first["channel"] == 6
    assert first["signal"] == -45.0
    assert second["bssid"] == "11:22:33:44:55:66"
    assert second["ssid"] == "OpenNet"
    assert second["channel"] == 11


def test_parse_airodump_csv_hidden_ssid() -> None:
    output = (
        "BSSID, First time seen, Last time seen, channel, Speed, Privacy, "
        "Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, "
        "ESSID, Key\n"
        "AA:BB:CC:DD:EE:FF, 2026-12-02 10:00:00, 2026-12-02 10:00:10, 1, 130, "
        "WPA2, CCMP, PSK, -50, 10, 0, 0.0.0.0, 0, ,\n"
    )

    aps = _parse_airodump_csv(output)

    assert len(aps) == 1
    assert aps[0]["ssid"] == "<hidden>"
    assert aps[0]["channel"] == 1


def test_passive_scan_requires_airodump(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(network, "find_airodump", lambda: None)

    aps, error = passive_scan("wlx1")

    assert aps == []
    assert error is not None
    assert "airodump-ng" in error
