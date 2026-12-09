"""Interface discovery and USB/sysfs classification tests."""

from __future__ import annotations

from pathlib import Path

import pytest

import netaresenal.capture.interfaces as interfaces
from netaresenal.capture.interfaces import (
    InterfaceInfo,
    _is_physical_interface,
    _usb_adapter_name,
    list_interfaces,
)


def test_usb_adapter_name_from_sysfs(tmp_path: Path) -> None:
    sysfs = tmp_path / "net"
    usb_device = tmp_path / "usb" / "1-2"
    usb_device.mkdir(parents=True)
    (usb_device / "idVendor").write_text("0bda\n", encoding="utf-8")
    (usb_device / "idProduct").write_text("8153\n", encoding="utf-8")
    (usb_device / "manufacturer").write_text("Realtek\n", encoding="utf-8")
    (usb_device / "product").write_text("RTL8153 Gigabit Ethernet\n", encoding="utf-8")

    interface_dir = usb_device / "1-2:1.0"
    interface_dir.mkdir()
    interface = sysfs / "usb0"
    interface.mkdir(parents=True)
    (interface / "device").symlink_to(interface_dir)

    assert _usb_adapter_name("usb0", sysfs) == "Realtek RTL8153 Gigabit Ethernet"

    plain = sysfs / "eth0"
    plain.mkdir(parents=True)
    (plain / "device").mkdir()
    assert _usb_adapter_name("eth0", sysfs) == ""


def test_physical_interface_filtering(tmp_path: Path) -> None:
    sysfs = tmp_path / "net"
    (sysfs / "eth0" / "device").mkdir(parents=True)
    (sysfs / "wlan0mon" / "phy80211").mkdir(parents=True)
    (sysfs / "docker0").mkdir(parents=True)
    (sysfs / "lo").mkdir(parents=True)

    assert _is_physical_interface("eth0", sysfs) is True
    assert _is_physical_interface("wlan0mon", sysfs) is True
    assert _is_physical_interface("docker0", sysfs) is False
    assert _is_physical_interface("lo", sysfs) is False


def test_list_interfaces_filters_virtual_and_sorts_default_first(
    monkeypatch: object,
) -> None:
    monkeypatch.setattr(interfaces.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0"), (3, "usb0")])  # type: ignore[attr-defined]
    monkeypatch.setattr(interfaces, "_address_map", lambda: {"eth0": ("192.0.2.10/24",)})  # type: ignore[attr-defined]
    monkeypatch.setattr(interfaces, "_default_interface", lambda: "usb0")  # type: ignore[attr-defined]
    monkeypatch.setattr(interfaces, "_is_physical_interface", lambda name: name != "lo")  # type: ignore[attr-defined]
    monkeypatch.setattr(  # type: ignore[attr-defined]
        interfaces,
        "_usb_adapter_name",
        lambda name: "USB NIC" if name == "usb0" else "",
    )

    result = list_interfaces()

    assert [info.name for info in result] == ["usb0", "eth0"]
    assert result[0] == InterfaceInfo(
        name="usb0",
        addresses=(),
        is_default=True,
        is_usb=True,
        usb_name="USB NIC",
        is_physical=True,
    )
    assert result[1].addresses == ("192.0.2.10/24",)


def test_list_interfaces_can_include_virtual(monkeypatch: object) -> None:
    monkeypatch.setattr(interfaces.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])  # type: ignore[attr-defined]
    monkeypatch.setattr(interfaces, "_address_map", lambda: {})  # type: ignore[attr-defined]
    monkeypatch.setattr(interfaces, "_default_interface", lambda: "eth0")  # type: ignore[attr-defined]
    monkeypatch.setattr(interfaces, "_is_physical_interface", lambda name: name != "lo")  # type: ignore[attr-defined]

    assert [info.name for info in list_interfaces(include_virtual=True)] == ["eth0", "lo"]


def test_list_interfaces_is_cached_until_cleared(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(interfaces.socket, "if_nameindex", lambda: [(1, "eth0")])
    monkeypatch.setattr(interfaces, "_address_map", lambda: calls.append("addrs") or {})
    monkeypatch.setattr(interfaces, "_default_interface", lambda: "eth0")
    monkeypatch.setattr(interfaces, "_is_physical_interface", lambda name: True)
    monkeypatch.setattr(interfaces, "_usb_adapter_name", lambda name: "")
    interfaces.clear_interface_cache()

    first = interfaces.list_interfaces()
    second = interfaces.list_interfaces()

    assert [info.name for info in first] == ["eth0"]
    assert first == second
    assert calls == ["addrs"]

    interfaces.clear_interface_cache()
    interfaces.list_interfaces()

    assert calls == ["addrs", "addrs"]
