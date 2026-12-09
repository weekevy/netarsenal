"""Physical/USB network interface discovery with no third-party dependencies."""

from __future__ import annotations

import re
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

_INTERFACE_CACHE_TTL_SECONDS = 2.0
_interface_cache: dict[bool, tuple[float, tuple["InterfaceInfo", ...]]] = {}
_interface_cache_lock = threading.Lock()


def clear_interface_cache() -> None:
    """Drop cached interface lists (tests, or after a driver rebind)."""

    with _interface_cache_lock:
        _interface_cache.clear()


@dataclass(frozen=True, slots=True)
class InterfaceInfo:
    name: str
    addresses: tuple[str, ...]
    is_default: bool
    is_usb: bool = False
    usb_name: str = ""
    is_physical: bool = True


def _address_map() -> dict[str, tuple[str, ...]]:
    try:
        result = subprocess.run(
            ["ip", "-o", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    addresses: dict[str, list[str]] = {}
    for line in result.stdout.splitlines():
        match = re.match(r"^\d+:\s+(\S+)\s+inet6?\s+(\S+)", line)
        if match:
            addresses.setdefault(match.group(1), []).append(match.group(2))
    return {name: tuple(values) for name, values in addresses.items()}


def _default_interface() -> str | None:
    try:
        result = subprocess.run(
            ["ip", "route", "get", "1.1.1.1"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r"\bdev\s+(\S+)", result.stdout)
    return match.group(1) if match else None


_VIRTUAL_PREFIXES = (
    "lo",
    "docker",
    "br-",
    "veth",
    "virbr",
    "vmnet",
    "tun",
    "tap",
    "wg",
    "tailscale",
    "zt",
    "utun",
    "awdl",
    "llw",
    "anpi",
    "ap",
    "bridge",
    "bond",
    "dummy",
    "ifb",
    "macvlan",
    "ipvlan",
    "gretap",
    "erspan",
    "nlmon",
    "vxlan",
    "geneve",
    "bareudp",
    "xfrm",
)


def _is_physical_interface(
    interface: str, sysfs: Path = Path("/sys/class/net")
) -> bool:
    """Return True for internal or USB-backed physical interfaces."""

    if interface == "lo":
        return False
    if sysfs.exists():
        path = sysfs / interface
        # PCI/USB devices expose a device symlink. Monitor-mode Wi-Fi
        # interfaces created by airmon-ng expose phy80211 instead.
        return (path / "device").exists() or (path / "phy80211").exists()
    return not interface.startswith(_VIRTUAL_PREFIXES)


def _usb_adapter_name(interface: str, sysfs: Path = Path("/sys/class/net")) -> str:
    """Return a USB adapter description for an interface, or an empty string."""

    device = sysfs / interface / "device"
    if not device.exists():
        return ""
    try:
        current = device.resolve()
    except OSError:
        return ""

    def read(path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    for candidate in (current, *current.parents):
        if not (candidate / "idVendor").exists():
            continue
        manufacturer = read(candidate / "manufacturer")
        product = read(candidate / "product")
        label = " ".join(part for part in (manufacturer, product) if part)
        if label:
            return label
        vendor = read(candidate / "idVendor")
        product_id = read(candidate / "idProduct")
        if vendor and product_id:
            return f"USB {vendor}:{product_id}"
        return "USB network adapter"
    return ""


def list_interfaces(*, include_virtual: bool = False) -> list[InterfaceInfo]:
    """Enumerate physical/USB interfaces and their addresses.

    Loopback, Docker bridges, veth pairs, VPN tunnels, and other virtual
    interfaces are hidden unless ``include_virtual`` is true.

    The result is cached briefly because the shell and preflight checks ask
    for the same list several times, and discovery runs ``ip`` subprocesses.
    """

    now = time.monotonic()
    with _interface_cache_lock:
        cached = _interface_cache.get(include_virtual)
        if cached is not None and now - cached[0] < _INTERFACE_CACHE_TTL_SECONDS:
            return list(cached[1])

    try:
        names = [name for _, name in socket.if_nameindex()]
    except OSError:
        names = []
    addresses = _address_map()
    default = _default_interface()
    result: list[InterfaceInfo] = []
    for name in names:
        usb_name = _usb_adapter_name(name)
        physical = _is_physical_interface(name)
        if not physical and not include_virtual:
            continue
        result.append(
            InterfaceInfo(
                name=name,
                addresses=addresses.get(name, ()),
                is_default=(name == default),
                is_usb=bool(usb_name),
                usb_name=usb_name,
                is_physical=physical,
            )
        )
    result.sort(key=lambda info: (not info.is_default, info.name))
    with _interface_cache_lock:
        _interface_cache[include_virtual] = (now, tuple(result))
    return result
