"""Evil Twin orchestration package.

Use this only on networks you own or are explicitly authorized to assess. The
package drives hostapd, dnsmasq, aireplay-ng, iptables, and optional
hcxdumptool; it deliberately does not reimplement 802.11, DHCP, or hostapd
internals in Python.
"""

from __future__ import annotations

from .models import Credential, EvilTwinOptions, EvilTwinResult, TargetAP
from .orchestrator import EvilTwinOrchestrator, autodetect_interfaces, resolve_interfaces
from .state import EvilTwinEvent, EvilTwinState, StateMachine

__all__ = [
    "Credential",
    "EvilTwinEvent",
    "EvilTwinOptions",
    "EvilTwinOrchestrator",
    "EvilTwinResult",
    "EvilTwinState",
    "StateMachine",
    "TargetAP",
    "autodetect_interfaces",
    "resolve_interfaces",
]
