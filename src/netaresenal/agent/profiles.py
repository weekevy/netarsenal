"""Built-in agent profiles and their tool allowlists."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from ..config.models import AgentProfile, Autonomy
from ..errors import AgentError

DEFENSIVE_TOOLS: tuple[str, ...] = (
    "query_events",
    "list_incidents",
    "get_incident",
    "flow_summary",
    "pcap_slice",
    "capture_window",
    "similar_incidents",
    "dns_history",
    "block_ip",
    "unblock_ip",
    "notify_operator",
    "draft_report",
)

ENGAGEMENT_TOOLS: tuple[str, ...] = (
    "wifi_recon",
    "wifi_clients",
    "evil_twin_plan",
    "evil_twin_start",
    "evil_twin_status",
    "evil_twin_stop",
    "handshake_capture",
    "wpa_wordlist_crack",
    "draft_report",
)


@dataclass(frozen=True, slots=True)
class ProfileDefinition:
    """One agent profile: which tools exist and what needs approval."""

    name: AgentProfile
    description: str
    tools: tuple[str, ...]
    require_approval: frozenset[str]
    autonomy: Autonomy
    allow_active: bool


DEFENSIVE_PROFILE = ProfileDefinition(
    name=AgentProfile.DEFENSIVE,
    description="Monitor, triage, investigate, and propose bounded responses.",
    tools=DEFENSIVE_TOOLS,
    require_approval=frozenset({"block_ip", "unblock_ip"}),
    autonomy=Autonomy.APPROVE,
    allow_active=False,
)

ENGAGEMENT_PROFILE = ProfileDefinition(
    name=AgentProfile.ENGAGEMENT,
    description="Supervised orchestration inside an authorized engagement scope.",
    tools=ENGAGEMENT_TOOLS,
    require_approval=frozenset(
        {"evil_twin_start", "handshake_capture", "wpa_wordlist_crack"}
    ),
    autonomy=Autonomy.APPROVE,
    allow_active=True,
)

_PROFILES: dict[AgentProfile, ProfileDefinition] = {
    DEFENSIVE_PROFILE.name: DEFENSIVE_PROFILE,
    ENGAGEMENT_PROFILE.name: ENGAGEMENT_PROFILE,
}


def get_profile(profile: AgentProfile | str) -> ProfileDefinition:
    """Return the built-in profile, raising for an unknown name."""

    try:
        key = profile if isinstance(profile, AgentProfile) else AgentProfile(str(profile))
    except ValueError as exc:
        known = ", ".join(item.value for item in _PROFILES)
        raise AgentError(f"unknown agent profile {profile!r}; known profiles: {known}") from exc
    return _PROFILES[key]


def effective_tools(
    profile: ProfileDefinition,
    allowlist: Sequence[str] = (),
) -> frozenset[str]:
    """Return the profile tools, optionally restricted by an operator allowlist.

    The allowlist can only remove tools from the profile. It can never add a
    tool the profile does not define.
    """

    if not allowlist:
        return frozenset(profile.tools)
    allowed = set(allowlist)
    return frozenset(tool for tool in profile.tools if tool in allowed)


__all__ = [
    "DEFENSIVE_PROFILE",
    "DEFENSIVE_TOOLS",
    "ENGAGEMENT_PROFILE",
    "ENGAGEMENT_TOOLS",
    "ProfileDefinition",
    "effective_tools",
    "get_profile",
]
