"""Deterministic policy engine tests covering profile, scope, risk, and budgets."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from netaresenal.agent.models import (
    Approval,
    Proposal,
    Risk,
    SessionState,
    Verdict,
)
from netaresenal.agent.policy import PolicyEngine
from netaresenal.agent.profiles import (
    DEFENSIVE_PROFILE,
    ENGAGEMENT_PROFILE,
    ProfileDefinition,
)
from netaresenal.agent.registry import ToolRegistry, ToolSpec
from netaresenal.agent.scope import EngagementScope
from netaresenal.config.models import AgentProfile, Autonomy

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
BSSID = "AA:BB:CC:DD:EE:FF"


def clock() -> datetime:
    return NOW


def build_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(ToolSpec("query_events", "read events", Risk.READ))
    registry.register(ToolSpec("block_ip", "block a host", Risk.REVERSIBLE))
    registry.register(
        ToolSpec(
            "evil_twin_start",
            "start an evil twin",
            Risk.ACTIVE,
            requires_scope=True,
            supports_dry_run=True,
        )
    )
    registry.register(
        ToolSpec("evil_twin_stop", "tear down", Risk.ACTIVE, always_allowed=True)
    )
    registry.register(ToolSpec("wipe_disk", "destructive", Risk.DESTRUCTIVE))
    return registry


def engagement_scope(**overrides: object) -> EngagementScope:
    payload: dict[str, object] = {
        "engagement": "Lab AP validation",
        "authorized_by": "operator",
        "expires": (NOW + timedelta(days=1)).isoformat(),
        "targets": {"bssids": [BSSID]},
        "allowed_attacks": ["evil_twin_start", "evil_twin_stop"],
        "limits": {"max_concurrent_sessions": 1},
    }
    payload.update(overrides)
    return EngagementScope.model_validate(payload)


def engine() -> PolicyEngine:
    return PolicyEngine(build_registry(), clock=clock)


def proposal(tool: str, target: str = "", **args: object) -> Proposal:
    return Proposal(tool=tool, args=dict(args), target=target)


def test_read_tool_is_allowed_in_defensive_profile() -> None:
    decision = engine().evaluate(proposal("query_events"), profile=DEFENSIVE_PROFILE)

    assert decision.verdict is Verdict.ALLOW
    assert decision.risk is Risk.READ


def test_tool_outside_profile_is_denied() -> None:
    decision = engine().evaluate(
        proposal("evil_twin_start", target=BSSID),
        profile=DEFENSIVE_PROFILE,
        scope=engagement_scope(),
    )

    assert decision.verdict is Verdict.DENY
    assert "not available" in decision.reason


def test_operator_allowlist_can_only_narrow() -> None:
    decision = engine().evaluate(
        proposal("block_ip"),
        profile=DEFENSIVE_PROFILE,
        allowed_tools={"query_events"},
    )

    assert decision.verdict is Verdict.DENY
    assert "allowlist" in decision.reason


def test_unregistered_tool_is_denied() -> None:
    profile = ProfileDefinition(
        name=AgentProfile.DEFENSIVE,
        description="test",
        tools=("ghost_tool",),
        require_approval=frozenset(),
        autonomy=Autonomy.APPROVE,
        allow_active=False,
    )

    decision = engine().evaluate(proposal("ghost_tool"), profile=profile)

    assert decision.verdict is Verdict.DENY
    assert "not registered" in decision.reason


def test_destructive_tool_is_never_allowed() -> None:
    profile = ProfileDefinition(
        name=AgentProfile.DEFENSIVE,
        description="test",
        tools=("wipe_disk",),
        require_approval=frozenset(),
        autonomy=Autonomy.APPROVE,
        allow_active=False,
    )

    decision = engine().evaluate(proposal("wipe_disk"), profile=profile)

    assert decision.verdict is Verdict.DENY
    assert "destructive" in decision.reason


def test_active_tool_is_denied_in_defensive_profile() -> None:
    decision = engine().evaluate(
        proposal("evil_twin_start", target=BSSID),
        profile=DEFENSIVE_PROFILE,
        scope=engagement_scope(),
    )

    assert decision.verdict is Verdict.DENY


def test_engagement_profile_requires_scope() -> None:
    decision = engine().evaluate(
        proposal("evil_twin_start", target=BSSID), profile=ENGAGEMENT_PROFILE
    )

    assert decision.verdict is Verdict.DENY
    assert "scope" in decision.reason


def test_engagement_profile_rejects_expired_scope() -> None:
    scope = engagement_scope(
        expires=(NOW - timedelta(seconds=1)).isoformat(),
    )

    decision = engine().evaluate(
        proposal("evil_twin_start", target=BSSID),
        profile=ENGAGEMENT_PROFILE,
        scope=scope,
    )

    assert decision.verdict is Verdict.DENY
    assert "expired" in decision.reason


def test_engagement_profile_rejects_tool_outside_allowed_attacks() -> None:
    scope = engagement_scope(allowed_attacks=["evil_twin_stop"])

    decision = engine().evaluate(
        proposal("evil_twin_start", target=BSSID),
        profile=ENGAGEMENT_PROFILE,
        scope=scope,
    )

    assert decision.verdict is Verdict.DENY
    assert "allowed_attacks" in decision.reason


def test_scope_required_tool_needs_a_target() -> None:
    decision = engine().evaluate(
        proposal("evil_twin_start"),
        profile=ENGAGEMENT_PROFILE,
        scope=engagement_scope(),
    )

    assert decision.verdict is Verdict.DENY
    assert "requires a target" in decision.reason


def test_target_outside_scope_is_denied() -> None:
    decision = engine().evaluate(
        proposal("evil_twin_start", target="11:22:33:44:55:66"),
        profile=ENGAGEMENT_PROFILE,
        scope=engagement_scope(),
    )

    assert decision.verdict is Verdict.DENY
    assert "outside the engagement scope" in decision.reason


def test_active_tool_requires_approval_even_in_scope() -> None:
    decision = engine().evaluate(
        proposal("evil_twin_start", target=BSSID),
        profile=ENGAGEMENT_PROFILE,
        scope=engagement_scope(),
    )

    assert decision.verdict is Verdict.APPROVE
    assert decision.requires_confirmation == BSSID
    assert decision.expires_at == NOW + timedelta(seconds=300)


def test_always_allowed_tool_bypasses_approval() -> None:
    decision = engine().evaluate(
        proposal("evil_twin_stop", target=BSSID),
        profile=ENGAGEMENT_PROFILE,
        scope=engagement_scope(),
    )

    assert decision.verdict is Verdict.ALLOW


def test_reversible_tool_needs_approval_in_defensive_profile() -> None:
    decision = engine().evaluate(proposal("block_ip"), profile=DEFENSIVE_PROFILE)

    assert decision.verdict is Verdict.APPROVE


def test_matching_approval_allows_the_call() -> None:
    item = proposal("evil_twin_start", target=BSSID)
    approval = Approval(
        proposal_id=item.id,
        operator="dvsys",
        confirmation=BSSID.lower(),
        expires_at=NOW + timedelta(seconds=60),
    )

    decision = engine().evaluate(
        item,
        profile=ENGAGEMENT_PROFILE,
        scope=engagement_scope(),
        approval=approval,
    )

    assert decision.verdict is Verdict.ALLOW


def test_approval_for_another_proposal_is_denied() -> None:
    item = proposal("evil_twin_start", target=BSSID)
    approval = Approval(
        proposal_id="other",
        operator="dvsys",
        confirmation=BSSID,
        expires_at=NOW + timedelta(seconds=60),
    )

    decision = engine().evaluate(
        item,
        profile=ENGAGEMENT_PROFILE,
        scope=engagement_scope(),
        approval=approval,
    )

    assert decision.verdict is Verdict.DENY
    assert "does not match" in decision.reason


def test_expired_approval_is_denied() -> None:
    item = proposal("evil_twin_start", target=BSSID)
    approval = Approval(
        proposal_id=item.id,
        operator="dvsys",
        confirmation=BSSID,
        expires_at=NOW - timedelta(seconds=1),
    )

    decision = engine().evaluate(
        item,
        profile=ENGAGEMENT_PROFILE,
        scope=engagement_scope(),
        approval=approval,
    )

    assert decision.verdict is Verdict.DENY
    assert "expired" in decision.reason


def test_approval_confirmation_must_match_target() -> None:
    item = proposal("evil_twin_start", target=BSSID)
    approval = Approval(
        proposal_id=item.id,
        operator="dvsys",
        confirmation="11:22:33:44:55:66",
        expires_at=NOW + timedelta(seconds=60),
    )

    decision = engine().evaluate(
        item,
        profile=ENGAGEMENT_PROFILE,
        scope=engagement_scope(),
        approval=approval,
    )

    assert decision.verdict is Verdict.DENY
    assert "confirmation" in decision.reason


def test_step_budget_is_enforced() -> None:
    decision = engine().evaluate(
        proposal("query_events"),
        profile=DEFENSIVE_PROFILE,
        session=SessionState(started_at=NOW, steps=12),
    )

    assert decision.verdict is Verdict.DENY
    assert "step budget" in decision.reason


def test_time_budget_is_enforced() -> None:
    decision = engine().evaluate(
        proposal("query_events"),
        profile=DEFENSIVE_PROFILE,
        session=SessionState(started_at=NOW - timedelta(seconds=400)),
        max_session_seconds=300,
    )

    assert decision.verdict is Verdict.DENY
    assert "time budget" in decision.reason


def test_concurrent_active_sessions_are_capped() -> None:
    decision = engine().evaluate(
        proposal("evil_twin_start", target=BSSID),
        profile=ENGAGEMENT_PROFILE,
        scope=engagement_scope(),
        session=SessionState(started_at=NOW, active_sessions=1),
    )

    assert decision.verdict is Verdict.DENY
    assert "active sessions" in decision.reason


def test_suggest_autonomy_downgrades_write_actions_to_dry_run() -> None:
    decision = engine().evaluate(
        proposal("block_ip"),
        profile=DEFENSIVE_PROFILE,
        autonomy=Autonomy.SUGGEST,
    )

    assert decision.verdict is Verdict.DRY_RUN


@pytest.mark.parametrize("tool", ["query_events", "block_ip"])
def test_reading_never_needs_scope_in_defensive_profile(tool: str) -> None:
    decision = engine().evaluate(proposal(tool), profile=DEFENSIVE_PROFILE)

    assert decision.verdict is not Verdict.DENY
