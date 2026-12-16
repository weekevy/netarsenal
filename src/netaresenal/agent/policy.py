"""Deterministic policy engine for agent proposals.

The model may propose anything, but this module decides whether it is allowed.
Risk comes from the registered tool spec, never from model output.
"""

from __future__ import annotations

from collections.abc import Callable, Collection
from datetime import UTC, datetime, timedelta

from ..config.models import AgentProfile, Autonomy
from .models import Approval, PolicyDecision, Proposal, Risk, SessionState, Verdict
from .profiles import ProfileDefinition
from .registry import ToolRegistry
from .scope import EngagementScope

Clock = Callable[[], datetime]


def _utcnow() -> datetime:
    return datetime.now(UTC)


class PolicyEngine:
    """Evaluate proposals against profile, scope, budgets, and approvals."""

    def __init__(self, registry: ToolRegistry, *, clock: Clock | None = None) -> None:
        self._registry = registry
        self._clock: Clock = clock or _utcnow

    def evaluate(
        self,
        proposal: Proposal,
        *,
        profile: ProfileDefinition,
        autonomy: Autonomy | None = None,
        scope: EngagementScope | None = None,
        session: SessionState | None = None,
        approval: Approval | None = None,
        allowed_tools: Collection[str] | None = None,
        max_steps: int = 12,
        max_session_seconds: float = 300.0,
        approval_ttl_seconds: float = 300.0,
    ) -> PolicyDecision:
        now = self._clock()
        spec = self._registry.get(proposal.tool)

        if proposal.tool not in profile.tools:
            return self._deny(
                f"tool {proposal.tool!r} is not available in the {profile.name.value} profile",
                spec.risk if spec else Risk.READ,
            )
        if allowed_tools is not None and proposal.tool not in allowed_tools:
            return self._deny(
                f"tool {proposal.tool!r} is disabled by the operator allowlist",
                spec.risk if spec else Risk.READ,
            )
        if spec is None:
            return self._deny(
                f"tool {proposal.tool!r} is not registered",
                Risk.READ,
            )
        if spec.risk is Risk.DESTRUCTIVE:
            return self._deny("destructive tools are never allowed", spec.risk)
        if spec.always_allowed:
            return PolicyDecision(
                verdict=Verdict.ALLOW,
                reason=f"tool {proposal.tool!r} is a safety action and always available",
                risk=spec.risk,
            )
        if spec.risk is Risk.ACTIVE and not profile.allow_active:
            return self._deny(
                f"the {profile.name.value} profile does not allow active tools",
                spec.risk,
            )

        if profile.name is AgentProfile.ENGAGEMENT:
            if scope is None:
                return self._deny("the engagement profile needs an engagement scope", spec.risk)
            if not scope.is_active(now):
                return self._deny("the engagement scope has expired", spec.risk)
            if not scope.allows(proposal.tool):
                return self._deny(
                    f"tool {proposal.tool!r} is not in allowed_attacks", spec.risk
                )

        if spec.requires_scope:
            if scope is None:
                return self._deny(
                    f"tool {proposal.tool!r} requires an engagement scope", spec.risk
                )
            if not scope.is_active(now):
                return self._deny("the engagement scope has expired", spec.risk)
            target = proposal.target.strip()
            if not target:
                return self._deny(
                    f"tool {proposal.tool!r} requires a target", spec.risk
                )
            if not scope.contains_target(target):
                return self._deny(
                    f"target {target!r} is outside the engagement scope", spec.risk
                )

        if session is not None:
            if session.steps >= max_steps:
                return self._deny("the session step budget is exhausted", spec.risk)
            started = session.started_at
            if started.tzinfo is None:
                started = started.replace(tzinfo=UTC)
            if (now - started).total_seconds() > max_session_seconds:
                return self._deny("the session time budget is exhausted", spec.risk)
            if (
                spec.risk is Risk.ACTIVE
                and scope is not None
                and session.active_sessions >= scope.limits.max_concurrent_sessions
            ):
                return self._deny(
                    "the engagement already has the maximum number of active sessions",
                    spec.risk,
                )

        effective_autonomy = autonomy or profile.autonomy
        if effective_autonomy is Autonomy.SUGGEST and spec.risk is not Risk.READ:
            return PolicyDecision(
                verdict=Verdict.DRY_RUN,
                reason="suggest mode only runs a dry-run preview",
                risk=spec.risk,
            )

        needs_approval = spec.risk is Risk.ACTIVE or proposal.tool in profile.require_approval
        if needs_approval:
            if approval is None:
                return PolicyDecision(
                    verdict=Verdict.APPROVE,
                    reason=f"tool {proposal.tool!r} requires operator approval",
                    risk=spec.risk,
                    requires_confirmation=proposal.target.strip(),
                    expires_at=now + timedelta(seconds=approval_ttl_seconds),
                )
            if approval.proposal_id != proposal.id:
                return self._deny("approval does not match this proposal", spec.risk)
            if approval.expires_at <= now:
                return self._deny("approval has expired", spec.risk)
            expected = proposal.target.strip().lower()
            if expected and approval.confirmation.strip().lower() != expected:
                return self._deny(
                    "approval confirmation does not match the target", spec.risk
                )

        return PolicyDecision(
            verdict=Verdict.ALLOW,
            reason=f"tool {proposal.tool!r} is allowed",
            risk=spec.risk,
        )

    @staticmethod
    def _deny(reason: str, risk: Risk) -> PolicyDecision:
        return PolicyDecision(verdict=Verdict.DENY, reason=reason, risk=risk)


__all__ = ["PolicyEngine"]
