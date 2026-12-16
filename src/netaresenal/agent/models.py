"""Agent domain models: risk levels, proposals, approvals, and decisions."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Risk(StrEnum):
    """How much a tool can change the host or the network."""

    READ = "read"
    REVERSIBLE = "reversible"
    ACTIVE = "active"
    DESTRUCTIVE = "destructive"


class Verdict(StrEnum):
    """Policy outcome for one proposed tool call."""

    ALLOW = "allow"
    APPROVE = "approve"
    DRY_RUN = "dry_run"
    DENY = "deny"


class Proposal(BaseModel):
    """One tool call proposed by the model or the operator.

    The risk is deliberately absent: it is derived from the registered tool
    specification, never from model output.
    """

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    tool: str = Field(min_length=1)
    args: dict[str, Any] = Field(default_factory=dict)
    why: str = ""
    target: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class Approval(BaseModel):
    """Explicit operator approval bound to one proposal and target."""

    model_config = ConfigDict(extra="forbid")

    proposal_id: str = Field(min_length=1)
    operator: str = Field(min_length=1)
    confirmation: str
    expires_at: datetime
    single_use: bool = True

    @field_validator("expires_at")
    @classmethod
    def _require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("approval expiry must include a timezone")
        return value.astimezone(UTC)


@dataclass(slots=True)
class SessionState:
    """Live counters used by the policy engine for budgets."""

    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    steps: int = 0
    active_sessions: int = 0
    targets: set[str] = field(default_factory=set)


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """The policy engine's answer for a proposal."""

    verdict: Verdict
    reason: str
    risk: Risk
    requires_confirmation: str = ""
    expires_at: datetime | None = None


__all__ = [
    "Approval",
    "PolicyDecision",
    "Proposal",
    "Risk",
    "SessionState",
    "Verdict",
]
