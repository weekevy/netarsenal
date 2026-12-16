"""Interactive security agent: policy, scope, audit, and tool contracts.

M0 provides the safety foundation only. Tool execution and the conversational
runtime land in later milestones.
"""

from __future__ import annotations

from .audit import AuditSink, read_records, redact, verify_chain
from .models import Approval, PolicyDecision, Proposal, Risk, SessionState, Verdict
from .policy import PolicyEngine
from .profiles import (
    DEFENSIVE_PROFILE,
    ENGAGEMENT_PROFILE,
    ProfileDefinition,
    effective_tools,
    get_profile,
)
from .registry import ToolRegistry, ToolSpec
from .scope import EngagementScope, ScopeLimits, ScopeTargets, load_scope

__all__ = [
    "DEFENSIVE_PROFILE",
    "ENGAGEMENT_PROFILE",
    "Approval",
    "AuditSink",
    "EngagementScope",
    "PolicyDecision",
    "PolicyEngine",
    "ProfileDefinition",
    "Proposal",
    "Risk",
    "ScopeLimits",
    "ScopeTargets",
    "SessionState",
    "ToolRegistry",
    "ToolSpec",
    "Verdict",
    "effective_tools",
    "get_profile",
    "load_scope",
    "read_records",
    "redact",
    "verify_chain",
]
