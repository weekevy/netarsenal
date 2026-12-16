"""Agent profile, registry, domain model, and storage schema tests."""

from __future__ import annotations

import sqlite3
from datetime import UTC
from pathlib import Path

import pytest
from pydantic import ValidationError

from netaresenal.agent.models import Approval, Proposal, Risk, SessionState, Verdict
from netaresenal.agent.profiles import (
    DEFENSIVE_PROFILE,
    ENGAGEMENT_PROFILE,
    effective_tools,
    get_profile,
)
from netaresenal.agent.registry import ToolRegistry, ToolSpec
from netaresenal.config.models import AgentProfile
from netaresenal.errors import AgentError
from netaresenal.storage.db import Database

AGENT_TABLES = {
    "incidents",
    "agent_sessions",
    "agent_messages",
    "agent_proposals",
    "agent_executions",
}


def test_get_profile_accepts_enum_and_string() -> None:
    assert get_profile(AgentProfile.DEFENSIVE) is DEFENSIVE_PROFILE
    assert get_profile("engagement") is ENGAGEMENT_PROFILE


def test_get_profile_rejects_unknown_name() -> None:
    with pytest.raises(AgentError, match="unknown agent profile"):
        get_profile("attacker")


def test_profile_tool_sets_are_disjoint_enough() -> None:
    assert "evil_twin_start" not in DEFENSIVE_PROFILE.tools
    assert "query_events" in DEFENSIVE_PROFILE.tools
    assert "evil_twin_start" in ENGAGEMENT_PROFILE.require_approval
    assert "evil_twin_stop" not in ENGAGEMENT_PROFILE.require_approval


def test_effective_tools_without_allowlist_returns_profile() -> None:
    assert effective_tools(DEFENSIVE_PROFILE) == frozenset(DEFENSIVE_PROFILE.tools)


def test_allowlist_can_only_remove_tools() -> None:
    narrowed = effective_tools(DEFENSIVE_PROFILE, ["query_events", "evil_twin_start"])

    assert narrowed == frozenset({"query_events"})


def test_registry_rejects_duplicate_registration() -> None:
    registry = ToolRegistry()
    spec = ToolSpec("query_events", "read", Risk.READ)
    registry.register(spec)

    with pytest.raises(AgentError, match="already registered"):
        registry.register(spec)


def test_registry_require_raises_for_unknown_tool() -> None:
    registry = ToolRegistry()

    with pytest.raises(AgentError, match="not registered"):
        registry.require("missing")


def test_registry_membership_and_names() -> None:
    registry = ToolRegistry()
    registry.register(ToolSpec("b_tool", "b", Risk.READ))
    registry.register(ToolSpec("a_tool", "a", Risk.READ))

    assert "a_tool" in registry
    assert "missing" not in registry
    assert 1 not in registry
    assert registry.names() == ("a_tool", "b_tool")
    assert len(registry) == 2


def test_proposal_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        Proposal.model_validate({"tool": "query_events", "risk": "read"})


def test_proposal_requires_tool_name() -> None:
    with pytest.raises(ValidationError):
        Proposal.model_validate({"tool": ""})


def test_approval_requires_timezone() -> None:
    with pytest.raises(ValidationError, match="timezone"):
        Approval.model_validate(
            {
                "proposal_id": "p",
                "operator": "dvsys",
                "confirmation": "x",
                "expires_at": "2026-12-31T23:59:59",
            }
        )


def test_approval_converts_to_utc() -> None:
    approval = Approval.model_validate(
        {
            "proposal_id": "p",
            "operator": "dvsys",
            "confirmation": "x",
            "expires_at": "2026-12-31T23:59:59+02:00",
        }
    )

    assert approval.expires_at.tzinfo == UTC
    assert approval.expires_at.hour == 21


def test_session_state_defaults() -> None:
    state = SessionState()

    assert state.steps == 0
    assert state.active_sessions == 0
    assert state.targets == set()
    assert state.started_at.tzinfo is not None


def test_risk_and_verdict_values_are_stable() -> None:
    assert [risk.value for risk in Risk] == [
        "read",
        "reversible",
        "active",
        "destructive",
    ]
    assert [verdict.value for verdict in Verdict] == [
        "allow",
        "approve",
        "dry_run",
        "deny",
    ]


def test_database_creates_agent_tables(tmp_path: Path) -> None:
    path = tmp_path / "events.sqlite"
    database = Database(path)
    database.close()

    with sqlite3.connect(path) as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()

    names = {row[0] for row in rows}
    assert names >= AGENT_TABLES


def test_database_is_stable_when_reopened(tmp_path: Path) -> None:
    path = tmp_path / "events.sqlite"
    Database(path).close()

    Database(path).close()

    with sqlite3.connect(path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'incidents'"
        ).fetchone()
    assert count[0] == 1
