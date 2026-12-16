"""Agent configuration model and loader tests."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from netaresenal.config.loader import load_config
from netaresenal.config.models import AgentConfig, AgentProfile, AppConfig, Autonomy


def test_agent_defaults_are_disabled() -> None:
    agent = AgentConfig()

    assert agent.enabled is False
    assert agent.profile is AgentProfile.DEFENSIVE
    assert agent.autonomy is Autonomy.APPROVE
    assert agent.auto_start is False
    assert agent.dry_run_active is True
    assert agent.tool_allowlist == []


def test_app_config_includes_agent_defaults() -> None:
    config = AppConfig()

    assert config.agent.enabled is False
    assert config.agent.scope_file == "config/engagement.yaml"
    assert config.agent.audit_path == "data/agent_audit.jsonl"


def test_agent_rejects_unknown_keys() -> None:
    with pytest.raises(ValidationError):
        AgentConfig.model_validate({"enabled": True, "unknown": True})


def test_agent_rejects_invalid_budget() -> None:
    with pytest.raises(ValidationError):
        AgentConfig.model_validate({"max_steps": 0})
    with pytest.raises(ValidationError):
        AgentConfig.model_validate({"max_session_seconds": 0})


def test_load_config_merges_agent_section(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "agent": {
                    "enabled": True,
                    "profile": "engagement",
                    "autonomy": "suggest",
                    "tool_allowlist": ["wifi_recon"],
                }
            }
        ),
        encoding="utf-8",
    )

    config = load_config(path, load_env=False)

    assert config.agent.enabled is True
    assert config.agent.profile is AgentProfile.ENGAGEMENT
    assert config.agent.autonomy is Autonomy.SUGGEST
    assert config.agent.tool_allowlist == ["wifi_recon"]


def test_load_config_rejects_unknown_agent_key(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text(
        yaml.safe_dump({"agent": {"enabled": True, "autonomy": "auto_attack"}}),
        encoding="utf-8",
    )

    from netaresenal.errors import ConfigError

    with pytest.raises(ConfigError):
        load_config(path, load_env=False)
