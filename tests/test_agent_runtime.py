"""Agent runtime loop, fallback, budget, and audit tests."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from netaresenal.agent.audit import read_records, verify_chain
from netaresenal.agent.runtime import (
    AgentRuntime,
    parse_agent_response,
)
from netaresenal.config.models import AgentConfig, AgentProfile, AppConfig, Severity
from netaresenal.detectors.base import Event
from netaresenal.errors import AgentError
from netaresenal.storage.db import Database


class ScriptedModel:
    name = "scripted"

    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.calls: list[list[dict[str, str]]] = []

    def complete(self, messages: list[dict[str, str]]) -> str:
        self.calls.append(list(messages))
        if not self.responses:
            return json.dumps({"type": "answer", "text": "done"})
        return self.responses.pop(0)


def seed(path: Path) -> None:
    database = Database(path)
    now = datetime.now(UTC)
    database.insert_event(
        Event(
            timestamp=now - timedelta(minutes=5),
            detector="port_scan",
            src_ip="10.0.0.66",
            dst_ip="10.0.0.10",
            severity_hint=Severity.HIGH,
            raw_features={"unique_ports": 25},
        )
    )
    database.insert_event(
        Event(
            timestamp=now - timedelta(minutes=5) + timedelta(seconds=10),
            detector="dns_tunnel",
            src_ip="10.0.0.66",
            dst_ip="10.0.0.10",
            severity_hint=Severity.CRITICAL,
            raw_features={"high_entropy_queries": 12},
        )
    )
    database.close()


def runtime(
    tmp_path: Path,
    model: ScriptedModel | None,
    *,
    config: AppConfig | None = None,
) -> AgentRuntime:
    return AgentRuntime(
        config=config or AppConfig(),
        model=model,
        db_path=tmp_path / "events.db",
        audit_path=tmp_path / "audit.jsonl",
    )


def test_parse_answer_and_proposal() -> None:
    answer = parse_agent_response('{"type": "answer", "text": "hello"}')
    proposal = parse_agent_response(
        '{"type": "proposal", "tool": "query_events", "args": {}}'
    )

    assert answer.type == "answer"
    assert proposal.type == "proposal"


@pytest.mark.parametrize(
    "payload",
    [
        "not json",
        '{"type": "unknown"}',
        '{"type": "answer", "text": ""}',
        '{"type": "proposal"}',
    ],
)
def test_parse_rejects_invalid_contract(payload: str) -> None:
    with pytest.raises(ValueError):
        parse_agent_response(payload)


def test_runtime_runs_tool_then_answers(tmp_path: Path) -> None:
    seed(tmp_path / "events.db")
    model = ScriptedModel(
        [
            json.dumps(
                {
                    "type": "proposal",
                    "tool": "query_events",
                    "args": {"since_minutes": 60},
                    "why": "ground the answer",
                }
            ),
            json.dumps(
                {"type": "answer", "text": "Two events from 10.0.0.66."}
            ),
        ]
    )
    agent = runtime(tmp_path, model)
    try:
        reply = agent.ask("what happened?")
    finally:
        agent.close()

    assert reply.text == "Two events from 10.0.0.66."
    assert reply.tool_calls == ["query_events"]
    assert reply.steps == 1
    assert not reply.used_fallback
    assert len(model.calls) == 2
    observation = model.calls[1][-1]["content"]
    assert "TOOL RESULT for query_events" in observation
    assert "port_scan" in observation


def test_runtime_rejects_unregistered_tool(tmp_path: Path) -> None:
    seed(tmp_path / "events.db")
    model = ScriptedModel(
        [
            json.dumps(
                {"type": "proposal", "tool": "block_ip", "args": {"target": "10.0.0.66"}}
            ),
            json.dumps({"type": "answer", "text": "I cannot block hosts."}),
        ]
    )
    agent = runtime(tmp_path, model)
    try:
        reply = agent.ask("block it")
    finally:
        agent.close()

    assert reply.tool_calls == []
    assert reply.text == "I cannot block hosts."
    assert "not available" in model.calls[1][-1]["content"]


def test_runtime_rejects_invalid_arguments(tmp_path: Path) -> None:
    seed(tmp_path / "events.db")
    model = ScriptedModel(
        [
            json.dumps(
                {
                    "type": "proposal",
                    "tool": "query_events",
                    "args": {"since_minutes": 0},
                }
            ),
            json.dumps({"type": "answer", "text": "I need a valid window."}),
        ]
    )
    agent = runtime(tmp_path, model)
    try:
        reply = agent.ask("what happened?")
    finally:
        agent.close()

    assert reply.tool_calls == []
    assert "Invalid arguments" in model.calls[1][-1]["content"]


def test_runtime_retries_invalid_json_once(tmp_path: Path) -> None:
    seed(tmp_path / "events.db")
    model = ScriptedModel(
        ["not json", json.dumps({"type": "answer", "text": "recovered"})]
    )
    agent = runtime(tmp_path, model)
    try:
        reply = agent.ask("what happened?")
    finally:
        agent.close()

    assert reply.text == "recovered"
    assert not reply.used_fallback
    assert model.calls[1][-1]["content"].startswith("Your previous response")


def test_runtime_falls_back_after_two_invalid_json(tmp_path: Path) -> None:
    seed(tmp_path / "events.db")
    model = ScriptedModel(["not json", "also not json"])
    agent = runtime(tmp_path, model)
    try:
        reply = agent.ask("what happened?")
        records = read_records(tmp_path / "audit.jsonl")
    finally:
        agent.close()

    assert reply.used_fallback
    assert "Local evidence summary" in reply.text
    assert any(record["event"] == "fallback" for record in records)
    assert verify_chain(records)


def test_runtime_without_model_uses_local_summary(tmp_path: Path) -> None:
    seed(tmp_path / "events.db")
    agent = runtime(tmp_path, None)
    try:
        reply = agent.ask("what happened?")
    finally:
        agent.close()

    assert reply.used_fallback
    assert "No LLM provider is configured" in reply.text
    assert "port_scan" in reply.text
    assert reply.data["incidents"]


def test_runtime_enforces_step_budget(tmp_path: Path) -> None:
    seed(tmp_path / "events.db")
    config = AppConfig(agent=AgentConfig(max_steps=1))
    model = ScriptedModel(
        [
            json.dumps(
                {"type": "proposal", "tool": "query_events", "args": {}}
            )
        ]
    )
    agent = runtime(tmp_path, model, config=config)
    try:
        reply = agent.ask("keep looking")
    finally:
        agent.close()

    assert reply.used_fallback
    assert "step budget" in reply.text
    assert reply.steps == 1


def test_runtime_records_hash_chained_audit(tmp_path: Path) -> None:
    seed(tmp_path / "events.db")
    model = ScriptedModel(
        [
            json.dumps(
                {"type": "proposal", "tool": "query_events", "args": {}}
            ),
            json.dumps({"type": "answer", "text": "done"}),
        ]
    )
    agent = runtime(tmp_path, model)
    try:
        agent.ask("what happened?")
    finally:
        agent.close()

    records = read_records(tmp_path / "audit.jsonl")
    events = [record["event"] for record in records]
    assert events[0] == "session_start"
    assert "proposal" in events
    assert "tool_result" in events
    assert "answer" in events
    assert events[-1] == "session_end"
    assert verify_chain(records)


def test_runtime_report_and_incidents_work_without_model(tmp_path: Path) -> None:
    seed(tmp_path / "events.db")
    agent = runtime(tmp_path, None)
    try:
        report = agent.report(60)
        incidents = agent.list_incidents(60)
    finally:
        agent.close()

    assert "# Defensive incident report" in report
    assert incidents
    assert incidents[0]["count"] == 2


def test_runtime_status_and_tools(tmp_path: Path) -> None:
    agent = runtime(tmp_path, None)
    try:
        status = agent.status()
        tools = agent.tools()
    finally:
        agent.close()

    assert status["profile"] == "defensive"
    assert status["max_steps"] == 12
    assert {tool["name"] for tool in tools} == {
        "draft_report",
        "flow_summary",
        "get_incident",
        "list_incidents",
        "query_events",
        "similar_incidents",
    }
    assert all(tool["risk"] == "read" for tool in tools)


def test_runtime_rejects_engagement_profile(tmp_path: Path) -> None:
    with pytest.raises(AgentError, match="not available in M1"):
        AgentRuntime(
            config=AppConfig(),
            model=None,
            profile=AgentProfile.ENGAGEMENT,
            db_path=tmp_path / "events.db",
            audit_path=tmp_path / "audit.jsonl",
        )


def test_runtime_rejects_empty_question(tmp_path: Path) -> None:
    agent = runtime(tmp_path, None)
    try:
        with pytest.raises(AgentError, match="must not be empty"):
            agent.ask("   ")
    finally:
        agent.close()


def test_runtime_resets_budgets_between_turns(tmp_path: Path) -> None:
    seed(tmp_path / "events.db")
    model = ScriptedModel(
        [
            json.dumps({"type": "answer", "text": "first"}),
            json.dumps(
                {"type": "proposal", "tool": "query_events", "args": {}}
            ),
            json.dumps({"type": "answer", "text": "second"}),
        ]
    )
    agent = runtime(tmp_path, model)
    try:
        agent.ask("first question")
        # Simulate a shell left open longer than the per-turn time budget.
        agent.session.started_at = datetime.now(UTC) - timedelta(hours=1)
        reply = agent.ask("second question")
    finally:
        agent.close()

    assert reply.text == "second"
    assert reply.tool_calls == ["query_events"]
    assert not reply.used_fallback
