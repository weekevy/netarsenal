"""LLM client tests with mocked HTTP transports (no network access)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from netaresenal.config.models import AppConfig, LLMProvider, Secrets, Severity
from netaresenal.detectors.base import Event
from netaresenal.errors import LLMError
from netaresenal.llm import AnthropicClient, build_llm_client, provider_info
from netaresenal.llm.base import (
    LLMAnalysis,
    LLMClient,
    MockLLMClient,
    fallback_analysis,
    parse_llm_analysis,
)
from netaresenal.llm.ollama_client import OllamaClient
from netaresenal.llm.openai_client import OpenAIClient
from netaresenal.llm.prompts import SYSTEM_PROMPT, build_user_prompt

VALID = {
    "severity": "high",
    "category": "port_scan",
    "summary": "A host probed many ports on a single target.",
    "evidence": ["25 unique ports in 2.4 seconds", "SYN-only packets"],
    "recommended_action": "Block the source and verify host ownership.",
    "confidence": 0.82,
}


def make_event() -> Event:
    return Event(
        detector="port_scan",
        src_ip="10.0.0.66",
        dst_ip="10.0.0.10",
        severity_hint=Severity.HIGH,
        raw_features={"unique_ports": 25, "window_seconds": 2.4},
    )


def test_ollama_client_parses_structured_response() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/chat"
        body = json.loads(request.content)
        assert body["format"] == "json"
        assert body["stream"] is False
        assert body["messages"][0]["role"] == "system"
        return httpx.Response(200, json={"message": {"content": json.dumps(VALID)}})

    client = OllamaClient(
        base_url="http://ollama.test",
        model="mistral",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        analysis = client.analyze(make_event())
    finally:
        client.close()

    assert isinstance(analysis, LLMAnalysis)
    assert analysis.severity is Severity.HIGH
    assert analysis.category == "port_scan"
    assert analysis.confidence == pytest.approx(0.82)


def test_openai_client_parses_structured_response() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer sk-test"
        body = json.loads(request.content)
        assert body["response_format"] == {"type": "json_object"}
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(VALID)}}]},
        )

    client = OpenAIClient(
        api_key="sk-test",
        base_url="http://openai.test/v1",
        model="gpt-test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        analysis = client.analyze(make_event())
    finally:
        client.close()

    assert analysis.severity is Severity.HIGH
    assert analysis.recommended_action.startswith("Block")


def test_openai_retries_without_json_mode_on_400() -> None:
    calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        calls.append(body)
        if len(calls) == 1:
            return httpx.Response(400, json={"error": "response_format unsupported"})
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(VALID)}}]})

    client = OpenAIClient(
        api_key="sk-test",
        base_url="http://openai.test/v1",
        model="gpt-test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        analysis = client.analyze(make_event())
    finally:
        client.close()

    assert len(calls) == 2
    assert "response_format" not in calls[1]
    assert analysis.severity is Severity.HIGH


def test_malformed_llm_json_downgrades_to_other_low() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"message": {"content": "this is not JSON"}})

    client = OllamaClient(
        base_url="http://ollama.test",
        model="mistral",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        analysis = client.analyze(make_event())
    finally:
        client.close()

    assert analysis.severity is Severity.LOW
    assert analysis.category == "other"
    assert analysis.confidence == 0.0


def test_code_fenced_json_is_accepted() -> None:
    fenced = "```json\n" + json.dumps(VALID) + "\n```"
    analysis = parse_llm_analysis(fenced)
    assert analysis.severity is Severity.HIGH
    assert analysis.evidence == VALID["evidence"]


def test_invalid_confidence_falls_back() -> None:
    payload = dict(VALID)
    payload["confidence"] = 4.2
    analysis = parse_llm_analysis(json.dumps(payload))
    assert analysis.severity is Severity.LOW
    assert analysis.category == "other"


def test_unknown_category_is_normalized_to_other() -> None:
    payload = dict(VALID)
    payload["category"] = "malware"
    analysis = parse_llm_analysis(json.dumps(payload))
    assert analysis.category == "other"


def test_fallback_analysis_is_conservative() -> None:
    analysis = fallback_analysis("timeout")
    assert analysis.severity is Severity.LOW
    assert analysis.category == "other"
    assert analysis.confidence == 0.0


def test_ollama_health_check() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/tags"
        return httpx.Response(200, json={"models": []})

    client = OllamaClient(
        base_url="http://ollama.test",
        model="mistral",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        assert client.health_check() is True
    finally:
        client.close()


def test_openai_health_check() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/models"
        return httpx.Response(200, json={"data": []})

    client = OpenAIClient(
        api_key="sk-test",
        base_url="http://openai.test/v1",
        model="gpt-test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        assert client.health_check() is True
    finally:
        client.close()


def test_openai_requires_api_key() -> None:
    with pytest.raises(LLMError):
        OpenAIClient(api_key="", base_url="http://openai.test/v1", model="gpt-test")


def test_invalid_provider_url_is_unhealthy_not_fatal() -> None:
    ollama = OllamaClient(base_url="not a url", model="mistral")
    try:
        assert ollama.health_check() is False
    finally:
        ollama.close()

    openai = OpenAIClient(api_key="sk-test", base_url="not a url", model="gpt-test")
    try:
        assert openai.health_check() is False
    finally:
        openai.close()


def test_prompt_contains_schema_and_event_data() -> None:
    event = make_event()
    prompt = build_user_prompt(event)
    assert "EVENT_JSON" in prompt
    assert event.id in prompt
    assert "recommended_action" in SYSTEM_PROMPT
    assert "untrusted data" in SYSTEM_PROMPT.lower()


def test_mock_client_returns_valid_analysis() -> None:
    analysis = MockLLMClient().analyze(make_event())
    assert analysis.severity is Severity.HIGH
    assert analysis.summary.startswith("[mock]")
    assert analysis.confidence == pytest.approx(0.55)


def test_anthropic_client_parses_structured_response() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/messages"
        assert request.headers["x-api-key"] == "sk-ant-test"
        assert request.headers["anthropic-version"] == "2023-06-01"
        body = json.loads(request.content)
        assert body["system"] == SYSTEM_PROMPT
        assert body["messages"][0]["role"] == "user"
        return httpx.Response(
            200,
            json={"content": [{"type": "text", "text": json.dumps(VALID)}]},
        )

    client = AnthropicClient(
        api_key="sk-ant-test",
        base_url="http://anthropic.test/v1",
        model="claude-test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        analysis = client.analyze(make_event())
    finally:
        client.close()

    assert analysis.severity is Severity.HIGH
    assert analysis.category == "port_scan"


def test_anthropic_health_check() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/models"
        return httpx.Response(200, json={"data": []})

    client = AnthropicClient(
        api_key="sk-ant-test",
        base_url="http://anthropic.test/v1",
        model="claude-test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        assert client.health_check() is True
    finally:
        client.close()


def test_build_llm_client_supports_every_provider() -> None:
    cases = [
        (LLMProvider.OLLAMA, Secrets(llm_provider=LLMProvider.OLLAMA), OllamaClient),
        (
            LLMProvider.OPENAI,
            Secrets(llm_provider=LLMProvider.OPENAI, openai_api_key="sk"),
            OpenAIClient,
        ),
        (
            LLMProvider.DEEPSEEK,
            Secrets(llm_provider=LLMProvider.DEEPSEEK, deepseek_api_key="sk"),
            OpenAIClient,
        ),
        (
            LLMProvider.ANTHROPIC,
            Secrets(llm_provider=LLMProvider.ANTHROPIC, anthropic_api_key="sk"),
            AnthropicClient,
        ),
        (
            LLMProvider.CUSTOM,
            Secrets(llm_provider=LLMProvider.CUSTOM, custom_base_url="http://local/v1"),
            OpenAIClient,
        ),
    ]
    for provider, secrets, expected in cases:
        client = build_llm_client(AppConfig(secrets=secrets))
        assert isinstance(client, expected), provider
        if client is not None:
            client.close()


def test_provider_metadata_and_missing_keys() -> None:
    assert provider_info(LLMProvider.DEEPSEEK).requires_key is True
    assert provider_info(LLMProvider.ANTHROPIC).api_style == "anthropic"
    assert provider_info("unknown").provider is LLMProvider.OLLAMA

    missing = Secrets(llm_provider=LLMProvider.ANTHROPIC).missing_for_run(
        llm_enabled=True, alert_channels=[]
    )
    assert "ANTHROPIC_API_KEY" in missing

    custom = Secrets(llm_provider=LLMProvider.CUSTOM).missing_for_run(
        llm_enabled=True, alert_channels=[]
    )
    assert "CUSTOM_API_KEY" not in custom


def test_ollama_chat_returns_raw_content() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/chat"
        body = json.loads(request.content)
        assert body["stream"] is False
        assert body["messages"] == [
            {"role": "system", "content": "be brief"},
            {"role": "user", "content": "status?"},
        ]
        return httpx.Response(200, json={"message": {"content": "all clear"}})

    client = OllamaClient(
        base_url="http://ollama.test",
        model="mistral",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        reply = client.chat(
            [
                {"role": "system", "content": "be brief"},
                {"role": "user", "content": "status?"},
            ]
        )
    finally:
        client.close()

    assert reply == "all clear"


def test_openai_chat_retries_without_json_mode() -> None:
    calls: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/chat/completions"
        body = json.loads(request.content)
        calls.append(body)
        if len(calls) == 1:
            return httpx.Response(422, json={"error": "unsupported"})
        return httpx.Response(
            200, json={"choices": [{"message": {"content": '{"type":"answer"}'}}]}
        )

    client = OpenAIClient(
        api_key="sk-test",
        base_url="http://openai.test/v1",
        model="gpt-test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        reply = client.chat([{"role": "user", "content": "status?"}])
    finally:
        client.close()

    assert len(calls) == 2
    assert "response_format" not in calls[1]
    assert reply == '{"type":"answer"}'


def test_anthropic_chat_splits_system_prompt() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/messages"
        body = json.loads(request.content)
        assert body["system"] == "be brief\n\nalso be kind"
        assert body["messages"] == [
            {"role": "user", "content": "status?"},
            {"role": "assistant", "content": "looking"},
            {"role": "user", "content": "and now?"},
        ]
        return httpx.Response(
            200,
            json={
                "content": [
                    {"type": "text", "text": "ok"},
                    {"type": "tool_use", "text": "ignored"},
                ]
            },
        )

    client = AnthropicClient(
        api_key="sk-ant-test",
        base_url="http://anthropic.test/v1",
        model="claude-test",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        reply = client.chat(
            [
                {"role": "system", "content": "be brief"},
                {"role": "system", "content": "also be kind"},
                {"role": "user", "content": "status?"},
                {"role": "assistant", "content": "looking"},
                {"role": "user", "content": "and now?"},
            ]
        )
    finally:
        client.close()

    assert reply == "ok"


def test_mock_client_chat_returns_json_answer() -> None:
    reply = MockLLMClient().chat([{"role": "user", "content": "hi"}])
    assert json.loads(reply)["type"] == "answer"


def test_base_chat_raises_for_unsupported_provider() -> None:
    class Minimal(LLMClient):
        name = "minimal"

        def analyze(self, event: Event) -> LLMAnalysis:
            return fallback_analysis(event)

        def health_check(self) -> bool:
            return True

    with pytest.raises(LLMError, match="does not support conversational chat"):
        Minimal().chat([{"role": "user", "content": "hi"}])
