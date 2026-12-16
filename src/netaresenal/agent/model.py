"""Model adapter for the agent conversation loop.

The agent deliberately uses a plain chat contract plus strict JSON parsing
instead of provider-specific tool-calling APIs. That keeps the same behaviour
across Ollama, OpenAI-compatible servers, and Anthropic.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from ..config.models import AppConfig
from ..llm import LLMClient, build_llm_client


@runtime_checkable
class AgentModel(Protocol):
    """Minimal chat interface the runtime depends on."""

    name: str

    def complete(self, messages: list[dict[str, str]]) -> str:
        """Return the raw model response for one conversation turn."""


class LLMAgentModel:
    """Adapt a configured :class:`LLMClient` to the agent interface."""

    def __init__(self, client: LLMClient) -> None:
        self._client = client
        self.name = client.name

    def complete(self, messages: list[dict[str, str]]) -> str:
        return self._client.chat(messages)

    def close(self) -> None:
        self._client.close()


def build_agent_model(config: AppConfig) -> AgentModel | None:
    """Build the configured provider, or None when analysis is disabled."""

    client = build_llm_client(config)
    if client is None:
        return None
    return LLMAgentModel(client)


__all__ = ["AgentModel", "LLMAgentModel", "build_agent_model"]
