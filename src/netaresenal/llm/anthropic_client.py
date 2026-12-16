"""Anthropic Claude Messages API client."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from ..detectors.base import Event
from ..errors import LLMError
from .base import LLMAnalysis, LLMClient, parse_llm_analysis
from .prompts import SYSTEM_PROMPT, build_user_prompt

logger = logging.getLogger(__name__)


class AnthropicClient(LLMClient):
    """Call Anthropic's ``/v1/messages`` endpoint."""

    name = "anthropic"
    api_version = "2023-06-01"

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str,
        model: str,
        timeout: float = 30.0,
        client: httpx.Client | None = None,
    ) -> None:
        super().__init__(timeout)
        if not api_key.strip():
            raise LLMError("ANTHROPIC_API_KEY is not configured")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._headers = {
            "x-api-key": api_key,
            "anthropic-version": self.api_version,
            "content-type": "application/json",
        }
        self._client = client or httpx.Client(timeout=timeout)

    def _payload(self, event: Event) -> dict[str, Any]:
        return {
            "model": self.model,
            "max_tokens": 1024,
            "temperature": 0.2,
            "system": SYSTEM_PROMPT,
            "messages": [{"role": "user", "content": build_user_prompt(event)}],
        }

    def analyze(self, event: Event) -> LLMAnalysis:
        try:
            response = self._client.post(
                f"{self.base_url}/messages",
                headers=self._headers,
                json=self._payload(event),
            )
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            raise LLMError(f"Anthropic request failed ({type(exc).__name__})") from exc

        blocks = data.get("content") if isinstance(data, dict) else None
        if not isinstance(blocks, list):
            raise LLMError("Anthropic returned no content blocks")
        text = "".join(
            str(block.get("text", ""))
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        )
        if not text.strip():
            raise LLMError("Anthropic returned empty content")
        return parse_llm_analysis(text)

    def health_check(self) -> bool:
        try:
            response = self._client.get(f"{self.base_url}/models", headers=self._headers)
            return response.status_code == 200
        except (httpx.HTTPError, httpx.InvalidURL, ValueError):
            return False

    def chat(self, messages: list[dict[str, str]]) -> str:
        system = "\n\n".join(
            message["content"]
            for message in messages
            if message.get("role") == "system" and message.get("content")
        )
        conversation = [
            {"role": message["role"], "content": message["content"]}
            for message in messages
            if message.get("role") in {"user", "assistant"}
        ]
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 1024,
            "temperature": 0.2,
            "messages": conversation,
        }
        if system:
            payload["system"] = system
        try:
            response = self._client.post(
                f"{self.base_url}/messages",
                headers=self._headers,
                json=payload,
            )
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            raise LLMError(f"Anthropic request failed ({type(exc).__name__})") from exc

        blocks = data.get("content") if isinstance(data, dict) else None
        if not isinstance(blocks, list):
            raise LLMError("Anthropic returned no content blocks")
        text = "".join(
            str(block.get("text", ""))
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        )
        if not text.strip():
            raise LLMError("Anthropic returned empty content")
        return text

    def close(self) -> None:
        self._client.close()
