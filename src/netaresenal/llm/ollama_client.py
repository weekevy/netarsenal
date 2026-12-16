"""Ollama (local) LLM client."""

from __future__ import annotations

import logging

import httpx

from ..detectors.base import Event
from ..errors import LLMError
from .base import LLMAnalysis, LLMClient, parse_llm_analysis
from .prompts import SYSTEM_PROMPT, build_user_prompt

logger = logging.getLogger(__name__)


class OllamaClient(LLMClient):
    """Call Ollama's /api/chat endpoint with JSON mode enabled."""

    name = "ollama"

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        timeout: float = 30.0,
        client: httpx.Client | None = None,
    ) -> None:
        super().__init__(timeout)
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._client = client or httpx.Client(timeout=timeout)

    def analyze(self, event: Event) -> LLMAnalysis:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_user_prompt(event)},
            ],
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.2},
        }
        try:
            response = self._client.post(f"{self.base_url}/api/chat", json=payload)
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            raise LLMError(f"Ollama request failed ({type(exc).__name__})") from exc

        message = data.get("message") if isinstance(data, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise LLMError("Ollama returned an empty response")
        return parse_llm_analysis(content)

    def health_check(self) -> bool:
        try:
            response = self._client.get(f"{self.base_url}/api/tags")
            return response.status_code == 200
        except (httpx.HTTPError, httpx.InvalidURL, ValueError):
            return False

    def chat(self, messages: list[dict[str, str]]) -> str:
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.2},
        }
        try:
            response = self._client.post(f"{self.base_url}/api/chat", json=payload)
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            raise LLMError(f"Ollama request failed ({type(exc).__name__})") from exc

        message = data.get("message") if isinstance(data, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise LLMError("Ollama returned an empty response")
        return content

    def close(self) -> None:
        self._client.close()
