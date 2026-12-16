"""OpenAI-compatible chat completions client."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from ..detectors.base import Event
from ..errors import LLMError
from .base import LLMAnalysis, LLMClient, parse_llm_analysis
from .prompts import SYSTEM_PROMPT, build_user_prompt

logger = logging.getLogger(__name__)


class OpenAIClient(LLMClient):
    """Call any OpenAI-compatible /chat/completions endpoint."""

    name = "openai"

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
            raise LLMError("OPENAI_API_KEY is not configured")
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        self._client = client or httpx.Client(timeout=timeout)

    def _payload(self, event: Event, *, json_mode: bool) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_user_prompt(event)},
            ],
            "temperature": 0.2,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        return payload

    def analyze(self, event: Event) -> LLMAnalysis:
        url = f"{self.base_url}/chat/completions"
        try:
            response = self._client.post(url, headers=self._headers, json=self._payload(event, json_mode=True))
            if response.status_code in (400, 422):
                # Some OpenAI-compatible servers do not implement json mode.
                logger.debug("Provider rejected response_format; retrying in text mode")
                response = self._client.post(
                    url, headers=self._headers, json=self._payload(event, json_mode=False)
                )
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            raise LLMError(f"OpenAI-compatible request failed ({type(exc).__name__})") from exc

        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices:
            raise LLMError("OpenAI-compatible provider returned no choices")
        first = choices[0] if isinstance(choices[0], dict) else {}
        message_obj = first.get("message")
        message = message_obj if isinstance(message_obj, dict) else {}
        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            raise LLMError("OpenAI-compatible provider returned empty content")
        return parse_llm_analysis(content)

    def health_check(self) -> bool:
        try:
            response = self._client.get(f"{self.base_url}/models", headers=self._headers)
            return response.status_code == 200
        except (httpx.HTTPError, httpx.InvalidURL, ValueError):
            return False

    def chat(self, messages: list[dict[str, str]]) -> str:
        url = f"{self.base_url}/chat/completions"
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.2,
            "max_tokens": 1024,
            "response_format": {"type": "json_object"},
        }
        try:
            response = self._client.post(url, headers=self._headers, json=payload)
            if response.status_code in (400, 422):
                logger.debug("Provider rejected response_format; retrying in text mode")
                payload.pop("response_format", None)
                response = self._client.post(url, headers=self._headers, json=payload)
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            raise LLMError(f"OpenAI-compatible request failed ({type(exc).__name__})") from exc

        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices:
            raise LLMError("OpenAI-compatible provider returned no choices")
        first = choices[0] if isinstance(choices[0], dict) else {}
        message_obj = first.get("message")
        message = message_obj if isinstance(message_obj, dict) else {}
        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            raise LLMError("OpenAI-compatible provider returned empty content")
        return content

    def close(self) -> None:
        self._client.close()
