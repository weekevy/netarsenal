"""Shared pytest fixtures and environment isolation."""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

from netaresenal.capture import interfaces as interface_module
from netaresenal.capture import network as network_module

ENV_KEYS = (
    "LLM_PROVIDER",
    "OLLAMA_BASE_URL",
    "OLLAMA_MODEL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
    "TELEGRAM_BOT_TOKEN",
    "TELEGRAM_CHAT_ID",
    "DISCORD_WEBHOOK_URL",
    "NETARESENAL_HOME",
    "NETARESENAL_CONFIG",
    "NETARESENAL_ENV_FILE",
    "NETARESENAL_RULES",
    "NETARESENAL_LOG_LEVEL",
    "NETSENTINEL_HOME",
    "NETSENTINEL_CONFIG",
    "NETSENTINEL_ENV_FILE",
    "NETSENTINEL_RULES",
    "NETSENTINEL_LOG_LEVEL",
)


@pytest.fixture(autouse=True)
def _isolated_environment() -> Iterator[None]:
    """Prevent .env values and host secrets from leaking between tests."""

    previous = os.environ.copy()
    for key in ENV_KEYS:
        os.environ.pop(key, None)
    interface_module.clear_interface_cache()
    network_module.clear_wireless_info_cache()
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(previous)
