"""Exception hierarchy used across netaresenal."""

from __future__ import annotations


class NetaresenalError(Exception):
    """Base class for all expected netaresenal failures."""


class ConfigError(NetaresenalError):
    """Configuration is missing, malformed, or inconsistent."""


class CaptureError(NetaresenalError):
    """Packet capture could not be started or failed unexpectedly."""


class LLMError(NetaresenalError):
    """An LLM provider request failed or returned an unusable response."""


class AlertError(NetaresenalError):
    """An alert could not be delivered."""


class WizardError(NetaresenalError):
    """The guided interactive setup cannot continue."""


class AuthorizationError(NetaresenalError):
    """An active test was attempted without explicit authorization."""


class EvilTwinError(NetaresenalError):
    """An Evil Twin orchestration step failed."""


class AgentError(NetaresenalError):
    """The agent runtime or its policy layer rejected an operation."""


class ScopeError(AgentError):
    """An engagement scope is missing, malformed, or expired."""


class AuditError(AgentError):
    """The agent audit log is unreadable or inconsistent."""
