"""Tool specifications and the registry used by the policy layer.

M0 only defines the metadata contract. Handlers are attached in later
milestones, so no tool can execute yet.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

from ..errors import AgentError
from .models import Risk


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Metadata and (optionally) the handler for one agent tool."""

    name: str
    description: str
    risk: Risk
    args_model: type[BaseModel] | None = None
    requires_scope: bool = False
    supports_dry_run: bool = False
    always_allowed: bool = False
    timeout_s: float = 30.0
    max_output_chars: int = 8_000
    handler: Callable[..., Any] | None = field(default=None, compare=False)


class ToolRegistry:
    """Small, explicit registry with no dynamic discovery."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if spec.name in self._tools:
            raise AgentError(f"tool {spec.name!r} is already registered")
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def require(self, name: str) -> ToolSpec:
        spec = self.get(name)
        if spec is None:
            raise AgentError(f"tool {name!r} is not registered")
        return spec

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._tools))

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._tools

    def __len__(self) -> int:
        return len(self._tools)


__all__ = ["ToolRegistry", "ToolSpec"]
