"""Shared contracts for agent tools (M1: read-only)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from ...config.models import AppConfig
from ...storage.db import Database
from ..audit import AuditSink
from ..models import SessionState
from ..scope import EngagementScope


@dataclass
class ToolContext:
    """Runtime dependencies handed to every tool handler."""

    config: AppConfig
    db: Database
    audit: AuditSink
    session: SessionState
    scope: EngagementScope | None = None
    dry_run: bool = True
    session_id: str = ""


@dataclass
class ToolResult:
    """A JSON-safe observation returned by a tool."""

    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error

    def as_message(self, *, max_chars: int = 8_000) -> str:
        """Render the observation for the model, bounded in size."""

        payload = {
            "ok": self.ok,
            "summary": self.summary,
            "data": self.data,
        }
        if self.error:
            payload["error"] = self.error
        text = json.dumps(payload, ensure_ascii=False, default=str)
        if len(text) <= max_chars:
            return text
        return text[:max_chars] + "...[truncated]"


__all__ = ["ToolContext", "ToolResult"]
