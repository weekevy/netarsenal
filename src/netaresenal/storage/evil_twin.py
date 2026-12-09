"""Append-only JSONL sink for Evil Twin session records.

The sink stores state transitions, artifact paths, and redacted credentials.
Credentials are only written in plaintext when the operator explicitly enables
``evil_twin.log_credentials``.
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
from pathlib import Path
from typing import Any


class EvilTwinStore:
    """Line-buffered JSONL writer for one or more Evil Twin sessions."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._handle = self.path.open("a", encoding="utf-8", buffering=1)
        # Credentials are written here when explicitly enabled; keep the file
        # private even on hosts with a permissive umask.
        with contextlib.suppress(OSError):
            self.path.chmod(0o600)
        self._closed = False

    def append(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            if self._closed:
                raise RuntimeError("Evil Twin store is closed")
            self._handle.write(line + "\n")
            self._handle.flush()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                self._handle.flush()
                os.fsync(self._handle.fileno())
            except OSError:
                pass
            self._handle.close()
            self._closed = True

    def __enter__(self) -> EvilTwinStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: object,
    ) -> None:
        self.close()

    @staticmethod
    def read(path: str | Path) -> list[dict[str, Any]]:
        """Read records back, skipping malformed lines."""

        source = Path(path).expanduser()
        if not source.exists():
            return []
        records: list[dict[str, Any]] = []
        with source.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict):
                    records.append(item)
        return records
