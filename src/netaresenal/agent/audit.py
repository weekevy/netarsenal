"""Append-only, hash-chained audit log for agent decisions."""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..errors import AuditError

_SENSITIVE_KEY = re.compile(
    r"(api[_-]?key|token|secret|password|passwd|credential|authorization|webhook)",
    re.IGNORECASE,
)


def redact(value: Any) -> Any:
    """Recursively hide values stored under sensitive keys."""

    if isinstance(value, dict):
        return {
            key: "[redacted]" if _SENSITIVE_KEY.search(str(key)) else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    return value


def _canonical(record: dict[str, Any]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _read_last_line(path: Path) -> str:
    if not path.exists() or path.stat().st_size == 0:
        return ""
    with path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        position = handle.tell()
        chunk = b""
        while position > 0:
            position -= 1
            handle.seek(position)
            byte = handle.read(1)
            if byte == b"\n" and chunk:
                break
            if byte != b"\n":
                chunk = byte + chunk
    return chunk.decode("utf-8")


def read_records(path: str | Path) -> list[dict[str, Any]]:
    """Read every audit record, raising on malformed lines."""

    audit_path = Path(path).expanduser()
    if not audit_path.exists():
        return []
    try:
        lines = audit_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise AuditError(f"cannot read audit log {audit_path}: {exc}") from exc

    records: list[dict[str, Any]] = []
    for index, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AuditError(f"invalid audit record at line {index}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise AuditError(f"audit record at line {index} is not an object")
        records.append(parsed)
    return records


def verify_chain(records: list[dict[str, Any]]) -> bool:
    """Verify that records are hash-chained in order."""

    previous = ""
    for record in records:
        claimed = record.get("hash")
        payload = {key: value for key, value in record.items() if key != "hash"}
        if payload.get("prev_hash", "") != previous:
            return False
        if not isinstance(claimed, str):
            return False
        if hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest() != claimed:
            return False
        previous = claimed
    return True


class AuditSink:
    """Append decisions to a private, hash-chained JSONL file."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._prev_hash = self._load_previous_hash()
        with suppress(OSError):
            if self.path.exists():
                self.path.chmod(0o600)

    def _load_previous_hash(self) -> str:
        last = _read_last_line(self.path)
        if not last:
            return ""
        try:
            record = json.loads(last)
        except json.JSONDecodeError as exc:
            raise AuditError(f"invalid final audit record in {self.path}: {exc}") from exc
        if not isinstance(record, dict) or not isinstance(record.get("hash"), str):
            raise AuditError(f"final audit record in {self.path} has no hash")
        return str(record["hash"])

    def record(self, event: str, **fields: Any) -> dict[str, Any]:
        """Append one redacted record and return it."""

        with self._lock:
            payload: dict[str, Any] = {
                "event": event,
                **redact(fields),
                "ts": datetime.now(UTC).isoformat(),
                "prev_hash": self._prev_hash,
            }
            digest = hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()
            payload["hash"] = digest
            line = json.dumps(payload, sort_keys=True, ensure_ascii=False)

            descriptor = os.open(
                self.path,
                os.O_APPEND | os.O_CREAT | os.O_WRONLY,
                0o600,
            )
            with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())

            self._prev_hash = digest
            return payload


__all__ = ["AuditSink", "read_records", "redact", "verify_chain"]
