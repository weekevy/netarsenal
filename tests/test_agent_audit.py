"""Hash-chained agent audit log tests."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from netaresenal.agent.audit import AuditSink, read_records, redact, verify_chain
from netaresenal.errors import AuditError


def test_redact_hides_nested_sensitive_keys() -> None:
    value = {
        "tool": "evil_twin_start",
        "api_key": "abc",
        "nested": {"password": "hunter2", "safe": 1},
        "items": [{"token": "t"}, {"safe": 2}],
    }

    cleaned = redact(value)

    assert cleaned["api_key"] == "[redacted]"
    assert cleaned["nested"]["password"] == "[redacted]"
    assert cleaned["nested"]["safe"] == 1
    assert cleaned["items"][0]["token"] == "[redacted]"
    assert cleaned["items"][1]["safe"] == 2


def test_audit_records_are_chained(tmp_path: Path) -> None:
    sink = AuditSink(tmp_path / "audit.jsonl")

    first = sink.record("proposal", tool="query_events", risk="read")
    second = sink.record("verdict", tool="query_events", verdict="allow")

    assert first["prev_hash"] == ""
    assert second["prev_hash"] == first["hash"]

    records = read_records(tmp_path / "audit.jsonl")
    assert verify_chain(records) is True


def test_audit_continues_chain_across_instances(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    head = AuditSink(path).record("proposal", tool="query_events")

    AuditSink(path).record("verdict", verdict="allow")

    records = read_records(path)
    assert records[0]["hash"] == head["hash"]
    assert verify_chain(records) is True


def test_audit_redacts_sensitive_fields_before_writing(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    AuditSink(path).record("proposal", api_key="secret", nested={"token": "abc"})

    line = path.read_text(encoding="utf-8")
    assert "secret" not in line
    assert "abc" not in line
    assert "[redacted]" in line


def test_audit_file_is_private(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    AuditSink(path).record("proposal")

    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_verify_chain_detects_tampering(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    sink = AuditSink(path)
    sink.record("proposal", tool="query_events")
    sink.record("verdict", verdict="allow")

    lines = path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["tool"] = "block_ip"
    lines[0] = json.dumps(tampered, sort_keys=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert verify_chain(read_records(path)) is False


def test_read_records_missing_file_returns_empty(tmp_path: Path) -> None:
    assert read_records(tmp_path / "missing.jsonl") == []


def test_read_records_rejects_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text("{not json}\n", encoding="utf-8")

    with pytest.raises(AuditError, match="invalid audit record"):
        read_records(path)


def test_read_records_rejects_non_object(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text("[]\n", encoding="utf-8")

    with pytest.raises(AuditError, match="not an object"):
        read_records(path)


def test_audit_rejects_corrupt_tail(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text("{broken}\n", encoding="utf-8")

    with pytest.raises(AuditError, match="invalid final audit record"):
        AuditSink(path)
