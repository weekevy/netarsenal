"""Subprocess gateway tests (no radio or root required)."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

from netaresenal.errors import EvilTwinError
from netaresenal.evil_twin.process import (
    find_tool,
    format_command,
    run_tool,
    spawn_tool,
    tail_log,
)


def test_run_tool_captures_output_and_exit_status() -> None:
    result = run_tool([sys.executable, "-c", "print('hello')"], timeout=5)

    assert result.returncode == 0
    assert result.stdout.strip() == "hello"


def test_run_tool_timeout_raises_domain_error() -> None:
    with pytest.raises(EvilTwinError, match="timed out"):
        run_tool(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            timeout=0.05,
        )


def test_spawn_tool_logs_and_stops_cleanly(tmp_path: Path) -> None:
    log_path = tmp_path / "tool.log"
    process = spawn_tool(
        [sys.executable, "-c", "import time; print('running', flush=True); time.sleep(30)"],
        log_path=log_path,
    )
    try:
        assert process.is_alive()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and "running" not in log_path.read_text(
            encoding="utf-8"
        ):
            time.sleep(0.05)
        process.stop(timeout=2)
        assert not process.is_alive()
    finally:
        process.stop()

    assert "running" in log_path.read_text(encoding="utf-8")


def test_find_tool_and_format_command() -> None:
    assert find_tool("definitely-not-a-real-tool") is None
    assert find_tool(sys.executable) is not None
    assert format_command(["hostapd", "ap.conf"]) == "hostapd ap.conf"


def test_tail_log_returns_recent_lines(tmp_path: Path) -> None:
    log_path = tmp_path / "tool.log"
    log_path.write_text("one\ntwo\nthree\n", encoding="utf-8")

    assert tail_log(log_path, lines=2) == "two | three"
    assert tail_log(tmp_path / "missing.log") == ""
