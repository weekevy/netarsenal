"""Single subprocess gateway for Evil Twin tools.

Every tool invocation goes through :func:`run_tool` or :func:`spawn_tool` so
timeouts, logging, privilege escalation, and process-group kills are handled in
one place. Long-running daemons write stdout/stderr to a log file, which can be
shown live in an xterm viewer via :func:`open_log_window`.
"""

from __future__ import annotations

import contextlib
import logging
import os
import shlex
import shutil
import signal
import subprocess
import sys
import threading
from collections import deque
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import IO

from ..capture.wifi_toolkit import xterm_available, xterm_font, xterm_geometry
from ..errors import EvilTwinError

logger = logging.getLogger(__name__)


def tail_log(log_path: Path | None, *, lines: int = 20) -> str:
    """Return the last ``lines`` of a tool log for failure diagnostics."""

    if log_path is None or not log_path.exists():
        return ""
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            recent = deque(handle, maxlen=max(1, lines))
    except OSError:
        return ""
    return " | ".join(line.strip() for line in recent if line.strip())


def find_tool(name: str) -> str | None:
    """Return the absolute path of a tool, checking common sbin locations."""

    for candidate in (
        shutil.which(name),
        f"/sbin/{name}",
        f"/usr/sbin/{name}",
        f"/usr/local/sbin/{name}",
        f"/usr/bin/{name}",
        f"/usr/local/bin/{name}",
    ):
        if candidate and Path(candidate).exists():
            return str(candidate)
    return None


def sudo_prefix() -> list[str]:
    """Return the non-interactive privilege prefix used by tool wrappers."""

    if os.geteuid() == 0:
        return []
    return ["sudo"] if sys.stdin.isatty() else ["sudo", "-n"]


def _interactive_sudo(sudo: bool) -> bool:
    """True when sudo may need to prompt on the controlling terminal.

    Such a child cannot be detached into its own session without losing the
    TTY, so it is terminated directly rather than by process group.
    """

    return sudo and os.geteuid() != 0 and sys.stdin.isatty()


def _command_text(command: list[str], *, sudo: bool) -> str:
    parts = [*sudo_prefix(), *command] if sudo else command
    return " ".join(shlex.quote(part) for part in parts)


def _append_log(log_path: Path | None, text: str) -> None:
    if log_path is None or not text:
        return
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8", errors="replace") as handle:
            handle.write(text)
            if not text.endswith("\n"):
                handle.write("\n")
    except OSError:
        logger.debug("could not append to tool log %s", log_path, exc_info=True)


def _terminate_process(
    process: subprocess.Popen[str], label: str, *, group: bool
) -> None:
    """Stop a process and, when owned, its group, escalating to SIGKILL."""

    if process.poll() is not None:
        return
    for signum in (signal.SIGTERM, signal.SIGKILL):
        if group:
            try:
                os.killpg(os.getpgid(process.pid), signum)
            except (ProcessLookupError, PermissionError, OSError):
                logger.debug("could not signal process group for %s", process.pid)
        try:
            process.send_signal(signum)
        except (ProcessLookupError, OSError):
            logger.debug("could not signal process %s", process.pid)
        try:
            process.wait(timeout=5.0)
            return
        except subprocess.TimeoutExpired:
            logger.warning("%s ignored signal %s", label, signum)


def run_tool(
    command: list[str],
    *,
    timeout: float = 60.0,
    sudo: bool = False,
    log_path: Path | None = None,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run a finite command and return its captured output.

    Raises:
        EvilTwinError: when the process cannot start, exceeds ``timeout``, or
            ``check`` is true and the exit status is nonzero.
    """

    argv = [*sudo_prefix(), *command] if sudo else list(command)
    logger.debug("run tool: %s", " ".join(shlex.quote(part) for part in argv))
    separate_session = not _interactive_sudo(sudo)
    try:
        process = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=separate_session,
        )
    except OSError as exc:
        _append_log(log_path, f"command failed to start: {exc}\n")
        raise EvilTwinError(f"command failed: {' '.join(command)}: {exc}") from exc

    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        _terminate_process(process, command[0], group=separate_session)
        stdout = ""
        stderr = ""
        try:
            stdout, stderr = process.communicate(timeout=5.0)
        except subprocess.TimeoutExpired:  # pragma: no cover - stubborn child
            logger.error("%s left pipes open after termination", command[0])
        output = (stdout or "") + (stderr or "")
        _append_log(
            log_path,
            f"$ {_command_text(command, sudo=sudo)}\n{output}"
            f"command timed out after {timeout:.1f}s\n",
        )
        raise EvilTwinError(
            f"command timed out after {timeout:.1f}s: {' '.join(command)}"
        ) from exc

    completed = subprocess.CompletedProcess(
        args=argv,
        returncode=process.returncode,
        stdout=stdout,
        stderr=stderr,
    )
    output = (completed.stdout or "") + (completed.stderr or "")
    if log_path is not None:
        _append_log(log_path, f"$ {_command_text(command, sudo=sudo)}\n{output}")
    logger.debug("tool exit %s: %s", completed.returncode, " ".join(command))
    if check and completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise EvilTwinError(
            f"{' '.join(command)} exited with {completed.returncode}: {detail[:500]}"
        )
    return completed


class ToolProcess:
    """A long-running subprocess owned by the orchestrator."""

    def __init__(
        self,
        *,
        command: tuple[str, ...],
        process: subprocess.Popen[str],
        log_path: Path | None,
        handle: IO[str] | None,
        owns_process_group: bool = True,
    ) -> None:
        self.command = command
        self.process = process
        self.log_path = log_path
        self._handle = handle
        self._owns_process_group = owns_process_group
        self._closed = False

    @property
    def pid(self) -> int | None:
        return self.process.pid

    def is_alive(self) -> bool:
        return self.process.poll() is None

    def wait(self, timeout: float | None = None) -> int | None:
        try:
            return self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def stop(self, timeout: float = 5.0) -> None:
        """Terminate the whole process group, then kill it if needed."""

        if self._closed:
            return
        self._closed = True
        if self.process.poll() is None:
            self._signal_group(signal.SIGTERM)
            self._signal_process(signal.SIGTERM)
            try:
                self.process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                logger.warning("process %s ignored SIGTERM; killing", self.command[0])
                self._signal_group(signal.SIGKILL)
                self._signal_process(signal.SIGKILL)
                try:
                    self.process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:  # pragma: no cover - hard kill
                    logger.error("process %s did not exit after SIGKILL", self.command[0])
        if self._handle is not None:
            with contextlib.suppress(OSError):
                self._handle.close()
            self._handle = None

    def _signal_group(self, signum: int) -> None:
        if not self._owns_process_group:
            return
        pid = self.process.pid
        if pid is None:
            return
        try:
            os.killpg(os.getpgid(pid), signum)
        except (ProcessLookupError, PermissionError, OSError):
            logger.debug("could not signal process group for %s", pid, exc_info=True)

    def _signal_process(self, signum: int) -> None:
        try:
            self.process.send_signal(signum)
        except (ProcessLookupError, OSError):
            logger.debug("could not signal process %s", self.process.pid, exc_info=True)

    def __enter__(self) -> ToolProcess:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()


def spawn_tool(
    command: list[str],
    *,
    log_path: Path | None = None,
    sudo: bool = False,
    env: dict[str, str] | None = None,
    cwd: str | Path | None = None,
) -> ToolProcess:
    """Start a long-running tool with stdout/stderr redirected to a log file."""

    argv = [*sudo_prefix(), *command] if sudo else list(command)
    handle: IO[str] | None = None
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.touch(exist_ok=True)
        handle = log_path.open("a", encoding="utf-8", errors="replace", buffering=1)

    logger.info("starting: %s", " ".join(shlex.quote(part) for part in argv))
    separate_session = not _interactive_sudo(sudo)
    try:
        process = subprocess.Popen(
            argv,
            stdout=handle if handle is not None else subprocess.DEVNULL,
            stderr=subprocess.STDOUT if handle is not None else subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            text=True,
            start_new_session=separate_session,
            env=env,
            cwd=str(cwd) if cwd is not None else None,
        )
    except OSError as exc:
        if handle is not None:
            handle.close()
        raise EvilTwinError(f"could not start {' '.join(command)}: {exc}") from exc
    return ToolProcess(
        command=tuple(argv),
        process=process,
        log_path=log_path,
        handle=handle,
        owns_process_group=separate_session,
    )


class LogTailer:
    """Follow a growing log file and invoke ``callback`` for each new line."""

    def __init__(
        self,
        path: Path,
        callback: Callable[[str], None],
        *,
        poll_interval: float = 0.1,
    ) -> None:
        self.path = path
        self.callback = callback
        self.poll_interval = max(0.01, poll_interval)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._run,
            name=f"tail-{self.path.name}",
            daemon=True,
        )
        self._thread.start()

    def _run(self) -> None:
        handle: IO[str] | None = None
        try:
            while not self._stop.is_set():
                if handle is None:
                    try:
                        handle = self.path.open(
                            "r", encoding="utf-8", errors="replace"
                        )
                    except OSError:
                        self._stop.wait(self.poll_interval)
                        continue
                line = handle.readline()
                if line:
                    self.callback(line.rstrip("\n"))
                    continue
                self._stop.wait(self.poll_interval)
        finally:
            if handle is not None:
                with contextlib.suppress(OSError):
                    handle.close()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        self._thread = None

    def __enter__(self) -> LogTailer:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()


def open_log_window(title: str, log_path: Path) -> ToolProcess | None:
    """Show ``log_path`` live in an xterm viewer when a display is available.

    The viewer is a separate process so the tool itself always remains under
    the :class:`ToolProcess` wrapper. Returns ``None`` when xterm is unavailable.
    """

    if not xterm_available():
        logger.debug("xterm is not available; tool output stays in %s", log_path)
        return None
    xterm = find_tool("xterm")
    if xterm is None:
        return None
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.touch(exist_ok=True)
    family, size = xterm_font()
    command = [
        xterm,
        "-title",
        title,
        "-geometry",
        xterm_geometry(),
        "-fa",
        family,
        "-fs",
        str(size),
        "-e",
        "tail",
        "-n",
        "+1",
        "-F",
        str(log_path),
    ]
    return spawn_tool(command)


def format_command(command: list[str], *, sudo: bool = False) -> str:
    """Return a shell-quoted command string for logs and dry-run output."""

    return _command_text(command, sudo=sudo)
