"""bettercap-style interactive terminal shell for netaresenal.

A single prompt replaces the old full-screen Textual TUI and the questionary
menus. Monitoring runs as a child process (``netaresenal run``); the shell
streams its output, reads events back from SQLite, and exposes a namespaced
command surface (``set``/``get``/``show``/``modules``/``wifi``/``events``/...).
"""

from __future__ import annotations

import contextlib
import json
import os
import shlex
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any

from prompt_toolkit import PromptSession
from prompt_toolkit.formatted_text import FormattedText
from prompt_toolkit.history import FileHistory, InMemoryHistory
from prompt_toolkit.patch_stdout import patch_stdout
from rich.console import Console
from rich.table import Table
from rich.text import Text

from .. import __version__
from ..agent.model import build_agent_model
from ..agent.runtime import AgentRuntime
from ..alerts import build_channels, build_test_alert
from ..analysis.traffic import analyze_traffic
from ..capture import wifi_toolkit
from ..capture.interfaces import list_interfaces
from ..capture.network import (
    interface_driver,
    interface_wireless_info,
    set_channel,
    set_monitor_mode,
    switch_driver,
)
from ..capture.packet_parser import parse_ek_packet
from ..capture.tshark_runner import (
    build_tshark_command,
    capture_permission_problem,
    create_runner,
)
from ..config.display import show_configuration
from ..config.loader import redacted_config_dict, resolve_storage_path
from ..config.models import (
    KNOWN_CHANNELS,
    KNOWN_DETECTORS,
    AppConfig,
    EvilTwinStrategy,
    Severity,
    severity_rank,
)
from ..errors import NetaresenalError
from ..evil_twin import (
    EvilTwinOptions,
    EvilTwinOrchestrator,
    EvilTwinResult,
    resolve_interfaces,
)
from ..llm.diagnostics import check_all_providers
from ..llm.providers import PROVIDERS, provider_info
from ..replay import replay_file
from ..storage.db import Database
from ..storage.evil_twin import EvilTwinStore
from ..ui.theme import apply_theme
from .commands import (
    DIRECTORY_TABLE,
    SECTIONS,
    Directory,
    completion_tree,
    directory_completion_tree,
    render_directory_help,
    resolve_command,
    resolve_directory,
)
from .completer import ShellCompleter
from .context import ShellContext

_SEVERITY_STYLE = {
    "LOW": "cyan",
    "MEDIUM": "yellow",
    "HIGH": "bold red",
    "CRITICAL": "bold white on red",
}

_ROOT_PROMPT = "netaresenal"
_PROMPT_STYLE = "bold ansired"


def _make_console() -> Console:
    """Build a console that never leaks escape codes into non-terminal output."""

    no_color = bool(os.environ.get("NO_COLOR")) or os.environ.get("TERM") == "dumb"
    return Console(highlight=False, no_color=no_color)


def _history() -> Any:
    try:
        return FileHistory(str(Path.home() / ".netaresenal_history"))
    except Exception:  # pragma: no cover - fallback for odd environments
        return InMemoryHistory()


class Shell:
    """Interactive command loop and all command handlers."""

    def __init__(self, config_path: Path, env_path: Path) -> None:
        self.ctx = ShellContext(config_path, env_path)
        self.console = _make_console()
        apply_theme(self.console, self.ctx.config.ui.theme.value)
        self._running = True
        self._lock = threading.Lock()
        self._path: list[Directory] = []

        # Background workers.
        self._process: subprocess.Popen[str] | None = None
        self._pump_thread: threading.Thread | None = None
        self._sniff_process: subprocess.Popen[str] | None = None
        # Persistent live sniffer controlled from the prompt (`sniff on|off`).
        self._sniff_thread: threading.Thread | None = None
        self._sniff_stop = threading.Event()
        self._sniff_paused = False
        self._sniff_interface = ""
        self._sniff_filter: str | None = None
        self._sniff_started = 0.0
        self._sniff_count = 0
        self._sniff_bytes = 0
        self._sniff_protocols: Counter[str] = Counter()
        self._sniff_talkers: Counter[str] = Counter()
        self._ticker_stop = threading.Event()
        self._ticker_thread: threading.Thread | None = None
        self._last_seen = ""
        self._seen_findings: set[tuple[str, str, str, str, str]] = set()

        # Wi-Fi toolkit state: last scan, selected target, and last handshake.
        self._wifi_aps: list[dict[str, object]] = []
        self._wifi_target: dict[str, object] | None = None
        self._wifi_handshake: Path | None = None
        self._wifi_handshake_bssid: str | None = None
        self._wifi_nm_state = "unknown"
        self._wifi_monitor_active = False
        self._evil_twin_result: EvilTwinResult | None = None

        # Defensive agent conversation, created on first use and closed on exit.
        self._agent: AgentRuntime | None = None

    # -- output helpers ----------------------------------------------------
    def _write(self, text: str = "") -> None:
        """Write one line, thread-safe and patch_stdout-aware."""

        with self._lock:
            self.console.file = sys.stdout
            sys.stdout.write(text + "\n")
            sys.stdout.flush()

    def _print(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("highlight", False)
        with self._lock:
            self.console.file = sys.stdout
            self.console.print(*args, **kwargs)

    def _error(self, message: str) -> None:
        self._print(Text.assemble(("error: ", "bold red"), (str(message), "")))

    def _ok(self, message: str) -> None:
        self._print(Text(str(message), style="green"))

    @staticmethod
    def _cell(value: Any) -> Text:
        """Render dynamic content as literal text (no markup parsing)."""

        return Text(str(value))

    # -- lifecycle ---------------------------------------------------------
    def run(self, *, initial_command: str | None = None) -> None:
        if self.ctx.missing_config:
            self._print(
                "[yellow]No configuration found; defaults loaded.[/yellow] "
                "Run [bold]setup[/bold] or use [bold]set[/bold] to configure."
            )
        if initial_command:
            self._dispatch(initial_command)
            if not self._running:
                self._shutdown()
                return
        session: PromptSession[str] = PromptSession(
            completer=ShellCompleter(self._completion_tree),
            history=_history(),
            enable_open_in_editor=False,
        )
        # Only the prompt itself runs under patch_stdout. Command output is
        # written directly to the terminal: routing rich/ANSI output through
        # the patch proxy mangles escape sequences into literal "?[" codes.
        while self._running:
            try:
                with patch_stdout():
                    line = session.prompt(self._prompt_formatted())
            except KeyboardInterrupt:
                self._write()
                self._interrupt_hint()
                continue
            except EOFError:
                self._write()
                break
            line = line.strip()
            if line:
                try:
                    self._dispatch(line)
                except KeyboardInterrupt:
                    self._write()
                    self._interrupt_hint()
        self._shutdown()

    def _interrupt_hint(self) -> None:
        """Explain how to leave instead of letting Ctrl+C drop the session."""

        directory = self._current_directory()
        text = Text()
        text.append("^C ", style="bold yellow")
        if directory is not None:
            text.append(f"you are in the {directory.name} module. ", style="yellow")
            text.append("Type ", style="dim")
            text.append("exit", style="bold")
            text.append(" to return to the main menu, or ", style="dim")
            text.append("quit", style="bold")
            text.append(" to close the shell.", style="dim")
        else:
            text.append("Type ", style="yellow")
            text.append("quit", style="bold")
            text.append(" to close the shell (Ctrl+D also works).", style="yellow")
        self._print(text)

    # -- location (main menu vs module directory) --------------------------
    def _current_directory(self) -> Directory | None:
        return self._path[-1] if self._path else None

    def _prompt(self) -> str:
        if self._path:
            return f"{_ROOT_PROMPT}/{'/'.join(d.name for d in self._path)} > "
        return f"{_ROOT_PROMPT} > "

    def _prompt_formatted(self) -> FormattedText:
        """Metasploit-style prompt with the current directory in red."""

        plain = self._prompt()
        path = plain[: -len(" > ")]
        return FormattedText([(_PROMPT_STYLE, path), ("", " > ")])

    def _completion_tree(self) -> dict:
        directory = self._current_directory()
        if directory is not None:
            return directory_completion_tree(directory)
        return completion_tree()

    def _show_location(self) -> None:
        directory = self._current_directory()
        if directory is None:
            self._print(self._root_menu())
        else:
            self._print(self._directory_listing(directory))

    def _root_menu(self) -> Text:
        """Main menu with directory-colored module names and a safety warning."""

        accent = "bold"
        text = Text()
        text.append("netaresenal interactive shell\n\n", style="bold")
        text.append("Modules (type a name to enter):\n", style="bold")
        width = max(len(directory.name) for directory in DIRECTORY_TABLE)
        for directory in DIRECTORY_TABLE:
            text.append(f"  {directory.name:<{width + 2}}", style=accent)
            text.append(f" {directory.description}\n")

        text.append("\nGlobal commands:\n", style="bold")
        text.append(f"  {'help':<{width + 2}}", style=accent)
        text.append(" Show this help, or help for one command.\n")
        text.append(f"  {'version':<{width + 2}}", style=accent)
        text.append(" Print the installed version.\n")
        text.append(f"  {'status':<{width + 2}}", style=accent)
        text.append(" Show run state, provider, interface, and counters.\n")
        text.append(f"  {'clear':<{width + 2}}", style=accent)
        text.append(" Clear the terminal and scrollback.\n")
        text.append(f"  {'quit':<{width + 2}}", style=accent)
        text.append(" Exit the shell (alias: exit).\n")
        text.append("\nType `help <command>` for usage.\n", style="dim")
        text.append("Inside a module, type `exit` to return to this menu.\n", style="dim")
        text.append(
            "Warning: only monitor networks you own or are authorized to test.",
            style="yellow",
        )
        return text

    def _wifi_directory_warning(self) -> tuple[str, str]:
        """Return a Wi-Fi warning and style matching the adapter's state."""

        interface = self.ctx.config.capture.interface
        info = interface_wireless_info(interface)
        safety = (
            "Active attacks need root and only work on networks you own or are "
            "authorized to test."
        )
        if info["monitor_mode"]:
            return (
                f"Monitor mode is active on {interface}. {safety}",
                "green",
            )
        fallback = self._find_monitor_interface(exclude=interface)
        if fallback:
            return (
                f"{interface} is in managed mode; Wi-Fi commands use "
                f"monitor-mode adapter {fallback}. Run `wifi setup interface` "
                f"to make it permanent. {safety}",
                "yellow",
            )
        if info["wireless"]:
            return (
                f"{interface} is in managed mode; run `setup` (or `scan`) to "
                f"enable monitor mode. {safety}",
                "yellow",
            )
        return (
            f"{interface} is not a wireless interface; run "
            f"`wifi setup interface` to choose a Wi-Fi adapter. {safety}",
            "yellow",
        )

    def _directory_listing(self, directory: Directory) -> Text:
        """Colored command list for the module currently being visited."""

        accent = "bold"
        text = Text()
        text.append(f"{directory.name} — {directory.description}\n\n", style=accent)
        width = max(len(entry.name) for entry in directory.commands)
        last_group = ""
        for entry in directory.commands:
            if entry.group and entry.group != last_group:
                if last_group:
                    text.append("\n")
                text.append(f"{entry.group}\n", style="bold")
                last_group = entry.group
            text.append(f"  {entry.name:<{width + 2}}", style=accent)
            text.append(f" {entry.help}")
            text.append("\n")
        if directory.name == "wifi":
            warning, warning_style = self._wifi_directory_warning()
        else:
            warning, warning_style = directory.warning, "yellow"
        if warning:
            text.append(f"\n! {warning}\n", style=warning_style)
        text.append(
            "\nType `exit` to return to the main menu, or `help <command>` for usage.\n",
            style="dim",
        )
        return text

    def _enter_directory(self, directory: Directory) -> None:
        self._path.append(directory)
        self._show_location()
        if directory.name == "wifi":
            self._wifi_enter_hint()

    def _wifi_enter_hint(self) -> None:
        """Tell the operator what is missing before they run a Wi-Fi command."""

        missing = wifi_toolkit.missing_dependencies()
        if missing:
            self._print(
                Text("missing Wi-Fi tools: " + ", ".join(missing), style="yellow")
            )
            self._print(Text(wifi_toolkit.install_hint(missing), style="dim"))

    def _find_monitor_interface(self, *, exclude: str = "") -> str:
        """Return any host interface already running in monitor mode."""

        for info in list_interfaces(include_virtual=True):
            if info.name == exclude:
                continue
            state = interface_wireless_info(info.name)
            if state["wireless"] and state["monitor_mode"]:
                return info.name
        return ""

    def _ensure_monitor(self, iface: str) -> str | None:
        """Return a monitor-mode adapter, enabling the saved one if needed.

        Monitor mode does not survive a reboot or a new shell session, so a
        configured adapter is re-enabled here instead of repeatedly asking the
        operator to run setup again. An adapter already in monitor mode wins so
        a stale ``capture.interface`` cannot hide a working radio.
        """

        if interface_wireless_info(iface)["monitor_mode"]:
            return iface

        fallback = self._find_monitor_interface(exclude=iface)
        if fallback:
            self._print(
                Text(
                    f"using monitor-mode interface {fallback} "
                    f"({iface} is not in monitor mode)",
                    style="dim",
                )
            )
            return fallback

        info = interface_wireless_info(iface)
        if not info["wireless"]:
            self._error(
                f"{iface} is not a wireless interface; run `wifi setup interface`"
            )
            return None

        self._print(
            Text(f"{iface} is not in monitor mode; enabling it...", style="dim")
        )
        ok, message, previous = wifi_toolkit.prepare(iface)
        if self._wifi_nm_state == "unknown":
            self._wifi_nm_state = previous
        if not ok:
            self._error(message)
            return None
        self._wifi_monitor_active = True
        self._ok(message)
        return iface

    def _leave_directory(self) -> None:
        if not self._path:
            return
        self._path.pop()
        self._print()
        self._show_location()

    def _shutdown(self) -> None:
        self._running = False
        self._ticker_stop.set()
        self._stop_sniffing(quiet=True)
        self._stop_monitor()
        if self._sniff_process is not None:
            self._sniff_process.terminate()
        if self._wifi_monitor_active:
            with contextlib.suppress(Exception):
                wifi_toolkit.restore(
                    self.ctx.config.capture.interface, self._wifi_nm_state
                )
            self._wifi_monitor_active = False
        if self._agent is not None:
            with contextlib.suppress(Exception):
                self._agent.close()
            self._agent = None

    # -- dispatch ----------------------------------------------------------
    def _dispatch(self, line: str) -> None:
        try:
            parts = shlex.split(line)
        except ValueError as exc:
            self._error(f"could not parse command: {exc}")
            return
        if not parts:
            return
        name = parts[0].lower().rstrip("/")
        if not name:
            return

        directory = self._current_directory()
        if directory is not None:
            self._dispatch_in_directory(directory, name, parts[1:], raw=line)
            return

        target = resolve_directory(name)
        if target is not None:
            if len(parts) == 1:
                self._enter_directory(target)
                return
            # Allow one-shot use from the main menu: `wifi scan`, `config show`.
            self._dispatch_in_directory(
                target,
                parts[1].lower(),
                parts[2:],
                raw=shlex.join(parts[1:]),
            )
            return

        self._dispatch_global(name, parts[1:])

    def _dispatch_global(self, name: str, args: list[str]) -> None:
        spec = resolve_command(name)
        if spec is None:
            self._error(f"unknown command {name!r}; type `help`")
            return
        handler = getattr(self, f"command_{spec.name}", None)
        if handler is None:  # pragma: no cover - every command has a handler
            self._error(f"command {spec.name} is not implemented")
            return
        try:
            handler(args)
        except NetaresenalError as exc:
            self._error(str(exc))
        except Exception as exc:
            self._error(f"{spec.name}: {exc}")

    def _dispatch_in_directory(
        self, directory: Directory, name: str, args: list[str], *, raw: str = ""
    ) -> None:
        if name in {"exit", "back"}:
            if self._current_directory() is directory:
                self._leave_directory()
            return
        if name in {"quit", "q"}:
            self._running = False
            return
        if name == "help":
            if args:
                self._print(Text(render_directory_help(directory, args[0])))
            else:
                self._print(self._directory_listing(directory))
            return
        if name == "clear":
            self.command_clear([])
            return
        if name == "version":
            self.command_version([])
            return

        entry = directory.command(name)
        if entry is None:
            if directory.interactive:
                self._agent_chat(raw or " ".join([name, *args]))
                return
            self._error(
                f"unknown command in {directory.name}: {name!r}; type `help` or `exit`"
            )
            return
        handler = getattr(self, f"command_{entry.command}", None)
        if handler is None:  # pragma: no cover - every command has a handler
            self._error(f"command {entry.command} is not implemented")
            return
        try:
            handler(list(entry.prefix) + args)
        except NetaresenalError as exc:
            self._error(str(exc))
        except Exception as exc:
            self._error(f"{entry.name}: {exc}")

    # -- help / version / clear -------------------------------------------
    def command_help(self, args: list[str]) -> None:
        directory = self._current_directory()
        if directory is not None:
            if args:
                self._print(Text(render_directory_help(directory, args[0])))
            else:
                self._print(self._directory_listing(directory))
            return
        if args:
            from .commands import render_help

            self._print(Text(render_help(args[0])))
            return
        self._print(self._root_menu())

    def command_version(self, args: list[str]) -> None:
        self._print(Text(f"netaresenal {__version__}"))

    def command_clear(self, args: list[str]) -> None:
        if sys.stdout.isatty():
            # Clear the visible screen *and* the scrollback buffer, then home
            # the cursor. Rich's Console.clear() leaves scrollback behind.
            sys.stdout.write("\033[2J\033[3J\033[H")
            sys.stdout.flush()
        # Intentionally print nothing: `clear` leaves a blank screen with just
        # the prompt, not the module help listing.

    def command_quit(self, args: list[str]) -> None:
        self._running = False

    # -- configuration -----------------------------------------------------
    def command_set(self, args: list[str]) -> None:
        if len(args) < 2:
            self._print("usage: set <key> <value>   (see `help set`)")
            return
        key, value = args[0], " ".join(args[1:])
        ok, message = self.ctx.set(key, value)
        if ok:
            if key.strip().lower() == "ui.theme":
                apply_theme(self.console, self.ctx.config.ui.theme.value)
            self._ok(message)
        else:
            self._error(message)

    def command_get(self, args: list[str]) -> None:
        if not args:
            self._print("usage: get <key>")
            return
        value = self.ctx.display(args[0])
        if value is None:
            self._error(f"unknown setting {args[0]!r}")
            return
        self._print(Text(f"{args[0]} = {value!r}"))

    def command_show(self, args: list[str]) -> None:
        section = args[0].lower() if args else "all"
        if section not in SECTIONS:
            self._error(
                f"unknown section {section!r}; choose from: {', '.join(SECTIONS)}"
            )
            return
        data = redacted_config_dict(self.ctx.config)
        if section == "all":
            show_configuration(self.ctx.config, as_json=False)
        elif section == "secrets":
            self._render_mapping({"secrets": data["secrets"]}, title="secrets")
        else:
            self._render_mapping({section: data[section]}, title=f"{section} configuration")

    def _render_mapping(self, mapping: dict[str, Any], *, title: str) -> None:
        table = Table(title=title, box=None, show_header=False, pad_edge=False)
        table.add_column("key", style="bold cyan", no_wrap=True)
        table.add_column("value")
        for section, body in mapping.items():
            if isinstance(body, dict):
                for key, value in self._flatten(body):
                    table.add_row(Text(f"{section}.{key}"), Text(str(value)))
            else:
                table.add_row(Text(section), Text(str(body)))
        self._print(table)

    @staticmethod
    def _flatten(body: dict[str, Any], prefix: str = "") -> list[tuple[str, Any]]:
        rows: list[tuple[str, Any]] = []
        for key, value in body.items():
            full = f"{prefix}.{key}" if prefix else key
            if isinstance(value, dict):
                rows.extend(Shell._flatten(value, full))
            elif isinstance(value, (list, tuple)):
                rows.append((full, ", ".join(str(v) for v in value) or "-"))
            else:
                rows.append((full, value))
        return rows

    def command_save(self, args: list[str]) -> None:
        ok, message = self.ctx.save()
        (self._ok if ok else self._error)(message)

    def command_reload(self, args: list[str]) -> None:
        ok, message = self.ctx.reload()
        if ok:
            apply_theme(self.console, self.ctx.config.ui.theme.value)
        (self._ok if ok else self._error)(message)

    # -- modules / channels ------------------------------------------------
    def command_modules(self, args: list[str]) -> None:
        if not args:
            self._render_modules()
            return
        action, name = args[0], (args[1] if len(args) > 1 else "")
        if action in {"on", "off"} and name:
            ok, message = self.ctx.set_detector(name, action == "on")
            (self._ok if ok else self._error)(message)
            return
        self._print("usage: modules [on|off] <name>   (bare `modules` lists them)")

    def command_channels(self, args: list[str]) -> None:
        if not args:
            self._render_channels()
            return
        action, name = args[0], (args[1] if len(args) > 1 else "")
        if action in {"on", "off"} and name:
            ok, message = self.ctx.set_channel(name, action == "on")
            (self._ok if ok else self._error)(message)
            return
        self._print("usage: channels [on|off] <name>   (bare `channels` lists them)")

    def _render_modules(self) -> None:
        table = Table(title="Detector modules", box=None, pad_edge=False)
        table.add_column("Module")
        table.add_column("State")
        for name in KNOWN_DETECTORS:
            enabled = name in self.ctx.config.detection.enabled
            state = Text("on", style="green") if enabled else Text("off", style="dim")
            table.add_row(Text(name), state)
        self._print(table)

    def _render_channels(self) -> None:
        table = Table(title="Alert channels", box=None, pad_edge=False)
        table.add_column("Channel")
        table.add_column("State")
        for name in KNOWN_CHANNELS:
            enabled = name in self.ctx.config.alerts.enabled
            state = Text("on", style="green") if enabled else Text("off", style="dim")
            table.add_row(Text(name), state)
        self._print(table)

    # -- status ------------------------------------------------------------
    def command_status(self, args: list[str]) -> None:
        counts = self._counts()
        cfg = self.ctx.config
        state_style = {"running": "green", "stopped": "yellow", "error": "red"}.get(
            self.ctx.state, "white"
        )
        provider = cfg.secrets.llm_provider.value
        model = cfg.secrets.provider_settings()[2]

        table = Table(title="Status", box=None, show_header=False, pad_edge=False)
        table.add_column("key", style="bold cyan", no_wrap=True)
        table.add_column("value")
        table.add_row("state", Text(self.ctx.state.upper(), style=state_style))
        table.add_row("interface", Text(cfg.capture.interface))
        table.add_row("provider", Text(f"{provider} / {model}"))
        table.add_row("detectors", Text(f"{len([d for d in KNOWN_DETECTORS if d in cfg.detection.enabled])}/{len(KNOWN_DETECTORS)} enabled"))
        table.add_row("channels", Text(", ".join(cfg.alerts.enabled) or "none"))
        table.add_row("events", Text(str(counts["events"])))
        table.add_row("alerts", Text(str(counts["alerts"])))
        self._print(table)

        missing = self.ctx.missing_required()
        if missing:
            self._print(
                Text("missing: ", style="yellow")
                + Text(", ".join(dict.fromkeys(missing)))
            )

    def _counts(self) -> dict[str, int]:
        db_path = resolve_storage_path(self.ctx.config.storage.db_path)
        try:
            db = Database(db_path)
        except Exception:
            return {"events": 0, "alerts": 0}
        try:
            return {"events": db.count_events(), "alerts": db.count_alerts()}
        finally:
            db.close()

    # -- defensive agent ---------------------------------------------------
    def _agent_runtime(self) -> AgentRuntime:
        if self._agent is None:
            model = None
            try:
                model = build_agent_model(self.ctx.config)
            except NetaresenalError as exc:
                self._print(
                    Text(f"agent model unavailable: {exc}", style="yellow")
                )
            self._agent = AgentRuntime(
                config=self.ctx.config,
                model=model,
                db_path=resolve_storage_path(self.ctx.config.storage.db_path),
                audit_path=resolve_storage_path(self.ctx.config.agent.audit_path),
            )
            self._agent.start()
        return self._agent

    def _agent_chat(self, question: str) -> None:
        if not question.strip():
            self._print("usage: ask <question>")
            return
        try:
            reply = self._agent_runtime().ask(question)
        except NetaresenalError as exc:
            self._error(str(exc))
            return
        except Exception as exc:
            self._error(f"agent: {exc}")
            return
        self._print(Text(reply.text))
        if reply.tool_calls:
            self._print(Text("tools: " + ", ".join(reply.tool_calls), style="dim"))
        if reply.used_fallback:
            self._print(Text("local fallback; no action was taken.", style="dim"))

    def command_agent_ask(self, args: list[str]) -> None:
        self._agent_chat(" ".join(args))

    def command_agent_incidents(self, args: list[str]) -> None:
        minutes = self._parse_minutes(args)
        if minutes is None:
            return
        try:
            incidents = self._agent_runtime().list_incidents(minutes)
        except NetaresenalError as exc:
            self._error(str(exc))
            return
        if not incidents:
            self._print(
                Text(f"no incidents in the last {minutes} minute(s)", style="dim")
            )
            return
        table = Table(title=f"Incidents ({len(incidents)})", box=None)
        table.add_column("ID")
        table.add_column("Severity")
        table.add_column("Source")
        table.add_column("Destination")
        table.add_column("Detectors", overflow="fold")
        table.add_column("Events", justify="right")
        table.add_column("Last seen")
        for incident in incidents:
            severity = str(incident.get("severity", "")).upper()
            table.add_row(
                str(incident.get("id", "")),
                Text(severity, style=_SEVERITY_STYLE.get(severity, "")),
                str(incident.get("src_ip") or "-"),
                str(incident.get("dst_ip") or "-"),
                ", ".join(incident.get("detectors") or []),
                str(incident.get("count", "")),
                self._local_time(incident.get("updated_at")),
            )
        self._print(table)

    def command_agent_report(self, args: list[str]) -> None:
        minutes = self._parse_minutes(args)
        if minutes is None:
            return
        try:
            report = self._agent_runtime().report(minutes)
        except NetaresenalError as exc:
            self._error(str(exc))
            return
        self._print(Text(report))

    def command_agent_status(self, args: list[str]) -> None:
        try:
            status = self._agent_runtime().status()
        except NetaresenalError as exc:
            self._error(str(exc))
            return
        table = Table(title="Defensive agent", box=None)
        table.add_column("Setting")
        table.add_column("Value", overflow="fold")
        for key in (
            "session",
            "profile",
            "model",
            "autonomy",
            "steps",
            "max_steps",
            "events",
            "db",
            "audit",
        ):
            table.add_row(key, str(status.get(key, "")))
        self._print(table)

    def command_agent_tools(self, args: list[str]) -> None:
        try:
            tools = self._agent_runtime().tools()
        except NetaresenalError as exc:
            self._error(str(exc))
            return
        table = Table(title="Agent tools", box=None)
        table.add_column("Tool")
        table.add_column("Risk")
        table.add_column("Purpose", overflow="fold")
        for tool in tools:
            table.add_row(tool["name"], tool["risk"], tool["description"])
        self._print(table)

    def _parse_minutes(self, args: list[str], *, default: int = 1_440) -> int | None:
        if not args:
            return default
        try:
            return max(1, min(int(args[0]), 10_080))
        except ValueError:
            self._error(f"invalid minutes {args[0]!r}")
            return None

    # -- monitor lifecycle -------------------------------------------------
    def command_run(self, args: list[str]) -> None:
        self._start_monitor()

    def command_stop(self, args: list[str]) -> None:
        self._stop_monitor()

    def command_restart(self, args: list[str]) -> None:
        self._stop_monitor()
        self._start_monitor()

    def _start_monitor(self) -> None:
        if self._process is not None and self._process.poll() is None:
            self._print("[yellow]the monitor is already running[/yellow]")
            return

        missing = self.ctx.missing_required()
        if missing:
            self._error(
                "configure first: " + ", ".join(dict.fromkeys(missing))
                + " (use `setup` or `set`)"
            )
            return
        problem = capture_permission_problem()
        if problem:
            self._error(problem)
            return

        command = [
            sys.executable,
            "-m",
            "netaresenal.cli",
            "run",
            "--config",
            str(self.ctx.config_path),
            "--env-file",
            str(self.ctx.env_path),
        ]
        try:
            self._process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            self._error(f"could not start the monitor: {exc}")
            return
        self.ctx.state = "running"
        self._pump_thread = threading.Thread(
            target=self._pump_process, args=(self._process,), daemon=True
        )
        self._pump_thread.start()
        self._ok("monitor started")

    def _stop_monitor(self) -> None:
        process = self._process
        if process is None or process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        self._process = None
        self.ctx.state = "stopped"
        self._print("[yellow]monitor stopped[/yellow]")

    def _pump_process(self, process: subprocess.Popen[str]) -> None:
        assert process.stdout is not None
        for line in process.stdout:
            self._write(line.rstrip())
        if self._process is process:
            self._process = None
            self.ctx.state = "stopped" if process.returncode == 0 else "error"

    # -- events / traffic / packets ---------------------------------------
    def command_events(self, args: list[str]) -> None:
        limit = 20
        if args:
            try:
                limit = max(1, min(int(args[0]), 500))
            except ValueError:
                self._error(f"invalid count {args[0]!r}")
                return
        db_path = resolve_storage_path(self.ctx.config.storage.db_path)
        db: Database | None = None
        try:
            db = Database(db_path)
            rows = db.recent_findings(limit)
        except Exception as exc:
            self._error(f"could not read events: {exc}")
            return
        finally:
            if db is not None:
                db.close()

        if not rows:
            self._print("[dim]no events recorded yet[/dim]")
            return
        table = Table(title=f"Recent events ({len(rows)})", box=None)
        table.add_column("Time")
        table.add_column("Severity")
        table.add_column("Detector")
        table.add_column("Source")
        table.add_column("Destination")
        table.add_column("Summary", overflow="fold")
        for row in rows:
            severity = str(row.get("final_severity", "")).upper()
            style = _SEVERITY_STYLE.get(severity, "")
            detector = str(row.get("detector", ""))
            if row.get("kind") == "review":
                detector = "llm-review"
            table.add_row(
                Text(self._local_time(row.get("created_at"))),
                Text(severity, style=style),
                Text(detector),
                Text(str(row.get("src_ip") or "-")),
                Text(str(row.get("dst_ip") or "-")),
                Text(str(row.get("summary", ""))),
            )
        self._print(table)

    def command_traffic(self, args: list[str]) -> None:
        seconds = self._parse_seconds(args, default=5)
        self._print(f"[dim]capturing for {seconds}s...[/dim]")
        packets: list[dict[str, Any]] = []

        def emit(packet: Any) -> None:
            packets.append(
                {
                    "timestamp": packet.timestamp,
                    "src_ip": packet.src_ip,
                    "dst_ip": packet.dst_ip,
                    "src_port": packet.src_port,
                    "dst_port": packet.dst_port,
                    "protocol": packet.protocol,
                    "length": packet.length,
                    "dns_query": packet.dns_query,
                }
            )

        self._sniff(seconds, emit)
        snapshot = analyze_traffic(packets, window_seconds=seconds)
        if snapshot.packet_count == 0:
            self._print("[dim]no packets captured[/dim]")
            return
        self._render_traffic(snapshot, seconds)

    def command_packets(self, args: list[str]) -> None:
        seconds = self._parse_seconds(args, default=10)
        self._print(f"[dim]streaming packets for {seconds}s (Ctrl+C to stop early)...[/dim]")
        self._sniff(seconds, self._emit_packet)
        self._print("[dim]capture finished[/dim]")

    # -- persistent live sniffer (bettercap-style) -------------------------
    def command_sniff_on(self, args: list[str]) -> None:
        self._start_sniffing(" ".join(args).strip())

    def command_sniff_off(self, args: list[str]) -> None:
        self._stop_sniffing()

    def command_sniff_pause(self, args: list[str]) -> None:
        if not self._sniff_running():
            self._error("live sniffing is not running; start it with `sniff on`")
            return
        self._sniff_paused = True
        self._ok("live display paused; counters keep running")

    def command_sniff_resume(self, args: list[str]) -> None:
        if not self._sniff_running():
            self._error("live sniffing is not running; start it with `sniff on`")
            return
        self._sniff_paused = False
        self._ok("live display resumed")

    def command_sniff_status(self, args: list[str]) -> None:
        if not self._sniff_running():
            self._print("[dim]live sniffing: off[/dim]")
            return
        elapsed = max(time.monotonic() - self._sniff_started, 0.001)
        state = "paused" if self._sniff_paused else "running"
        self._print(Text(f"live sniffing: {state}", style="bold"))
        self._print(Text(f"  interface: {self._sniff_interface}"))
        self._print(Text(f"  filter:    {self._sniff_filter or 'none'}"))
        self._print(
            Text(
                f"  uptime:    {elapsed:.0f}s  packets: {self._sniff_count}  "
                f"bytes: {self._sniff_bytes}  rate: "
                f"{self._sniff_count / elapsed:.1f} pkt/s"
            )
        )

    def command_sniff_stats(self, args: list[str]) -> None:
        if self._sniff_count == 0:
            self._print("[dim]no packets captured yet[/dim]")
            return
        elapsed = max(time.monotonic() - self._sniff_started, 0.001)
        protocols = Table(
            title=f"Protocols ({self._sniff_count} packets, {elapsed:.0f}s)",
            box=None,
        )
        protocols.add_column("Protocol")
        protocols.add_column("Packets", justify="right")
        protocols.add_column("Share", justify="right")
        for protocol, count in self._sniff_protocols.most_common(10):
            protocols.add_row(
                Text(protocol),
                Text(str(count)),
                Text(f"{count / self._sniff_count:.0%}"),
            )
        self._print(protocols)

        talkers = Table(title="Top talkers", box=None)
        talkers.add_column("Flow")
        talkers.add_column("Packets", justify="right")
        for flow, count in self._sniff_talkers.most_common(10):
            talkers.add_row(Text(flow), Text(str(count)))
        self._print(talkers)

    def command_sniff_reset(self, args: list[str]) -> None:
        self._reset_sniff_counters()
        self._ok("live sniff counters reset")

    def command_sniff_filter(self, args: list[str]) -> None:
        expression = " ".join(args).strip()
        if not expression:
            self._print("usage: sniff filter <bpf expression>")
            return
        if self._sniff_running():
            self._stop_sniffing(quiet=True)
            self._start_sniffing(expression)
            return
        self._sniff_filter = expression
        self._ok(f"capture filter set to {expression}; `sniff on` starts it")

    def _sniff_running(self) -> bool:
        thread = self._sniff_thread
        return thread is not None and thread.is_alive()

    def _reset_sniff_counters(self) -> None:
        with self._lock:
            self._sniff_count = 0
            self._sniff_bytes = 0
            self._sniff_protocols.clear()
            self._sniff_talkers.clear()
            self._sniff_started = time.monotonic()

    def _start_sniffing(self, expression: str = "") -> None:
        """Start the background sniffer that feeds the prompt in real time."""

        if self._sniff_running():
            self._error("live sniffing is already running; use `sniff off` first")
            return
        interface = self.ctx.config.capture.interface
        requested = expression.strip() or self._sniff_filter
        if requested is None:
            bpf = self.ctx.config.capture.bpf_filter
        elif requested.strip().lower() in {"all", "any", "none", "*"}:
            bpf = ""
        else:
            bpf = requested.strip()
        problem = capture_permission_problem()
        if problem is not None:
            self._error(problem)
            return
        self._sniff_interface = interface
        self._sniff_filter = bpf
        self._sniff_paused = False
        self._sniff_stop.clear()
        self._reset_sniff_counters()
        self._sniff_thread = threading.Thread(
            target=self._sniff_worker,
            args=(interface, bpf),
            name="netaresenal-live-sniff",
            daemon=True,
        )
        self._sniff_thread.start()
        self._ok(
            f"live sniffing on {interface} (filter: {bpf or 'none'}); "
            "`sniff off` stops, `sniff stats` shows counters"
        )

    def _stop_sniffing(self, *, quiet: bool = False) -> None:
        thread = self._sniff_thread
        if thread is None or not thread.is_alive():
            self._sniff_thread = None
            if not quiet:
                self._print("[dim]live sniffing is not running[/dim]")
            return
        self._sniff_stop.set()
        thread.join(timeout=5.0)
        if thread.is_alive():
            self._error("live capture did not stop within 5s")
            return
        self._sniff_thread = None
        if not quiet:
            self._ok("live sniffing stopped")

    def _sniff_worker(self, interface: str, bpf: str) -> None:
        runner = None
        try:
            capture = self.ctx.config.capture.model_copy(
                update={"interface": interface, "bpf_filter": bpf}
            )
            runner = create_runner(capture)
            runner.start()
            while not self._sniff_stop.is_set():
                packet = runner.read(timeout=0.5)
                if packet is None:
                    continue
                self._record_sniff_packet(packet)
                if not self._sniff_paused:
                    self._emit_packet(packet)
        except Exception as exc:  # keep the shell alive if the backend dies
            if not self._sniff_stop.is_set():
                self._error(f"live sniff stopped: {exc}")
        finally:
            if runner is not None:
                with contextlib.suppress(Exception):
                    runner.stop()
            self._sniff_thread = None

    def _record_sniff_packet(self, packet: Any) -> None:
        protocol = str(packet.protocol or "?")
        source = str(packet.src_ip or packet.src_mac or "-")
        destination = str(packet.dst_ip or packet.dst_mac or "-")
        with self._lock:
            self._sniff_count += 1
            self._sniff_bytes += int(packet.length or 0)
            self._sniff_protocols[protocol] += 1
            self._sniff_talkers[f"{source} -> {destination}"] += 1

    @staticmethod
    def _parse_seconds(args: list[str], *, default: int) -> int:
        if not args:
            return default
        try:
            return max(1, min(int(args[0]), 300))
        except ValueError:
            return default

    def _sniff(self, seconds: int, emit: Any) -> None:
        """Run a short on-demand tshark capture, calling ``emit`` per packet."""

        command = build_tshark_command(
            interface=self.ctx.config.capture.interface,
            bpf_filter=self.ctx.config.capture.bpf_filter,
        )
        # tshark's own autostop makes the on-demand capture end even when the
        # interface is idle and no packets ever reach stdout.
        command[1:1] = ["-a", f"duration:{seconds}"]
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            self._error(f"could not start capture: {exc}")
            return
        self._sniff_process = process
        deadline = time.monotonic() + seconds
        try:
            assert process.stdout is not None
            for line in process.stdout:
                if time.monotonic() > deadline:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    packet = parse_ek_packet(json.loads(line))
                except (json.JSONDecodeError, ValueError):
                    continue
                if packet is not None:
                    emit(packet)
        except KeyboardInterrupt:
            pass
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
            self._sniff_process = None

    def _emit_packet(self, packet: Any) -> None:
        timestamp = time.strftime("%H:%M:%S", time.localtime(packet.timestamp))
        source = str(packet.src_ip or "-")
        destination = str(packet.dst_ip or "-")
        if packet.src_port is not None:
            source += f":{packet.src_port}"
        if packet.dst_port is not None:
            destination += f":{packet.dst_port}"
        info = str(packet.info or "")[:80]
        protocol = str(packet.protocol or "?")
        length = str(packet.length or 0)
        self._write(
            f"{timestamp}  {protocol:<8} {source:<22} -> {destination:<22} "
            f"{length:>6}  {info}"
        )

    def _render_traffic(self, snapshot: Any, seconds: int) -> None:
        overview = Text()
        overview.append(f"Traffic (last {seconds}s): ", style="bold")
        overview.append(f"{snapshot.packet_count} packets", style="bold")
        overview.append(f" · {snapshot.packets_per_second:.0f} pkt/s", style="bold cyan")
        overview.append(f" · {self._human_bytes(snapshot.byte_count)}", style="bold")
        overview.append(f" · {snapshot.flow_count} flows", style="bold")
        overview.append(f" · {snapshot.external_hosts} external hosts", style="bold")
        self._print(overview)

        talkers = Table(title="Top talkers", box=None, pad_edge=False)
        talkers.add_column("Host")
        talkers.add_column("Packets")
        talkers.add_column("Bytes")
        for item in snapshot.top_talkers:
            talkers.add_row(
                Text(str(item["host"])),
                Text(str(item["packets"])),
                Text(self._human_bytes(item["bytes"])),
            )
        self._print(talkers)

        if snapshot.beacons:
            beacons = Table(title="Beaconing candidates", box=None, pad_edge=False)
            beacons.add_column("Flow")
            beacons.add_column("Interval")
            beacons.add_column("Jitter")
            for item in snapshot.beacons:
                beacons.add_row(
                    Text(str(item["flow"])),
                    Text(f"{item['interval_seconds']:.1f}s"),
                    Text(f"{item['jitter']:.0%}"),
                )
            self._print(beacons)

    @staticmethod
    def _human_bytes(value: float) -> str:
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if abs(value) < 1024 or unit == "TB":
                return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
            value /= 1024
        return f"{value:.1f} TB"

    # -- interfaces / wifi -------------------------------------------------
    def command_interfaces(self, args: list[str]) -> None:
        infos = list_interfaces()
        if not infos:
            self._print("[dim]no network interfaces detected[/dim]")
            return
        table = Table(title="Interfaces", box=None)
        table.add_column("Interface")
        table.add_column("Addresses")
        table.add_column("Type")
        table.add_column("Mode")
        table.add_column("Default")
        for info in infos:
            wireless = interface_wireless_info(info.name)
            if wireless["monitor_mode"]:
                mode = "monitor"
            elif wireless["wireless"]:
                mode = "Wi-Fi (managed)"
            else:
                mode = "wired"
            kind = f"USB · {info.usb_name}" if info.is_usb else "physical"
            table.add_row(
                Text(info.name),
                Text(", ".join(info.addresses) or "no address"),
                Text(kind),
                Text(mode),
                Text("yes" if info.is_default else ""),
            )
        self._print(table)

    def _wifi_seconds(self, args: list[str], default: int) -> int | None:
        if not args:
            return default
        try:
            value = int(args[0])
        except ValueError:
            self._error(f"invalid duration {args[0]!r}")
            return None
        if not 1 <= value <= 3600:
            self._error("duration must be between 1 and 3600 seconds")
            return None
        return value

    def _wifi_count(self, args: list[str], default: int) -> int:
        if not args:
            return default
        try:
            value = int(args[0])
        except ValueError:
            self._error(f"invalid packet count {args[0]!r}")
            return default
        return max(1, min(value, 1000))

    def _wifi_target_or_error(self) -> dict[str, object] | None:
        if self._wifi_target is None:
            self._error(
                "no target selected; run `scan`, then `target <bssid>` or `target <ssid>`"
            )
            return None
        return self._wifi_target

    def _wifi_show_aps(
        self, aps: list[dict[str, object]], *, reset_target: bool = True
    ) -> None:
        self._wifi_aps = aps
        if reset_target:
            self._wifi_target = None
        table = Table(title="Access points", box=None)
        table.add_column("", justify="right")
        table.add_column("SSID")
        table.add_column("BSSID")
        table.add_column("Channel", justify="right")
        table.add_column("Signal", justify="right")
        for index, ap in enumerate(aps, start=1):
            signal = (
                f"{ap['signal']:.0f} dBm"
                if isinstance(ap.get("signal"), (int, float))
                else "-"
            )
            table.add_row(
                Text(str(index)),
                Text(str(ap.get("ssid") or "<hidden>")),
                Text(str(ap.get("bssid") or "")),
                Text(str(ap.get("channel") or "-")),
                Text(signal),
            )
        self._print(table)
        self._print(
            Text(
                "select one with `target <n>`, `target <bssid>`, or `target <ssid>`",
                style="dim",
            )
        )

    def command_wifi(self, args: list[str]) -> None:
        if not args:
            self._print(
                "usage: wifi status|setup [interface|driver|monitor]|install|"
                "scan [s]|list|"
                "target <bssid|ssid|n>|kick [n]|handshake [s]|wpscrack [wordlist]|"
                "eviltwins [status|dry-run|start]|pcap [s]|channel <n>|restore"
            )
            return

        sub, rest = args[0].lower(), args[1:]
        iface = self.ctx.config.capture.interface

        if sub == "status":
            info = interface_wireless_info(iface)
            missing = wifi_toolkit.missing_dependencies()
            text = Text()
            text.append(f"interface: {iface}\n")
            text.append(f"wireless: {'yes' if info['wireless'] else 'no'}\n")
            text.append(
                f"mode: {'monitor' if info['monitor_mode'] else 'managed'}\n"
            )
            fallback = self._find_monitor_interface(exclude=iface)
            if fallback:
                text.append(f"monitor radio: {fallback}\n")
            driver = interface_driver(iface)
            text.append(f"driver: {driver or 'unknown'}\n")
            text.append(
                "tools: "
                + ("ready" if not missing else "missing " + ", ".join(missing))
                + "\n"
            )
            if self._wifi_target is not None:
                text.append(
                    f"target: {self._wifi_target.get('ssid')} "
                    f"({self._wifi_target.get('bssid')}) "
                    f"channel {self._wifi_target.get('channel')}"
                )
            else:
                text.append("target: none")
            self._print(text)
        elif sub in {"install", "deps"}:
            missing = wifi_toolkit.missing_dependencies()
            if not missing:
                self._ok("all Wi-Fi tools are installed")
            else:
                self._print(Text("missing tools: " + ", ".join(missing), style="yellow"))
                self._print(Text(wifi_toolkit.install_hint(missing), style="dim"))
        elif sub in {"setup", "prepare"}:
            if not rest:
                if not interface_wireless_info(iface)["wireless"] and sys.stdin.isatty():
                    chosen = self._choose_configured_interface()
                    if chosen:
                        iface = chosen
                elif interface_wireless_info(iface)["monitor_mode"]:
                    self._wifi_monitor_active = True
                    self._ok(f"monitor mode already active on {iface}")
                    return
                self._print(
                    Text(
                        "preparing adapter, driver, and monitor mode...", style="dim"
                    )
                )
                ok, message, previous = wifi_toolkit.prepare(iface)
                self._wifi_nm_state = previous
                if ok:
                    self._wifi_monitor_active = True
                    self._ok(message)
                else:
                    self._error(message)
                return
            action, options = rest[0].lower(), rest[1:]
            if action == "interface":
                chosen = options[0] if options else self._choose_configured_interface()
                if not chosen:
                    return
                self._apply_capture_interface(chosen)
                ok, message = self.ctx.save()
                (self._ok if ok else self._error)(message)
                return
            if action == "driver":
                if not options:
                    current = interface_driver(iface)
                    self._print(Text(f"current driver: {current or 'unknown'}"))
                    self._print(
                        Text(
                            f"preferred: {wifi_toolkit.preferred_driver()}  "
                            f"fallback: {wifi_toolkit.fallback_driver()}",
                            style="dim",
                        )
                    )
                    self._print(
                        Text(
                            "usage: setup driver <preferred|fallback|<name>>",
                            style="dim",
                        )
                    )
                    return
                choice = options[0].lower()
                if choice in {"preferred", "monitor"}:
                    driver_target = wifi_toolkit.preferred_driver()
                elif choice in {"fallback", "managed"}:
                    driver_target = wifi_toolkit.fallback_driver()
                else:
                    driver_target = choice
                self._print(
                    Text(
                        f"switching {iface} to driver {driver_target}...",
                        style="dim",
                    )
                )
                ok, message = switch_driver(iface, driver_target)
                if ok:
                    self._wifi_monitor_active = False
                (self._ok if ok else self._error)(message)
            elif action == "monitor":
                if not options or options[0] not in {"on", "off"}:
                    self._print("usage: wifi setup monitor on|off")
                    return
                enable = options[0] == "on"
                ok, message = set_monitor_mode(iface, enable=enable)
                if ok:
                    self._wifi_monitor_active = enable
                (self._ok if ok else self._error)(message)
            else:
                self._print(
                    "usage: wifi setup [interface [name] | "
                    "driver [preferred|fallback|<name>] | monitor on|off]"
                )
        elif sub == "scan":
            seconds = self._wifi_seconds(rest, wifi_toolkit.DEFAULT_SCAN_SECONDS)
            if seconds is None:
                return
            monitor_iface = self._ensure_monitor(iface)
            if monitor_iface is None:
                return
            iface = monitor_iface
            popup = wifi_toolkit.xterm_scan_available()
            window = " in an xterm window" if popup else ""
            self._print(
                Text(
                    f"scanning with airodump-ng for {seconds}s{window}...",
                    style="dim",
                )
            )
            aps, error = wifi_toolkit.scan(iface, seconds=seconds, popup=popup)
            if error:
                self._error(error)
                return
            if not aps:
                self._print(Text("no networks found", style="dim"))
                return
            self._wifi_show_aps(aps)
        elif sub == "list":
            if not self._wifi_aps:
                self._error("no scan results yet; run `scan` first")
                return
            self._wifi_show_aps(self._wifi_aps, reset_target=False)
        elif sub == "target":
            if not rest:
                self._print("usage: wifi target <bssid|ssid|n>")
                return
            if not self._wifi_aps:
                self._error("no scan results yet; run `scan` first")
                return
            selector = " ".join(rest).strip()
            target: dict[str, object] | None = None
            try:
                index = int(selector)
            except ValueError:
                index = None
            if index is not None:
                if not 1 <= index <= len(self._wifi_aps):
                    self._error(f"target must be between 1 and {len(self._wifi_aps)}")
                    return
                target = self._wifi_aps[index - 1]
            else:
                needle = selector.lower()
                matches = [
                    ap
                    for ap in self._wifi_aps
                    if str(ap.get("bssid") or "").lower() == needle
                    or str(ap.get("ssid") or "").lower() == needle
                ]
                if not matches:
                    self._error(f"no access point matches {selector!r}")
                    return
                if len(matches) > 1:
                    self._error("multiple access points match; use the BSSID")
                    return
                target = matches[0]
            self._wifi_target = target
            self._ok(
                f"target: {target.get('ssid')} "
                f"({target.get('bssid')}) "
                f"channel {target.get('channel')}"
            )
        elif sub in {"kick", "deauth"}:
            target = self._wifi_target_or_error()
            if target is None:
                return
            monitor_iface = self._ensure_monitor(iface)
            if monitor_iface is None:
                return
            iface = monitor_iface
            count = self._wifi_count(rest, wifi_toolkit.DEFAULT_DEAUTH_COUNT)
            channel = target.get("channel")
            ok, message = wifi_toolkit.deauth(
                iface,
                str(target.get("bssid") or ""),
                channel if isinstance(channel, int) else None,
                count=count,
            )
            (self._ok if ok else self._error)(message)
        elif sub in {"handshake", "capture"}:
            target = self._wifi_target_or_error()
            if target is None:
                return
            monitor_iface = self._ensure_monitor(iface)
            if monitor_iface is None:
                return
            iface = monitor_iface
            seconds = self._wifi_seconds(
                rest, wifi_toolkit.DEFAULT_HANDSHAKE_SECONDS
            )
            if seconds is None:
                return
            channel = target.get("channel")
            self._print(
                Text(
                    f"capturing handshake for {seconds}s while deauthing clients...",
                    style="dim",
                )
            )
            path, error = wifi_toolkit.capture_handshake(
                iface,
                str(target.get("bssid") or ""),
                channel if isinstance(channel, int) else None,
                seconds=seconds,
            )
            if error:
                self._error(error)
                return
            assert path is not None
            self._wifi_handshake = path
            self._wifi_handshake_bssid = str(target.get("bssid") or "") or None
            self._ok(f"handshake saved: {path}")
            self._print(Text("crack it with: wpscrack <wordlist>", style="dim"))
        elif sub in {"wpscrack", "wpa"}:
            target = self._wifi_target_or_error()
            if target is None:
                return
            wordlist = rest[0] if rest else str(wifi_toolkit.wordlist_path())
            bssid = str(target.get("bssid") or "") or None
            channel = target.get("channel")
            path = self._wifi_handshake
            if path is None or not path.exists() or self._wifi_handshake_bssid != bssid:
                monitor_iface = self._ensure_monitor(iface)
                if monitor_iface is None:
                    return
                iface = monitor_iface
                self._print(
                    Text(
                        "capturing a handshake, then cracking it with "
                        f"{wordlist}...",
                        style="dim",
                    )
                )
                path, error = wifi_toolkit.capture_handshake(
                    iface,
                    bssid or "",
                    channel if isinstance(channel, int) else None,
                    seconds=wifi_toolkit.DEFAULT_HANDSHAKE_SECONDS,
                )
                if error:
                    self._error(error)
                    return
                assert path is not None
                self._wifi_handshake = path
                self._wifi_handshake_bssid = bssid
                self._ok(f"handshake saved: {path}")
            else:
                self._print(Text(f"cracking with {wordlist}...", style="dim"))
            ok, message, log_path = wifi_toolkit.crack(path, wordlist, bssid)
            (self._ok if ok else self._error)(message)
            self._print(Text(f"log: {log_path}", style="dim"))
        elif sub in {"eviltwins", "evil-twin", "evil_twin", "eviltwin"}:
            self._wifi_evil_twins(rest)
        elif sub in {"pcap", "dump"}:
            target = self._wifi_target_or_error()
            if target is None:
                return
            monitor_iface = self._ensure_monitor(iface)
            if monitor_iface is None:
                return
            iface = monitor_iface
            seconds = self._wifi_seconds(rest, wifi_toolkit.DEFAULT_PCAP_SECONDS)
            if seconds is None:
                return
            channel = target.get("channel")
            self._print(Text(f"capturing pcap for {seconds}s...", style="dim"))
            path, error = wifi_toolkit.capture_pcap(
                iface,
                str(target.get("bssid") or ""),
                channel if isinstance(channel, int) else None,
                seconds=seconds,
            )
            if error:
                self._error(error)
                return
            self._ok(f"pcap saved: {path}")
        elif sub == "channel":
            if not rest:
                self._print("usage: wifi channel <n>")
                return
            try:
                channel = int(rest[0])
            except ValueError:
                self._error(f"invalid channel {rest[0]!r}")
                return
            monitor_iface = self._ensure_monitor(iface)
            if monitor_iface is None:
                return
            iface = monitor_iface
            ok, message = set_channel(iface, channel)
            (self._ok if ok else self._error)(message)
        elif sub in {"restore", "cleanup"}:
            message = wifi_toolkit.restore(iface, self._wifi_nm_state)
            self._wifi_monitor_active = False
            self._wifi_nm_state = "unknown"
            self._ok(message)
        else:
            self._error(f"unknown wifi subcommand {sub!r}")

    # -- evil twin ---------------------------------------------------------
    def _wifi_evil_twins(self, args: list[str]) -> None:
        """Run or inspect an Evil Twin session from the shell."""

        action = args[0].lower() if args else "status"
        rest = args[1:]
        if action in {"status", "show"}:
            self._wifi_evil_twin_status()
            return
        if action not in {"start", "run", "dry-run", "dryrun", "check"}:
            self._print(
                "usage: eviltwins status|dry-run|start "
                "[--monitor IFACE] [--ap IFACE] "
                "[--bssid BSSID] [--ssid SSID] [--channel N] "
                "[--strategy pmkid_first|evil_twin_only|both] "
                "[--probe] [--no-xterm] [--log-credentials]"
            )
            return

        options = self._wifi_evil_twin_options(rest)
        if options is None:
            return
        dry_run = action in {"dry-run", "dryrun", "check"}
        # A dry run must stay fast and must not start a scan or an attack tool.
        self._wifi_evil_twin_resolve_target(options, allow_scan=not dry_run)
        if dry_run:
            orchestrator = EvilTwinOrchestrator(self.ctx.config, options=options)
            result = orchestrator.dry_run(probe=options.probe)
            self._evil_twin_result = result
            self._wifi_evil_twin_result(result)
            return

        def on_state(state: object, detail: str) -> None:
            message = f"evil-twin: {getattr(state, 'value', state)}"
            if detail:
                message += f" — {detail}"
            self._print(Text(message, style="dim"))

        options.event_callback = on_state
        store = EvilTwinStore(
            resolve_storage_path(self.ctx.config.evil_twin.result_path)
        )
        try:
            orchestrator = EvilTwinOrchestrator(
                self.ctx.config, options=options, store=store
            )
            result = orchestrator.run()
        finally:
            store.close()
        self._evil_twin_result = result
        self._wifi_evil_twin_result(result)

    def _wifi_evil_twin_options(self, args: list[str]) -> EvilTwinOptions | None:
        options = EvilTwinOptions()
        index = 0
        while index < len(args):
            token = args[index]
            if token == "--no-xterm":
                options.open_xterm = False
            elif token == "--xterm":
                options.open_xterm = True
            elif token in {"--probe", "--preflight"}:
                options.probe = True
            elif token == "--log-credentials":
                options.log_credentials = True
            elif token in {
                "--monitor",
                "--monitor-interface",
                "--ap",
                "--ap-interface",
                "--bssid",
                "--ssid",
                "--channel",
                "--strategy",
            }:
                if index + 1 >= len(args):
                    self._error(f"{token} needs a value")
                    return None
                value = args[index + 1]
                index += 1
                if token in {"--monitor", "--monitor-interface"}:
                    options.monitor_interface = value
                elif token in {"--ap", "--ap-interface"}:
                    options.ap_interface = value
                elif token == "--bssid":
                    options.bssid = value
                elif token == "--ssid":
                    options.ssid = value
                elif token == "--channel":
                    try:
                        options.channel = int(value)
                    except ValueError:
                        self._error(f"invalid channel {value!r}")
                        return None
                elif token == "--strategy":
                    try:
                        options.strategy = EvilTwinStrategy(value.strip().lower())
                    except ValueError:
                        self._error(
                            "strategy must be pmkid_first, evil_twin_only, or both"
                        )
                        return None
            else:
                self._error(f"unknown eviltwins option {token!r}")
                return None
            index += 1
        return options

    def _wifi_evil_twin_resolve_target(
        self, options: EvilTwinOptions, *, allow_scan: bool = True
    ) -> None:
        """Derive the target network from the scan result, scanning if needed."""

        if options.bssid and options.ssid and options.channel is not None:
            return

        target = self._wifi_target
        if target is None and self._wifi_aps:
            target = wifi_toolkit.strongest_ap(self._wifi_aps)
            if target is not None:
                self._print(
                    Text(
                        f"no target selected; using strongest AP {target.get('ssid')!r}",
                        style="dim",
                    )
                )
        if target is None:
            if not allow_scan:
                self._print(
                    Text(
                        "no target selected; pass --bssid/--ssid/--channel "
                        "or run a scan first",
                        style="dim",
                    )
                )
                return
            target = self._wifi_evil_twin_auto_scan(options)
        if target is None:
            return

        if not options.bssid:
            options.bssid = str(target.get("bssid") or "") or None
        if not options.ssid:
            options.ssid = str(target.get("ssid") or "") or None
        if options.channel is None:
            channel = target.get("channel")
            if isinstance(channel, int):
                options.channel = channel

    def _wifi_evil_twin_auto_scan(
        self, options: EvilTwinOptions
    ) -> dict[str, object] | None:
        """Scan for a target when the shell has no scan results yet."""

        interface, _ = resolve_interfaces(
            options.monitor_interface or self.ctx.config.evil_twin.monitor_interface,
            "",
            preferred=self.ctx.config.capture.interface,
        )
        monitor_iface = self._ensure_monitor(interface)
        if monitor_iface is None:
            return None
        interface = monitor_iface

        seconds = wifi_toolkit.DEFAULT_SCAN_SECONDS
        self._print(
            Text(
                f"no scan results; scanning {interface} for {seconds}s to find a target...",
                style="dim",
            )
        )
        aps, error = wifi_toolkit.scan(
            interface, seconds=seconds, popup=wifi_toolkit.xterm_scan_available()
        )
        if error:
            self._error(error)
            return None
        target = wifi_toolkit.strongest_ap(aps)
        if target is None:
            self._print(Text("no networks found", style="dim"))
            return None
        self._wifi_show_aps(aps)
        self._wifi_target = target
        self._print(
            Text(f"selected strongest AP {target.get('ssid')!r}", style="dim")
        )
        return target

    def _wifi_evil_twin_status(self) -> None:
        config = self.ctx.config.evil_twin
        target = config.target
        selected = self._wifi_target or {}
        monitor, ap = resolve_interfaces(
            config.monitor_interface,
            config.ap_interface,
            preferred=self.ctx.config.capture.interface,
        )
        bssid = target.bssid or str(selected.get("bssid") or "")
        ssid = target.ssid or str(selected.get("ssid") or "") or config.hostapd.ssid
        channel = target.channel or selected.get("channel") or config.hostapd.channel
        text = Text()
        text.append("evil twin\n", style="bold")
        text.append(f"monitor interface: {monitor or 'not detected'}\n")
        text.append(f"AP interface: {ap or 'not detected'}\n")
        text.append(f"target: {ssid} ")
        text.append(f"({bssid or 'no BSSID'}) channel {channel}\n")
        text.append(f"strategy: {config.strategy.value}\n")
        text.append(f"xterm viewers: {'on' if config.open_xterm else 'off'}\n")
        text.append(f"results: {config.result_path}")
        result = self._evil_twin_result
        if result is not None:
            text.append(f"\nlast run: {result.state.value} — {result.message}")
            if result.session_dir is not None:
                text.append(f"\nsession: {result.session_dir}")
            if result.credentials_captured:
                text.append(f"\ncredentials captured: {result.credentials_captured}")
        self._print(text)

    def _wifi_evil_twin_result(self, result: EvilTwinResult) -> None:
        if result.issues:
            self._error(result.message)
            for issue in result.issues:
                self._print(Text(f"  - {issue}", style="yellow"))
            return
        if result.state.value == "error":
            self._error(result.message)
            return
        self._ok(result.message)
        if result.session_dir is not None:
            self._print(Text(f"session: {result.session_dir}", style="dim"))
        if result.credentials_captured:
            self._print(
                Text(
                    f"credentials captured: {result.credentials_captured} "
                    "(plaintext written only with log_credentials)",
                    style="dim",
                )
            )
        if result.pmkid_path is not None:
            self._print(Text(f"PMKID artifact: {result.pmkid_path}", style="dim"))

    # -- providers / validate / doctor / alert / replay -------------------
    def command_providers(self, args: list[str]) -> None:
        check = bool(args) and args[0] == "check"
        cfg = self.ctx.config
        table = Table(title="LLM providers", box=None)
        table.add_column("Provider")
        table.add_column("Active")
        table.add_column("Configured")
        if check:
            table.add_column("Status")
            results = {r.provider.value: r for r in check_all_providers(cfg)}
        for info in PROVIDERS:
            probe = cfg.secrets.model_copy(update={"llm_provider": info.provider})
            api_key, base_url, model = probe.provider_settings()
            configured = bool(base_url.strip() and model.strip())
            if info.requires_key:
                configured = configured and bool(api_key.strip())
            active = "yes" if info.provider is cfg.secrets.llm_provider else ""
            row = [info.label, active, "yes" if configured else "no"]
            if check:
                result = results.get(info.provider.value)
                if result is None:
                    row.append("[dim]not checked[/dim]")
                elif result.ok:
                    row.append(f"[green]OK[/green] ({result.latency_ms:.0f} ms)")
                elif not result.configured:
                    row.append("[yellow]missing[/yellow]")
                else:
                    row.append("[red]FAIL[/red]")
            table.add_row(*row)
        self._print(table)

    def command_validate(self, args: list[str]) -> None:
        self._run_cli(["validate", "--offline"])

    def command_doctor(self, args: list[str]) -> None:
        self._run_cli(["doctor"])

    def _run_cli(self, argv: list[str]) -> None:
        command = [
            sys.executable,
            "-m",
            "netaresenal.cli",
            *argv,
            "--config",
            str(self.ctx.config_path),
            "--env-file",
            str(self.ctx.env_path),
        ]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=120)
        except OSError as exc:
            self._error(f"could not run command: {exc}")
            return
        self._write(result.stdout.rstrip())
        if result.returncode != 0 and result.stderr.strip():
            self._write(result.stderr.rstrip())

    def command_alert(self, args: list[str]) -> None:
        if not args or args[0] != "test":
            self._print("usage: alert test [low|medium|high|critical]")
            return
        severity = Severity.HIGH
        if len(args) > 1:
            try:
                severity = Severity(args[1].lower())
            except ValueError:
                self._error(f"invalid severity {args[1]!r}")
                return
        channels = build_channels(self.ctx.config)
        if not channels:
            self._error("no deliverable alert channels are configured")
            return
        alert = build_test_alert(severity)
        for channel in channels:
            ok = channel.send(alert)
            text = Text(f"{channel.name:<12} ")
            text.append("sent" if ok else "failed", style="green" if ok else "red")
            self._print(text)
            channel.close()

    def command_replay(self, args: list[str]) -> None:
        if not args:
            self._print("usage: replay <file>")
            return
        path = Path(args[0]).expanduser()
        if not path.exists():
            self._error(f"file not found: {path}")
            return
        result = replay_file(
            path,
            config_path=str(self.ctx.config_path),
            env_path=str(self.ctx.env_path),
            use_llm=False,
        )
        self._print(
            f"replayed [bold]{result.packet_count}[/bold] packets in "
            f"[bold]{result.window_count}[/bold] window(s); mode: {result.mode}"
        )
        if not result.items:
            self._print("[dim]no detector fired[/dim]")
            return
        table = Table(title=f"Detected events ({len(result.items)})", box=None)
        table.add_column("Severity")
        table.add_column("Detector")
        table.add_column("Source")
        table.add_column("Destination")
        table.add_column("Summary", overflow="fold")
        for item in sorted(result.items, key=lambda e: severity_rank(e.final_severity), reverse=True):
            style = _SEVERITY_STYLE.get(item.final_severity.value.upper(), "")
            table.add_row(
                Text(item.final_severity.value.upper(), style=style),
                Text(item.event.detector),
                Text(item.event.src_ip or "-"),
                Text(item.event.dst_ip or "-"),
                Text(item.analysis.summary),
            )
        self._print(table)

    # -- ticker ------------------------------------------------------------
    def command_ticker(self, args: list[str]) -> None:
        if not args or args[0] not in {"on", "off"}:
            self._print("usage: ticker on|off")
            return
        if args[0] == "on":
            if self._ticker_thread is not None and self._ticker_thread.is_alive():
                self._print("[yellow]ticker already running[/yellow]")
                return
            self._ticker_stop.clear()
            self._ticker_thread = threading.Thread(target=self._ticker_loop, daemon=True)
            self._ticker_thread.start()
            self._ok("ticker started")
        else:
            self._ticker_stop.set()
            self._print("[dim]ticker stopped[/dim]")

    def _ticker_loop(self) -> None:
        db_path = resolve_storage_path(self.ctx.config.storage.db_path)
        while not self._ticker_stop.is_set():
            try:
                db = Database(db_path)
                rows = db.recent_findings(10, since=self._last_seen or None)
                db.close()
            except Exception:
                break
            for row in rows:
                key = (
                    str(row.get("created_at") or ""),
                    str(row.get("detector") or ""),
                    str(row.get("src_ip") or ""),
                    str(row.get("dst_ip") or ""),
                    str(row.get("summary") or ""),
                )
                if key in self._seen_findings:
                    continue
                self._seen_findings.add(key)
                severity = str(row.get("final_severity", "")).upper()
                self._write(
                    f"[{severity}] {row.get('detector')} {row.get('src_ip') or '-'} -> "
                    f"{row.get('dst_ip') or '-'} : {row.get('summary')}"
                )
                self._last_seen = str(row.get("created_at") or self._last_seen)
            self._ticker_stop.wait(2.0)

    # -- setup -------------------------------------------------------------
    def command_setup(self, args: list[str]) -> None:
        from prompt_toolkit import prompt as pt_prompt

        try:
            self._guided_setup(pt_prompt)
        except (KeyboardInterrupt, EOFError):
            self._print("\n[dim]setup cancelled[/dim]")

    def _interface_choices(self) -> list[Any]:
        """Return selectable physical/Wi-Fi interfaces for the setup prompts."""

        infos = list_interfaces(include_virtual=True)
        return [
            info
            for info in infos
            if info.name != "lo"
            and (info.is_physical or interface_wireless_info(info.name)["wireless"])
        ]

    def _interface_label(self, info: Any) -> str:
        state = interface_wireless_info(info.name)
        if state["wireless"]:
            role = "Wi-Fi, monitor" if state["monitor_mode"] else "Wi-Fi, managed"
        else:
            role = "wired"
        details: list[str] = []
        if info.usb_name:
            details.append(info.usb_name)
        if info.addresses:
            details.append(", ".join(info.addresses))
        suffix = f" — {'; '.join(details)}" if details else ""
        return f"{info.name} ({role}){suffix}"

    def _print_interface_choices(self, infos: list[Any]) -> None:
        self._print(Text("Interfaces:"))
        for index, info in enumerate(infos, 1):
            self._print(Text(f"  {index}. {self._interface_label(info)}"))

    def _choose_interface(
        self,
        pt_prompt: Any,
        label: str,
        default: str,
        infos: list[Any],
        *,
        allow_blank: bool = False,
    ) -> str:
        """Prompt for an interface by number or name, returning its name."""

        names = [info.name for info in infos]
        shown_default = default or ("none" if allow_blank else "")
        while True:
            raw = pt_prompt(
                f"{label} [# or name] [{shown_default}]: ", default=default
            ).strip()
            if not raw:
                return default
            if raw.isdigit():
                index = int(raw)
                if 1 <= index <= len(infos):
                    return names[index - 1]
                self._error(f"choose a number between 1 and {len(infos)}")
                continue
            if raw in names:
                return raw
            self._error(f"unknown interface {raw!r}; choose a number or name")

    def _apply_capture_interface(self, name: str) -> None:
        """Set the capture adapter and keep the Evil Twin monitor role in sync."""

        old = self.ctx.config.capture.interface
        self.ctx.config = _apply_set_checked(self.ctx, "capture.interface", name)
        monitor = self.ctx.config.evil_twin.monitor_interface
        if not monitor or monitor == old:
            self.ctx.config = _apply_set_checked(
                self.ctx, "evil_twin.monitor_interface", name
            )

    def _choose_configured_interface(self) -> str:
        """List interfaces and persist an explicitly chosen capture adapter."""

        infos = self._interface_choices()
        if not infos:
            self._error("no network interfaces detected")
            return ""
        from prompt_toolkit import prompt as pt_prompt

        self._print_interface_choices(infos)
        chosen = self._choose_interface(
            pt_prompt,
            "capture interface",
            self.ctx.config.capture.interface,
            infos,
        )
        if not chosen or chosen == self.ctx.config.capture.interface:
            return self.ctx.config.capture.interface
        self._apply_capture_interface(chosen)
        ok, message = self.ctx.save()
        (self._ok if ok else self._error)(message)
        return chosen

    def _guided_setup(self, pt_prompt: Any) -> None:
        self._print("netaresenal first-run setup (Ctrl+C cancels)")

        infos = self._interface_choices()
        if infos:
            self._print_interface_choices(infos)
            iface = self._choose_interface(
                pt_prompt,
                "capture interface",
                self.ctx.config.capture.interface,
                infos,
            )
            if iface and iface != self.ctx.config.capture.interface:
                self._apply_capture_interface(iface)
            else:
                iface = self.ctx.config.capture.interface

            self._print(
                Text(
                    "Evil Twin uses a monitor radio and a separate AP radio; "
                    "pick the adapters to use.",
                    style="dim",
                )
            )
            monitor = self._choose_interface(
                pt_prompt,
                "evil twin monitor interface",
                self.ctx.config.evil_twin.monitor_interface or iface,
                infos,
            )
            self.ctx.config = _apply_set_checked(
                self.ctx, "evil_twin.monitor_interface", monitor
            )
            wireless = [
                info.name
                for info in infos
                if interface_wireless_info(info.name)["wireless"]
            ]
            ap_default = self.ctx.config.evil_twin.ap_interface or next(
                (name for name in wireless if name != monitor), ""
            )
            ap = self._choose_interface(
                pt_prompt,
                "evil twin AP interface",
                ap_default,
                infos,
                allow_blank=True,
            )
            self.ctx.config = _apply_set_checked(
                self.ctx, "evil_twin.ap_interface", ap
            )

        provider = pt_prompt(
            "provider (ollama|openai|deepseek|anthropic|custom): ",
            default=self.ctx.config.secrets.llm_provider.value,
        ).strip()
        self.ctx.config = _apply_set_checked(self.ctx, "llm.provider", provider)

        provider_meta = provider_info(self.ctx.config.secrets.llm_provider)
        _, base_url, model = self.ctx.config.secrets.provider_settings()
        base_url = (
            pt_prompt(f"{provider_meta.label} base URL [{base_url}]: ", default=base_url).strip()
            or base_url
        )
        model = (
            pt_prompt(f"{provider_meta.label} model [{model}]: ", default=model).strip() or model
        )
        self.ctx.config = _apply_set_checked(self.ctx, "llm.base_url", base_url)
        self.ctx.config = _apply_set_checked(self.ctx, "llm.model", model)
        if provider_meta.requires_key:
            key = pt_prompt(f"{provider_meta.label} API key: ", is_password=True).strip()
            if key:
                self.ctx.config = _apply_set_checked(self.ctx, "llm.api_key", key)

        ok, message = self.ctx.save()
        (self._ok if ok else self._error)(message)
        if ok:
            self._print(
                Text("Next: ", style="dim")
                + Text("run", style="bold")
                + Text(" to start monitoring, or ", style="dim")
                + Text("validate", style="bold")
                + Text(".", style="dim")
            )

    # -- shared helpers ----------------------------------------------------
    @staticmethod
    def _local_time(value: Any) -> str:
        from datetime import datetime

        text = str(value or "")
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return text[11:19] if len(text) >= 19 else text
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone()
        return parsed.strftime("%H:%M:%S")


def _apply_set_checked(ctx: ShellContext, key: str, value: str) -> AppConfig:
    """Apply a ``set`` and raise on failure (used by the guided setup)."""

    from .context import apply_set

    try:
        return apply_set(ctx.config, key, value)
    except Exception as exc:
        raise ValueError(f"{key}: {exc}") from exc


__all__ = ["Shell"]
