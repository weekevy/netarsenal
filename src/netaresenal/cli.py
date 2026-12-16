"""Typer CLI: setup, config, run, validate, test-alert, replay, dashboard."""

from __future__ import annotations

import importlib.util
import json
import logging
import shutil
import socket
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .agent.model import build_agent_model
from .agent.runtime import AgentRuntime
from .alerts import build_channels, build_test_alert
from .alerts.desktop import DesktopChannel
from .capture import wifi_toolkit
from .capture.interfaces import list_interfaces
from .capture.network import (
    default_gateway,
    find_iw,
    gateway_for_interface,
    interface_driver,
    interface_wireless_info,
    set_monitor_mode,
)
from .capture.tshark_runner import capture_permission_problem, tshark_available
from .config.display import set_theme, show_configuration
from .config.loader import (
    default_config_path,
    default_env_path,
    load_all,
    load_config,
    resolve_storage_path,
    write_config,
)
from .config.models import AppConfig, EvilTwinStrategy, Severity, UITheme, severity_rank
from .detectors.registry import DetectorRegistry
from .errors import ConfigError, NetaresenalError
from .evil_twin import (
    EvilTwinOptions,
    EvilTwinOrchestrator,
    EvilTwinResult,
    resolve_interfaces,
)
from .llm import PROVIDERS, build_llm_client
from .llm.diagnostics import ProviderCheck, check_all_providers
from .main import run_monitor
from .replay import replay_file
from .shell import Shell
from .storage.evil_twin import EvilTwinStore
from .ui.dashboard import run_dashboard
from .ui.theme import apply_theme, resolve_theme, theme_names

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="netaresenal — LLM-assisted network security monitoring.",
)
console = Console(theme=resolve_theme(UITheme.DEFAULT))
logger = logging.getLogger(__name__)


def _fail(exc: Exception) -> NoReturn:
    logger.error("%s", exc)
    console.print(f"[error]Error:[/error] {exc}")
    raise typer.Exit(1)


def _apply_configured_theme(config: Path | None, env_file: Path | None) -> None:
    """Apply the saved theme when the configuration can be loaded."""

    try:
        cfg = load_config(config, env_file)
    except NetaresenalError:
        return
    apply_theme(console, cfg.ui.theme.value)


def _shell_paths(config: Path | None, env_file: Path | None) -> tuple[Path, Path]:
    return (
        Path(config).expanduser() if config else default_config_path(),
        Path(env_file).expanduser() if env_file else default_env_path(),
    )


def _open_shell(
    config: Path | None,
    env_file: Path | None,
    *,
    initial_command: str | None = None,
) -> None:
    """Launch the interactive shell (replaces the old full-screen TUI)."""

    if not sys.stdin.isatty():
        raise ConfigError(
            "the interactive shell needs a TTY. Use `netaresenal run` for "
            "headless monitoring, or run this command from a terminal."
        )
    config_path, env_path = _shell_paths(config, env_file)
    try:
        Shell(config_path, env_path).run(initial_command=initial_command)
    except KeyboardInterrupt:
        console.print("\n[dim]Shell closed.[/dim]")
        raise typer.Exit(130) from None
    except NetaresenalError as exc:
        _fail(exc)


@app.command("setup")
def setup(
    force: bool = typer.Option(False, "--force", "-f", help="Overwrite existing configuration."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
) -> None:
    """Open the shell and run the guided first-run setup."""

    config_path, _ = _shell_paths(config, env_file)
    if config_path.exists() and not force:
        console.print(
            f"[warning]{config_path} already exists.[/warning] "
            "Starting setup anyway; use [bold]reload[/bold] to discard unsaved changes."
        )
    try:
        _open_shell(config, env_file, initial_command="setup")
    except NetaresenalError as exc:
        _fail(exc)


@app.command("run")
def run(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
    interface: str | None = typer.Option(None, "--interface", "-i", help="Override capture interface."),
    no_llm: bool = typer.Option(False, "--no-llm", help="Disable LLM analysis."),
    no_alerts: bool = typer.Option(False, "--no-alerts", help="Disable alert delivery."),
    log_level: str | None = typer.Option(None, "--log-level", help="DEBUG, INFO, WARNING, ERROR."),
) -> None:
    """Start capturing traffic and monitoring for suspicious behavior."""

    _apply_configured_theme(config, env_file)
    try:
        run_monitor(
            config_path=str(config) if config else None,
            env_path=str(env_file) if env_file else None,
            interface=interface,
            no_llm=no_llm,
            no_alerts=no_alerts,
            log_level=log_level,
        )
    except KeyboardInterrupt:
        raise typer.Exit(130) from None
    except NetaresenalError as exc:
        _fail(exc)


@app.command("validate")
def validate(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
    offline: bool = typer.Option(False, "--offline", help="Skip the LLM connectivity check."),
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Validate configuration, rules, dependencies, and LLM connectivity."""

    checks: list[dict[str, str | bool]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    cfg: AppConfig | None = None
    try:
        cfg, rules = load_all(config, env_file)
        apply_theme(console, cfg.ui.theme.value)
        add("config", True, "configuration and rules parsed")
        try:
            detectors = DetectorRegistry.build(cfg, rules)
            add("detectors", True, ", ".join(detector.name for detector in detectors))
        except NetaresenalError as exc:
            add("detectors", False, str(exc))

        if "router_admin" in cfg.detection.enabled:
            configured_router = cfg.detection.thresholds.router_admin_ip.strip()
            router = (
                configured_router
                or gateway_for_interface(cfg.capture.interface)
                or default_gateway()
            )
            add(
                "router",
                bool(router),
                f"router admin target: {router}"
                if router
                else "no default gateway detected; set router_admin_ip manually",
            )
    except NetaresenalError as exc:
        add("config", False, str(exc))

    if cfg is not None:
        add("tshark", tshark_available(), "tshark is installed" if tshark_available() else "tshark not found; Scapy fallback will be used")
        permission_problem = capture_permission_problem()
        add(
            "capture",
            permission_problem is None,
            permission_problem or "live capture is permitted",
        )
        scapy_ok = importlib.util.find_spec("scapy") is not None
        add("scapy", scapy_ok, "Scapy fallback available" if scapy_ok else "Scapy is not installed")

        try:
            interfaces = {name for _, name in socket.if_nameindex()}
        except OSError:
            interfaces = set()
        iface = cfg.capture.interface
        iface_ok = iface in interfaces or iface in {"any", "*"}
        add("interface", iface_ok, f"{iface} is {'available' if iface_ok else 'not present on this host'}")

        wifi = interface_wireless_info(iface)
        if wifi["wireless"] and not wifi["monitor_mode"]:
            add(
                "wireless",
                False,
                f"{iface} is a managed-mode Wi-Fi adapter; only your own traffic "
                "and broadcasts (ARP/DHCP) are visible. Use monitor mode or a "
                "wired/mirrored interface for full network visibility.",
            )
        elif wifi["wireless"]:
            add("wireless", True, f"{iface} is in monitor mode")


        missing = cfg.missing_required_settings()
        add("secrets", not missing, "all required secrets present" if not missing else "missing: " + ", ".join(missing))

        channel_issues: list[str] = []
        for name in cfg.alerts.enabled:
            if name == "telegram" and not (cfg.secrets.telegram_bot_token and cfg.secrets.telegram_chat_id):
                channel_issues.append("telegram credentials missing")
            elif name == "discord" and not cfg.secrets.discord_webhook_url:
                channel_issues.append("discord webhook missing")
            elif name == "desktop" and not DesktopChannel().is_configured():
                channel_issues.append("no desktop notification backend")
        add("alerts", not channel_issues, "; ".join(channel_issues) or "all enabled channels are configured")

        try:
            db_path = resolve_storage_path(cfg.storage.db_path)
            db_path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=db_path.parent, prefix=".netaresenal-write-"):
                pass
            add("storage", True, f"writable: {db_path.parent}")
        except OSError as exc:
            add("storage", False, f"not writable: {exc}")

        if not cfg.llm.enabled:
            add("llm", True, "LLM analysis disabled")
        elif offline:
            add("llm", True, "skipped (--offline)")
        else:
            try:
                client = build_llm_client(cfg)
                if client is None:
                    add("llm", True, "LLM analysis disabled")
                else:
                    try:
                        healthy = client.health_check()
                    finally:
                        client.close()
                    add("llm", healthy, "provider reachable" if healthy else "provider health check failed")
            except NetaresenalError as exc:
                add("llm", False, str(exc))

    if as_json:
        typer.echo(json.dumps(checks, indent=2))
    else:
        table = Table(title="netaresenal validation")
        table.add_column("Check")
        table.add_column("Status")
        table.add_column("Detail", overflow="fold")
        for check in checks:
            ok = bool(check["ok"])
            table.add_row(
                str(check["check"]),
                "[success]PASS[/success]" if ok else "[error]FAIL[/error]",
                str(check["detail"]),
            )
        console.print(table)

    if any(not bool(check["ok"]) for check in checks):
        raise typer.Exit(1)


@app.command("test-alert")
def test_alert(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
    severity: Severity = typer.Option(Severity.HIGH, "--severity", help="Severity for the synthetic alert."),
) -> None:
    """Send a synthetic alert through every configured channel."""

    try:
        cfg = load_config(config, env_file)
        apply_theme(console, cfg.ui.theme.value)
        channels = build_channels(cfg)
        if not channels:
            console.print("[error]No deliverable alert channels are configured.[/error]")
            raise typer.Exit(1)

        alert = build_test_alert(severity)
        table = Table(title="Test alert delivery")
        table.add_column("Channel")
        table.add_column("Result")
        successes = 0
        for channel in channels:
            ok = channel.send(alert)
            successes += int(ok)
            table.add_row(
                channel.name,
                "[success]sent[/success]" if ok else "[error]failed[/error]",
            )
            channel.close()
        console.print(table)
        if successes == 0:
            raise typer.Exit(1)
    except NetaresenalError as exc:
        _fail(exc)


@app.command("replay")
def replay(
    path: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True, help="pcap, pcapng, JSON, or JSONL input."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
    no_llm: bool = typer.Option(False, "--no-llm", help="Use only the deterministic heuristic analysis."),
    mock_llm: bool = typer.Option(False, "--mock-llm", help="Force the offline mock LLM."),
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Run detectors against a capture file without touching live storage."""

    _apply_configured_theme(config, env_file)
    try:
        result = replay_file(
            path,
            config_path=str(config) if config else None,
            env_path=str(env_file) if env_file else None,
            use_llm=not no_llm,
            mock_llm=mock_llm,
        )
    except NetaresenalError as exc:
        _fail(exc)

    if as_json:
        payload = {
            "source": str(result.source),
            "mode": result.mode,
            "packets": result.packet_count,
            "windows": result.window_count,
            "detectors": result.detectors,
            "events": [
                {
                    "event": item.event.model_dump(mode="json"),
                    "analysis": item.analysis.model_dump(mode="json"),
                    "final_severity": item.final_severity.value,
                }
                for item in result.items
            ],
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    console.print(
        f"Replayed [bold]{result.packet_count}[/bold] packets in "
        f"[bold]{result.window_count}[/bold] window(s); analysis mode: [bold]{result.mode}[/bold]"
    )
    if not result.items:
        console.print("[warning]No detector fired. Try a fixture with known-bad traffic.[/warning]")
        return

    table = Table(title=f"Detected events ({len(result.items)})")
    table.add_column("Severity")
    table.add_column("Detector")
    table.add_column("Source")
    table.add_column("Destination")
    table.add_column("Summary", overflow="fold")
    for item in sorted(result.items, key=lambda entry: severity_rank(entry.final_severity), reverse=True):
        table.add_row(
            item.final_severity.value.upper(),
            item.event.detector,
            item.event.src_ip or "—",
            item.event.dst_ip or "—",
            item.analysis.summary,
        )
    console.print(table)


@app.command("agent")
def agent_command(
    question: str | None = typer.Argument(
        None, help="Question for the read-only defensive agent."
    ),
    report: bool = typer.Option(
        False, "--report", help="Draft a deterministic incident report."
    ),
    incidents: bool = typer.Option(
        False, "--incidents", help="List correlated incidents."
    ),
    status: bool = typer.Option(False, "--status", help="Show agent status."),
    minutes: int = typer.Option(
        1_440, "--minutes", min=1, max=10_080, help="Look-back window in minutes."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
) -> None:
    """Ask the defensive agent, or print incidents and reports.

    The agent is read-only in this milestone: it can query stored events and
    draft reports, but cannot block traffic, scan, or capture.
    """

    runtime: AgentRuntime | None = None
    try:
        cfg = load_config(config, env_file)
        apply_theme(console, cfg.ui.theme.value)
        model = None
        try:
            model = build_agent_model(cfg)
        except NetaresenalError as exc:
            console.print(
                f"[warning]agent model unavailable: {exc}[/warning] "
                "Falling back to local evidence summaries."
            )
        runtime = AgentRuntime(
            config=cfg,
            model=model,
            db_path=resolve_storage_path(cfg.storage.db_path),
            audit_path=resolve_storage_path(cfg.agent.audit_path),
        )

        if status:
            payload = runtime.status()
            if as_json:
                typer.echo(json.dumps(payload, indent=2))
            else:
                for key, value in payload.items():
                    console.print(f"{key}: {value}")
            return

        if incidents:
            rows = runtime.list_incidents(minutes)
            if as_json:
                typer.echo(json.dumps(rows, indent=2))
                return
            if not rows:
                console.print(
                    f"[dim]no incidents in the last {minutes} minute(s)[/dim]"
                )
                return
            table = Table(title=f"Incidents ({len(rows)})")
            table.add_column("ID")
            table.add_column("Severity")
            table.add_column("Source")
            table.add_column("Destination")
            table.add_column("Detectors", overflow="fold")
            table.add_column("Events", justify="right")
            for row in rows:
                table.add_row(
                    str(row.get("id", "")),
                    str(row.get("severity", "")).upper(),
                    str(row.get("src_ip") or "-"),
                    str(row.get("dst_ip") or "-"),
                    ", ".join(row.get("detectors") or []),
                    str(row.get("count", "")),
                )
            console.print(table)
            return

        if report:
            text = runtime.report(minutes)
            if as_json:
                typer.echo(json.dumps({"report": text}, indent=2))
            else:
                console.print(text)
            return

        if not question:
            console.print(
                "[warning]usage: netaresenal agent \"what happened?\" "
                "or --incidents / --report / --status[/warning]"
            )
            raise typer.Exit(2)

        reply = runtime.ask(question)
        if as_json:
            typer.echo(
                json.dumps(
                    {
                        "text": reply.text,
                        "tool_calls": reply.tool_calls,
                        "used_fallback": reply.used_fallback,
                    },
                    indent=2,
                )
            )
        else:
            console.print(reply.text)
            if reply.tool_calls:
                console.print(
                    f"[dim]tools: {', '.join(reply.tool_calls)}[/dim]"
                )
    except NetaresenalError as exc:
        _fail(exc)
    finally:
        if runtime is not None:
            runtime.close()


@app.command("dashboard")
def dashboard(
    db: Path | None = typer.Option(None, "--db", help="Path to netaresenal.db."),
    refresh: float = typer.Option(2.0, "--refresh", min=0.1, help="Refresh interval in seconds."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
) -> None:
    """Show a live view of recent alerts from SQLite."""

    cfg: AppConfig | None = None
    try:
        cfg = load_config(config, env_file)
        apply_theme(console, cfg.ui.theme.value)
    except NetaresenalError:
        pass

    db_path = db or (Path(cfg.storage.db_path) if cfg else Path("data/netaresenal.db"))
    theme = cfg.ui.theme if cfg else UITheme.DEFAULT
    try:
        run_dashboard(db_path, refresh=refresh, theme=theme)
    except KeyboardInterrupt:
        raise typer.Exit(130) from None
    except OSError as exc:
        _fail(exc)


@app.command("shell")
@app.command("tui", hidden=True)
def shell_command(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
) -> None:
    """Open the interactive shell (configuration, run, events, Wi-Fi tools)."""

    try:
        _open_shell(config, env_file)
    except NetaresenalError as exc:
        _fail(exc)


@app.command("config")
def config_command(
    show: bool = typer.Option(False, "--show", help="Print the effective configuration and exit."),
    as_json: bool = typer.Option(False, "--json", help="With --show, emit JSON."),
    theme: str | None = typer.Option(
        None,
        "--theme",
        help=f"Set and save the UI theme ({', '.join(theme_names())}).",
    ),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
) -> None:
    """Open the interactive shell, or inspect/save configuration without it."""

    try:
        cfg = load_config(config, env_file)
        apply_theme(console, cfg.ui.theme.value)

        if theme is not None:
            requested = theme.strip().lower()
            if requested not in theme_names():
                raise ConfigError(
                    f"unknown theme {theme!r}; choose from: {', '.join(theme_names())}"
                )
            cfg = set_theme(cfg, requested)
            cfg_path = Path(config).expanduser() if config else default_config_path()
            write_config(cfg_path, cfg)
            apply_theme(console, requested)
            console.print(f"[success]Theme set to {requested} in {cfg_path}[/success]")

        if show or as_json:
            show_configuration(cfg, as_json=as_json)
            return
        if theme is not None:
            return

        _open_shell(config, env_file)
    except KeyboardInterrupt:
        console.print("\n[muted]Configuration cancelled.[/muted]")
        raise typer.Exit(130) from None
    except NetaresenalError as exc:
        _fail(exc)


@app.command("providers")
def providers(
    check: bool = typer.Option(False, "--check", help="Test every provider's key and endpoint."),
    strict: bool = typer.Option(False, "--strict", help="Exit nonzero if any configured provider fails."),
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
) -> None:
    """List every LLM provider, and optionally test all connections."""

    try:
        cfg = load_config(config, env_file)
        apply_theme(console, cfg.ui.theme.value)
    except NetaresenalError as exc:
        _fail(exc)

    results: dict[str, ProviderCheck] = {}
    if check:
        results = {item.provider.value: item for item in check_all_providers(cfg)}

    rows: list[dict[str, object]] = []
    for info in PROVIDERS:
        probe = cfg.secrets.model_copy(update={"llm_provider": info.provider})
        api_key, base_url, model = probe.provider_settings()
        configured = bool(base_url.strip() and model.strip())
        if info.requires_key:
            configured = configured and bool(api_key.strip())
        result = results.get(info.provider.value)
        rows.append(
            {
                "provider": info.provider.value,
                "label": info.label,
                "active": info.provider is cfg.secrets.llm_provider,
                "configured": configured,
                "key": "not required"
                if not info.requires_key
                else ("set" if api_key.strip() else "missing"),
                "base_url": base_url,
                "model": model,
                "ok": result.ok if result else None,
                "status": result.status if result else "not checked",
                "detail": result.detail if result else "",
                "latency_ms": result.latency_ms if result else None,
            }
        )

    if as_json:
        typer.echo(json.dumps(rows, indent=2))
    else:
        table = Table(title="LLM providers")
        table.add_column("Provider")
        table.add_column("Active")
        table.add_column("Configured")
        table.add_column("Key")
        table.add_column("Status")
        table.add_column("Detail", overflow="fold")
        for row in rows:
            if row["ok"] is True:
                status_text = "[success]OK[/success]"
            elif row["ok"] is False and not row["configured"]:
                status_text = "[warning]MISSING[/warning]"
            elif row["ok"] is False:
                status_text = "[error]FAIL[/error]"
            else:
                status_text = "[muted]not checked[/muted]"
            table.add_row(
                str(row["label"]),
                "yes" if row["active"] else "",
                "yes" if row["configured"] else "no",
                str(row["key"]),
                status_text,
                str(row["detail"]) or str(row["status"]),
            )
        console.print(table)

    if check:
        active = results.get(cfg.secrets.llm_provider.value)
        failed_active = active is not None and not active.ok
        failed_any = any(result.configured and not result.ok for result in results.values())
        if failed_active or (strict and failed_any):
            raise typer.Exit(1)


@app.command("interfaces")
def interfaces(
    all_interfaces: bool = typer.Option(
        False,
        "--all",
        help="Include loopback, Docker, veth, and other virtual interfaces.",
    ),
) -> None:
    """List physical and USB-backed network interfaces."""

    infos = list_interfaces(include_virtual=all_interfaces)
    if not infos:
        console.print("[warning]No network interfaces detected.[/warning]")
        return

    table = Table(title="Network interfaces")
    table.add_column("Interface")
    table.add_column("Addresses", overflow="fold")
    table.add_column("Wireless")
    table.add_column("Mode")
    table.add_column("USB")
    table.add_column("Adapter", overflow="fold")
    table.add_column("Default")
    for info in infos:
        wireless = interface_wireless_info(info.name)
        mode = (
            "monitor"
            if wireless["monitor_mode"]
            else ("managed" if wireless["wireless"] else "-")
        )
        table.add_row(
            info.name,
            ", ".join(info.addresses) or "-",
            "yes" if wireless["wireless"] else "",
            mode,
            "yes" if info.is_usb else "",
            info.usb_name or "-",
            "yes" if info.is_default else "",
        )
    console.print(table)


@app.command("monitor-mode")
def monitor_mode(
    interface: str = typer.Argument(..., help="Wireless interface to toggle."),
    off: bool = typer.Option(False, "--off", help="Revert to managed mode."),
    status: bool = typer.Option(False, "--status", help="Only report the current mode."),
) -> None:
    """Enter or exit monitor mode on a wireless interface.

    Monitor mode is required to see other devices' traffic on Wi-Fi. For
    RTL8188EUS adapters (e.g. TP-Link TL-WN722N) the tool first rebinds the
    device from the ``rtl8xxxu`` driver to the ``8188eu`` driver, which
    supports monitor mode. Needs root; run with ``sudo``.
    """

    info = interface_wireless_info(interface)
    if status:
        if not info["wireless"]:
            console.print(f"[warning]{interface} is not a wireless interface.[/warning]")
            raise typer.Exit(1)
        mode = "monitor" if info["monitor_mode"] else "managed"
        driver = interface_driver(interface)
        console.print(
            f"{interface}: [bold]{mode}[/bold] mode"
            + (f" (driver: {driver})" if driver else "")
        )
        return

    if not info["wireless"]:
        console.print(f"[error]{interface} is not a wireless interface.[/error]")
        raise typer.Exit(1)
    if find_iw() is None:
        console.print("[error]iw is not installed (sudo apt install iw).[/error]")
        raise typer.Exit(1)

    ok, message = set_monitor_mode(interface, enable=not off)
    if ok:
        console.print(f"[green]{message}[/green]")
    else:
        console.print(f"[error]{message}[/error]")
        console.print(
            f"[warning]Run with sudo: sudo netaresenal monitor-mode {interface}"
            + (" --off" if off else "")
            + "[/warning]"
        )
        raise typer.Exit(1)


@app.command("doctor")
def doctor(
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Check host capture tools and permissions (run this natively)."""

    tools: tuple[tuple[str, str, bool], ...] = (
        ("tshark", "packet capture engine", True),
        ("dumpcap", "privileged capture helper", True),
        ("tcpdump", "BPF filter fallback", False),
        ("iw", "wireless and monitor-mode control", False),
        ("airmon-ng", "monitor-mode helper (aircrack-ng)", False),
        ("notify-send", "desktop alert notifications", False),
    )

    rows: list[dict[str, str | bool]] = []
    missing_required = False
    missing_optional: list[str] = []
    for tool, purpose, required in tools:
        path = shutil.which(tool)
        ok = path is not None
        if required and not ok:
            missing_required = True
        elif not required and not ok:
            missing_optional.append(tool)
        rows.append(
            {
                "tool": tool,
                "ok": ok,
                "required": required,
                "detail": path or "not found",
                "purpose": purpose,
            }
        )

    permission_problem = capture_permission_problem()
    capture_ok = permission_problem is None and shutil.which("tshark") is not None
    rows.append(
        {
            "tool": "capture-permission",
            "ok": capture_ok,
            "required": True,
            "detail": permission_problem or "live capture is permitted",
            "purpose": "dumpcap capabilities / wireshark group",
        }
    )
    if not capture_ok:
        missing_required = True

    if as_json:
        typer.echo(json.dumps(rows, indent=2))
    else:
        table = Table(title="netaresenal host check")
        table.add_column("Tool")
        table.add_column("Status")
        table.add_column("Purpose", overflow="fold")
        for row in rows:
            ok = bool(row["ok"])
            label = "[success]OK[/success]" if ok else "[error]MISSING[/error]"
            if not row["required"] and not ok:
                label = "[warning]optional[/warning]"
            table.add_row(str(row["tool"]), label, str(row["purpose"]))
        console.print(table)

        if missing_required:
            console.print(
                "\n[warning]Install or repair the host tools:[/warning] "
                "sudo ./scripts/install_host_tools.sh"
            )
            console.print(
                "Then run [bold]make setup[/bold] (once), "
                "[bold]make doctor[/bold], and [bold]make run[/bold]."
            )
        elif missing_optional:
            console.print(
                "\n[success]Host capture is ready.[/success] "
                "Install the missing optional tools "
                f"({', '.join(missing_optional)}) with "
                "[bold]sudo ./scripts/install_host_tools.sh[/bold] "
                "to enable Wi-Fi monitor mode or desktop alerts."
            )
        else:
            console.print(
                "\n[success]Host capture is ready.[/success] "
                "Start the monitor with [bold]make run-headless[/bold] "
                "or [bold]netaresenal run[/bold]."
            )

    if missing_required:
        raise typer.Exit(1)


@app.command("evil-twin")
def evil_twin_command(
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Validate config and tools offline without starting the AP.",
    ),
    probe: bool = typer.Option(
        False,
        "--probe",
        "--preflight",
        help="With --dry-run, also run iw/sudo probes for adapter modes and radio support.",
    ),
    monitor_interface: str | None = typer.Option(
        None, "--monitor-interface", help="Monitor-mode adapter for recon and deauth."
    ),
    ap_interface: str | None = typer.Option(
        None, "--ap-interface", help="Second adapter used for the rogue AP."
    ),
    bssid: str | None = typer.Option(None, "--bssid", help="Target AP BSSID."),
    ssid: str | None = typer.Option(None, "--ssid", help="Target AP SSID."),
    channel: int | None = typer.Option(None, "--channel", min=1, max=196, help="Target channel."),
    strategy: EvilTwinStrategy | None = typer.Option(
        None,
        "--strategy",
        help="pmkid_first, evil_twin_only, or both.",
    ),
    log_credentials: bool = typer.Option(
        False,
        "--log-credentials",
        help="Store the full portal credential and log it at DEBUG (explicit opt-in).",
    ),
    no_xterm: bool = typer.Option(
        False,
        "--no-xterm",
        help="Do not open live xterm windows for hostapd/dnsmasq/aireplay-ng/hcxdumptool.",
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit a machine-readable summary."),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to config.yaml."),
    env_file: Path | None = typer.Option(None, "--env-file", help="Path to .env."),
) -> None:
    """Run an Evil Twin session from an external terminal.

    Only test networks you own or are explicitly authorized to assess. The
    command drives hostapd/hostapd-mana, dnsmasq, aireplay-ng, and iptables;
    tool output is shown live in xterm windows. Missing adapters are detected
    automatically, and with no target given it scans for one and uses the
    strongest AP. ``--dry-run`` is offline and never scans or spawns a tool;
    add ``--probe`` to include iw/sudo hardware checks.
    """

    store: EvilTwinStore | None = None
    try:
        cfg = load_config(config, env_file)
        apply_theme(console, cfg.ui.theme.value)
        if not bssid and not ssid and not dry_run:
            scan_interface, _ = resolve_interfaces(
                monitor_interface or cfg.evil_twin.monitor_interface,
                "",
                preferred=cfg.capture.interface,
            )
            info = interface_wireless_info(scan_interface)
            if info["wireless"] and info["monitor_mode"]:
                seconds = wifi_toolkit.DEFAULT_SCAN_SECONDS
                console.print(
                    f"[dim]no target given; scanning {scan_interface} for "
                    f"{seconds}s...[/dim]"
                )
                aps, error = wifi_toolkit.scan(
                    scan_interface, seconds=seconds, popup=False
                )
                if error:
                    console.print(f"[warning]{error}[/warning]")
                else:
                    detected = wifi_toolkit.strongest_ap(aps)
                    if detected is not None:
                        bssid = str(detected.get("bssid") or "") or None
                        ssid = str(detected.get("ssid") or "") or None
                        detected_channel = detected.get("channel")
                        if isinstance(detected_channel, int):
                            channel = detected_channel
                        console.print(
                            f"[success]target: {ssid} ({bssid}) "
                            f"channel {channel}[/success]"
                        )
        options = EvilTwinOptions(
            dry_run=dry_run,
            probe=probe,
            monitor_interface=monitor_interface,
            ap_interface=ap_interface,
            bssid=bssid,
            ssid=ssid,
            channel=channel,
            strategy=strategy,
            log_credentials=True if log_credentials else None,
            open_xterm=False if no_xterm else None,
        )
        orchestrator = EvilTwinOrchestrator(cfg, options=options)

        if dry_run:
            result = orchestrator.dry_run(probe=probe)
            _print_evil_twin_result(result, as_json=as_json)
            if result.issues:
                raise typer.Exit(1)
            return

        store = EvilTwinStore(resolve_storage_path(cfg.evil_twin.result_path))
        orchestrator = EvilTwinOrchestrator(cfg, options=options, store=store)
        result = orchestrator.run()
        _print_evil_twin_result(result, as_json=as_json)
    except NetaresenalError as exc:
        _fail(exc)
    finally:
        if store is not None:
            store.close()


def _print_evil_twin_result(result: EvilTwinResult, *, as_json: bool) -> None:
    """Render an Evil Twin result without ever printing a captured secret."""

    if as_json:
        payload = {
            "state": result.state.value,
            "message": result.message,
            "session_dir": str(result.session_dir) if result.session_dir else None,
            "credentials_captured": result.credentials_captured,
            "pmkid_path": str(result.pmkid_path) if result.pmkid_path else None,
            "issues": list(result.issues),
            "error": result.error,
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    style = "error" if result.state.value == "error" else "success"
    console.print(f"[{style}]evil-twin: {result.message}[/{style}]")
    if result.session_dir is not None:
        console.print(f"session: {result.session_dir}")
    if result.credentials_captured:
        console.print(
            f"credentials captured: {result.credentials_captured} "
            "(plaintext is only written when --log-credentials is set)"
        )
    if result.pmkid_path is not None:
        console.print(f"PMKID artifact: {result.pmkid_path}")
    for issue in result.issues:
        console.print(f"[warning]- {issue}[/warning]")


@app.command("version")
def version() -> None:
    """Print the installed version."""

    console.print(f"netaresenal {__version__}")


if __name__ == "__main__":
    app()
