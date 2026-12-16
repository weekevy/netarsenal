"""Declarative command table for the netaresenal shell.

Commands are described here so ``help`` and the prompt-toolkit completer can be
generated from a single source of truth. Handlers live on the ``Shell`` object
as ``command_<name>`` methods.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..config.models import KNOWN_CHANNELS, KNOWN_DETECTORS
from .context import known_keys


@dataclass(frozen=True, slots=True)
class Command:
    name: str
    help: str
    usage: str = ""
    aliases: tuple[str, ...] = ()
    subcommands: dict[str, str] = field(default_factory=dict)


SECTIONS = (
    "capture",
    "detection",
    "llm",
    "alerts",
    "storage",
    "ui",
    "evil_twin",
    "secrets",
    "all",
)

COMMAND_TABLE: tuple[Command, ...] = (
    Command("help", "Show this help, or help for one command.", "help [command]"),
    Command("version", "Print the installed version.", "version"),
    Command("set", "Set a configuration value.", "set <key> <value>"),
    Command("get", "Show one configuration value.", "get <key>"),
    Command(
        "show",
        "Show configuration sections (secrets are redacted).",
        "show [section]",
        subcommands={section: f"show the {section} section" for section in SECTIONS},
    ),
    Command("save", "Save the configuration to config.yaml and .env.", "save"),
    Command("reload", "Reload the configuration from disk.", "reload"),
    Command(
        "modules",
        "List detector modules, or toggle one on/off.",
        "modules [on|off] [name]",
        subcommands={"on": "enable a detector", "off": "disable a detector"},
    ),
    Command(
        "channels",
        "List alert channels, or toggle one on/off.",
        "channels [on|off] [name]",
        subcommands={"on": "enable a channel", "off": "disable a channel"},
    ),
    Command("status", "Show run state, provider, interface, and counters.", "status"),
    Command("run", "Start the monitor.", "run", aliases=("start",)),
    Command("stop", "Stop the monitor.", "stop"),
    Command("restart", "Restart the monitor.", "restart"),
    Command("events", "Show recent events and alerts from SQLite.", "events [n]"),
    Command(
        "traffic",
        "Show rolling traffic analytics for N seconds (default 5).",
        "traffic [seconds]",
    ),
    Command("packets", "Stream live packets for N seconds (default 10).", "packets [seconds]"),
    Command("interfaces", "List physical/USB capture interfaces.", "interfaces"),
    Command(
        "providers",
        "List LLM providers, or test all connections.",
        "providers [check]",
        subcommands={"check": "test every provider's key and endpoint"},
    ),
    Command(
        "wifi",
        "Monitor-mode control and access-point scanning.",
        "wifi [status|setup|install|scan [s]|eviltwins [status|dry-run|start]|wpscrack [wordlist]]",
        subcommands={
            "status": "report the wireless mode",
            "setup": "adapter, driver, and monitor-mode settings",
            "install": "list missing tools and install hints",
            "scan": "scan for nearby networks in an xterm window",
            "wpscrack": "capture a handshake and crack it",
            "eviltwins": "authorized Evil Twin AP and captive portal",
        },
    ),
    Command("validate", "Validate configuration, rules, and capture (offline).", "validate"),
    Command("doctor", "Check host capture tools and permissions.", "doctor"),
    Command(
        "alert",
        "Send a synthetic test alert through every channel.",
        "alert test [low|medium|high|critical]",
        subcommands={"test": "send a test alert"},
    ),
    Command("replay", "Run detectors against a pcap/JSON file.", "replay <file>"),
    Command(
        "ticker",
        "Stream new events as they arrive.",
        "ticker on|off",
        subcommands={"on": "start the ticker", "off": "stop the ticker"},
    ),
    Command("setup", "Interactive first-run setup (provider, channels, interface).", "setup"),
    Command("clear", "Clear the terminal and scrollback.", "clear"),
    Command("quit", "Exit the shell.", "quit", aliases=("exit",)),
)

_BY_NAME: dict[str, Command] = {}
for _command in COMMAND_TABLE:
    _BY_NAME[_command.name] = _command
    for _alias in _command.aliases:
        _BY_NAME[_alias] = _command


@dataclass(frozen=True, slots=True)
class ModuleCommand:
    """A command as it appears inside a module directory."""

    name: str
    help: str
    command: str
    prefix: tuple[str, ...] = ()
    usage: str = ""
    subcommands: dict[str, str] = field(default_factory=dict)
    group: str = ""


@dataclass(frozen=True, slots=True)
class Directory:
    """A module directory shown on the shell's main screen."""

    name: str
    description: str
    commands: tuple[ModuleCommand, ...]
    aliases: tuple[str, ...] = ()
    warning: str = ""
    interactive: bool = False

    def command(self, name: str) -> ModuleCommand | None:
        lookup = name.strip().lower()
        for entry in self.commands:
            if entry.name == lookup:
                return entry
        return None


DIRECTORY_TABLE: tuple[Directory, ...] = (
    Directory(
        "agent",
        "Ask the defensive agent about stored events and incidents.",
        (
            ModuleCommand(
                "ask",
                "Ask one question and return to the prompt.",
                "agent_ask",
                usage="ask <question>",
                group="Conversation",
            ),
            ModuleCommand(
                "incidents",
                "List correlated incidents from stored telemetry.",
                "agent_incidents",
                usage="incidents [minutes]",
                group="Evidence",
            ),
            ModuleCommand(
                "report",
                "Draft a deterministic incident report.",
                "agent_report",
                usage="report [minutes]",
                group="Evidence",
            ),
            ModuleCommand(
                "status",
                "Show profile, model, budget, and storage.",
                "agent_status",
                group="Session",
            ),
            ModuleCommand(
                "tools",
                "List the read-only tools this profile can use.",
                "agent_tools",
                group="Session",
            ),
        ),
        warning=(
            "Read-only: the defensive agent can query stored events and draft "
            "reports, but cannot block, scan, or capture. Type a question "
            "directly to chat."
        ),
        interactive=True,
    ),
    Directory(
        "wifi",
        "Monitor mode, access-point scans, deauth, handshakes, and pcaps.",
        (
            ModuleCommand(
                "status",
                "Report adapter, driver, mode, and tools.",
                "wifi",
                ("status",),
                group="Adapter",
            ),
            ModuleCommand(
                "setup",
                "Check adapter, switch driver, release NetworkManager, toggle monitor.",
                "wifi",
                ("setup",),
                usage=(
                    "setup [interface [name] | "
                    "driver [preferred|fallback|<name>] | monitor on|off]"
                ),
                subcommands={
                    "interface": "list and choose the capture adapter",
                    "driver": "show or switch the kernel driver",
                    "monitor": "enable or disable monitor mode",
                },
                group="Adapter",
            ),
            ModuleCommand(
                "install",
                "List missing Wi-Fi tools and install hints.",
                "wifi",
                ("install",),
                group="Adapter",
            ),
            ModuleCommand(
                "channel",
                "Lock the monitor interface to one channel.",
                "wifi",
                ("channel",),
                usage="channel <n>",
                group="Adapter",
            ),
            ModuleCommand(
                "restore",
                "Return the adapter to managed mode and restore NetworkManager.",
                "wifi",
                ("restore",),
                group="Adapter",
            ),
            ModuleCommand(
                "scan",
                "Scan for nearby networks in a live airodump-ng window.",
                "wifi",
                ("scan",),
                usage="scan [seconds]",
                group="Recon",
            ),
            ModuleCommand(
                "list",
                "Show the access points from the last scan.",
                "wifi",
                ("list",),
                group="Recon",
            ),
            ModuleCommand(
                "target",
                "Select an access point from the last scan.",
                "wifi",
                ("target",),
                usage="target <bssid|ssid|n>",
                group="Recon",
            ),
            ModuleCommand(
                "kick",
                "Deauthenticate every client of the selected AP.",
                "wifi",
                ("kick",),
                usage="kick [count]",
                group="Capture & attacks",
            ),
            ModuleCommand(
                "handshake",
                "Capture a WPA handshake for the selected AP.",
                "wifi",
                ("handshake",),
                usage="handshake [seconds]",
                group="Capture & attacks",
            ),
            ModuleCommand(
                "wpscrack",
                "Capture a handshake and crack it with a wordlist.",
                "wifi",
                ("wpscrack",),
                usage="wpscrack [wordlist]",
                group="Capture & attacks",
            ),
            ModuleCommand(
                "eviltwins",
                "Evil Twin AP, deauth, and captive portal.",
                "wifi",
                ("eviltwins",),
                usage=(
                    "eviltwins status|dry-run|start "
                    "[--monitor IFACE] [--ap IFACE] [--bssid BSSID] "
                    "[--ssid SSID] [--channel N] [--strategy ...] "
                    "[--probe] [--no-xterm] [--log-credentials]"
                ),
                subcommands={
                    "status": "show the configured target and last result",
                    "dry-run": "validate config/tools offline; --probe adds hardware checks",
                    "start": "run the session",
                },
                group="Capture & attacks",
            ),
            ModuleCommand(
                "pcap",
                "Capture the selected AP's traffic to a pcap file.",
                "wifi",
                ("pcap",),
                usage="pcap [seconds]",
                group="Capture & attacks",
            ),
        ),
    ),
    Directory(
        "sniff",
        "Live packet capture and traffic analytics.",
        (
            ModuleCommand(
                "on",
                "Start live packet streaming in the background.",
                "sniff_on",
                usage="on [bpf filter]",
                group="Live",
            ),
            ModuleCommand(
                "off",
                "Stop the background packet stream.",
                "sniff_off",
                group="Live",
            ),
            ModuleCommand(
                "status",
                "Show live capture state and counters.",
                "sniff_status",
                group="Live",
            ),
            ModuleCommand(
                "stats",
                "Show protocol and top-talker breakdown.",
                "sniff_stats",
                group="Live",
            ),
            ModuleCommand(
                "pause",
                "Pause the live display; counters keep running.",
                "sniff_pause",
                group="Live",
            ),
            ModuleCommand(
                "resume",
                "Resume the live display.",
                "sniff_resume",
                group="Live",
            ),
            ModuleCommand(
                "filter",
                "Set or change the capture filter.",
                "sniff_filter",
                usage="filter <bpf expression>",
                group="Live",
            ),
            ModuleCommand(
                "reset",
                "Reset live counters without stopping.",
                "sniff_reset",
                group="Live",
            ),
            ModuleCommand(
                "packets",
                "Stream packets for N seconds, then stop.",
                "packets",
                usage="packets [seconds]",
                group="Samples",
            ),
            ModuleCommand(
                "traffic",
                "Rolling traffic analytics for N seconds.",
                "traffic",
                usage="traffic [seconds]",
                group="Samples",
            ),
            ModuleCommand(
                "interfaces",
                "List physical and USB capture interfaces.",
                "interfaces",
                group="Tools",
            ),
            ModuleCommand(
                "replay",
                "Run detectors against a pcap/JSON file.",
                "replay",
                usage="replay <file>",
                group="Tools",
            ),
        ),
        aliases=("sniffing", "capture"),
        warning="Live capture needs CAP_NET_RAW/dumpcap permissions.",
    ),
    Directory(
        "monitor",
        "Start, stop, and inspect the monitoring pipeline.",
        (
            ModuleCommand("run", "Start the monitor.", "run"),
            ModuleCommand("start", "Start the monitor.", "run"),
            ModuleCommand("stop", "Stop the monitor.", "stop"),
            ModuleCommand("restart", "Restart the monitor.", "restart"),
            ModuleCommand("status", "Show run state, provider, and counters.", "status"),
            ModuleCommand("events", "Show recent alerts and review findings.", "events", usage="events [n]"),
            ModuleCommand("ticker", "Stream new events as they arrive.", "ticker", usage="ticker on|off", subcommands={"on": "start the ticker", "off": "stop the ticker"}),
        ),
        warning="Stop the monitor before changing capture settings.",
    ),
    Directory(
        "config",
        "Edit, inspect, save, and reload settings.",
        (
            ModuleCommand("set", "Set a configuration value.", "set", usage="set <key> <value>"),
            ModuleCommand("get", "Show one configuration value.", "get", usage="get <key>"),
            ModuleCommand("show", "Show configuration sections.", "show", usage="show [section]"),
            ModuleCommand("save", "Save to config.yaml and .env.", "save"),
            ModuleCommand("reload", "Reload from disk and discard changes.", "reload"),
            ModuleCommand("setup", "Run guided first-run setup.", "setup"),
        ),
        warning="Changes stay in memory until you run `save`.",
    ),
    Directory(
        "detectors",
        "Turn individual detections on or off.",
        (
            ModuleCommand("list", "List detector state.", "modules"),
            ModuleCommand("on", "Enable a detector.", "modules", ("on",), usage="on <name>"),
            ModuleCommand("off", "Disable a detector.", "modules", ("off",), usage="off <name>"),
        ),
        warning="Disabling a detector stops its alerts immediately.",
    ),
    Directory(
        "alerts",
        "Telegram, Discord, and desktop delivery.",
        (
            ModuleCommand("list", "List alert-channel state.", "channels"),
            ModuleCommand("on", "Enable an alert channel.", "channels", ("on",), usage="on <name>"),
            ModuleCommand("off", "Disable an alert channel.", "channels", ("off",), usage="off <name>"),
            ModuleCommand("test", "Send a synthetic test alert.", "alert", ("test",), usage="test [low|medium|high|critical]"),
        ),
        warning="Test alerts are delivered to every enabled channel.",
    ),
    Directory(
        "providers",
        "LLM provider metadata and connectivity checks.",
        (
            ModuleCommand("list", "List every configured provider.", "providers"),
            ModuleCommand("check", "Test every provider's key and endpoint.", "providers", ("check",)),
        ),
        warning="`check` sends a minimal request to each provider.",
    ),
    Directory(
        "diagnostics",
        "Validate configuration and host capture readiness.",
        (
            ModuleCommand("validate", "Validate config, rules, and capture.", "validate"),
            ModuleCommand("doctor", "Check host tools and permissions.", "doctor"),
        ),
        warning="Read-only checks; nothing is changed on the host.",
    ),
)

_BY_DIRECTORY: dict[str, Directory] = {}
for _directory in DIRECTORY_TABLE:
    _BY_DIRECTORY[_directory.name] = _directory
    for _alias in _directory.aliases:
        _BY_DIRECTORY[_alias] = _directory


def resolve_directory(name: str) -> Directory | None:
    return _BY_DIRECTORY.get(name.strip().lower())


def directory_names() -> list[str]:
    names: list[str] = []
    for directory in DIRECTORY_TABLE:
        names.append(directory.name)
        names.extend(directory.aliases)
    return names



def resolve_command(name: str) -> Command | None:
    return _BY_NAME.get(name.strip().lower())


def all_command_names() -> list[str]:
    names: list[str] = []
    for command in COMMAND_TABLE:
        names.append(command.name)
        names.extend(command.aliases)
    return names


def _subcommand_tree(entry: ModuleCommand) -> dict | None:
    """Return a NestedCompleter-safe dict for one command's subcommands.

    ``ModuleCommand.subcommands`` maps names to human-readable help text, but
    ``NestedCompleter`` only accepts ``None`` or nested dicts. Convert names to
    ``None`` so completion never hits an assertion.
    """

    if not entry.subcommands:
        return None
    return {name: None for name in entry.subcommands}


def _local_command_names(name: str) -> dict:
    directory = resolve_directory(name)
    if directory is None:
        return {}
    return {entry.name: _subcommand_tree(entry) for entry in directory.commands}


def completion_tree() -> dict:
    """Return a nested dict suitable for ``NestedCompleter.from_nested_dict``."""

    detector_names = {name: None for name in KNOWN_DETECTORS}
    channel_names = {name: None for name in KNOWN_CHANNELS}
    setting_keys = {key: None for key in known_keys()}
    return {
        "help": {**{d.name: None for d in DIRECTORY_TABLE}, **{c.name: None for c in COMMAND_TABLE}},
        "version": None,
        "sniff": _local_command_names("sniff"),
        "monitor": _local_command_names("monitor"),
        "config": _local_command_names("config"),
        "detectors": _local_command_names("detectors"),
        "alerts": _local_command_names("alerts"),
        "diagnostics": _local_command_names("diagnostics"),
        "set": setting_keys,
        "get": setting_keys,
        "show": {section: None for section in SECTIONS},
        "save": None,
        "reload": None,
        "modules": {**detector_names, "on": detector_names, "off": detector_names},
        "channels": {**channel_names, "on": channel_names, "off": channel_names},
        "status": None,
        "run": None,
        "start": None,
        "stop": None,
        "restart": None,
        "events": None,
        "traffic": None,
        "packets": None,
        "interfaces": None,
        "providers": {"check": None, "list": None},
        "wifi": _local_command_names("wifi"),
        "validate": None,
        "doctor": None,
        "alert": {"test": None},
        "replay": None,
        "ticker": {"on": None, "off": None},
        "setup": None,
        "clear": None,
        "quit": None,
        "exit": None,
    }


def directory_completion_tree(directory: Directory) -> dict:
    """Return completion entries for the commands inside one module."""

    tree: dict = {}
    for entry in directory.commands:
        tree[entry.name] = _subcommand_tree(entry)
    tree["help"] = {entry.name: None for entry in directory.commands}
    tree["exit"] = None
    tree["clear"] = None
    tree["version"] = None
    tree["quit"] = None
    return tree



def render_help(command: str | None = None) -> str:
    """Return global help, or usage for one global command."""

    if command:
        spec = resolve_command(command)
        if spec is None:
            return f"unknown command: {command}"
        lines = [f"{spec.name} — {spec.help}"]
        if spec.usage:
            lines.append(f"  usage: {spec.usage}")
        if spec.subcommands:
            for sub, text in sorted(spec.subcommands.items()):
                lines.append(f"  {sub:<10} {text}")
        return "\n".join(lines)

    return render_root_help()


def render_root_help() -> str:
    """Return the main screen: module directories plus global commands."""

    width = max(len(directory.name) for directory in DIRECTORY_TABLE)
    lines = ["netaresenal interactive shell", "", "Modules (type a name to enter):"]
    for directory in DIRECTORY_TABLE:
        lines.append(f"  {directory.name:<{width + 4}} {directory.description}")

    globals_ = [
        Command("help", "Show this help, or help for one command."),
        Command("version", "Print the installed version."),
        Command("status", "Show run state, provider, interface, and counters."),
        Command("clear", "Clear the terminal and scrollback."),
        Command("quit", "Exit the shell.", aliases=("exit",)),
    ]
    global_width = max(len(c.name) for c in globals_)
    lines.extend(["", "Global commands:"])
    for entry in globals_:
        name = entry.name
        if entry.aliases:
            name += " (" + ", ".join(entry.aliases) + ")"
        lines.append(f"  {name:<{global_width + 6}} {entry.help}")

    lines.extend(
        [
            "",
            "Type `help <command>` for usage.",
            "Inside a module, type `exit` to return to this menu.",
        ]
    )
    return "\n".join(lines)


def render_directory_help(directory: Directory, command: str | None = None) -> str:
    """Return the listing for a module directory, or usage for one command."""

    if command:
        entry = directory.command(command)
        if entry is None:
            return f"unknown command in {directory.name}: {command}"
        lines = [f"{directory.name}/{entry.name} — {entry.help}"]
        if entry.usage:
            lines.append(f"  usage: {entry.usage}")
        if entry.subcommands:
            for sub, text in sorted(entry.subcommands.items()):
                lines.append(f"  {sub:<10} {text}")
        return "\n".join(lines)

    width = max(len(entry.name) for entry in directory.commands)
    lines = [f"{directory.name} — {directory.description}", ""]
    for entry in directory.commands:
        suffix = f"   usage: {entry.usage}" if entry.usage else ""
        lines.append(f"  {entry.name:<{width + 4}} {entry.help}{suffix}")
    lines.extend(["", "Type `exit` to return to the main menu, or `help <command>` for usage."])
    return "\n".join(lines)

