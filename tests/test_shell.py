"""Shell configuration helpers and command dispatch tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from netaresenal.config.loader import load_config
from netaresenal.config.models import AppConfig, LLMProvider
from netaresenal.evil_twin import EvilTwinOrchestrator, EvilTwinResult
from netaresenal.evil_twin.state import EvilTwinState
from netaresenal.shell import Shell, ShellContext
from netaresenal.shell.context import (
    apply_set,
    get_value,
    known_keys,
    toggle_channel,
    toggle_detector,
)
from netaresenal.shell.shell import _apply_set_checked


def test_apply_set_and_get_value_round_trip() -> None:
    config = AppConfig()
    config = apply_set(config, "capture.interface", "wlan0")
    config = apply_set(config, "capture.window", "4.5")
    config = apply_set(config, "detection.thresholds.port_scan_unique_ports", "50")
    config = apply_set(config, "alerts.channels", "desktop, telegram")
    config = apply_set(config, "alerts.min_severity", "HIGH")

    assert get_value(config, "capture.interface") == "wlan0"
    assert config.capture.window_seconds == 4.5
    assert config.detection.thresholds.port_scan_unique_ports == 50
    assert config.alerts.enabled == ["desktop", "telegram"]
    assert config.alerts.min_severity.value == "high"


def test_apply_set_provider_updates_selected_connection() -> None:
    config = apply_set(AppConfig(), "llm.provider", "openai")
    config = apply_set(config, "llm.api_key", "sk-test")
    config = apply_set(config, "llm.model", "gpt-test")

    assert config.secrets.llm_provider is LLMProvider.OPENAI
    assert config.secrets.openai_api_key == "sk-test"
    assert config.secrets.openai_model == "gpt-test"
    assert get_value(config, "llm.provider") == "openai"
    assert get_value(config, "llm.api_key") == "sk-test"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("nope", "1"),
        ("detection.thresholds.nope", "1"),
        ("alerts.channels", "carrier-pigeon"),
        ("llm.provider", "nope"),
        ("capture.window", "not-a-number"),
    ],
)
def test_apply_set_rejects_invalid_input(key: str, value: str) -> None:
    with pytest.raises(ValueError):
        apply_set(AppConfig(), key, value)


def test_known_keys_lists_thresholds() -> None:
    keys = known_keys()
    assert "capture.interface" in keys
    assert "llm.api_key" in keys
    assert "detection.thresholds.port_scan_unique_ports" in keys


def test_toggle_detector_and_channel() -> None:
    config = toggle_detector(AppConfig(), "port_scan", False)
    assert "port_scan" not in config.detection.enabled
    config = toggle_detector(config, "port_scan", True)
    assert "port_scan" in config.detection.enabled

    config = toggle_channel(config, "desktop", True)
    assert "desktop" in config.alerts.enabled
    config = toggle_channel(config, "desktop", False)
    assert "desktop" not in config.alerts.enabled

    with pytest.raises(ValueError):
        toggle_detector(config, "nope", True)
    with pytest.raises(ValueError):
        toggle_channel(config, "nope", True)


def test_context_save_and_reload(tmp_path: Path) -> None:
    config_path = tmp_path / "config" / "config.yaml"
    env_path = tmp_path / ".env"
    ctx = ShellContext(config_path, env_path)
    assert ctx.missing_config is True

    ok, _ = ctx.set("capture.interface", "wlan0")
    assert ok is True
    ok, _ = ctx.set("llm.provider", "openai")
    assert ok is True
    ok, _ = ctx.set("llm.api_key", "sk-test")
    assert ok is True
    assert ctx.display("llm.api_key") == "set"
    ok, message = ctx.set("llm.api_key", "sk-rotated")
    assert ok is True
    assert "sk-rotated" not in message
    assert ctx.get("llm.api_key") == "sk-rotated"
    ok, _ = ctx.set("storage.db", str(tmp_path / "events.db"))
    assert ok is True

    ok, message = ctx.save()
    assert ok is True, message
    assert config_path.exists()
    assert env_path.exists()
    assert (env_path.stat().st_mode & 0o777) == 0o600

    reloaded = load_config(config_path, env_path)
    assert reloaded.capture.interface == "wlan0"
    assert reloaded.secrets.llm_provider is LLMProvider.OPENAI
    assert reloaded.secrets.openai_api_key == "sk-rotated"

    ctx.config = AppConfig()
    ok, _ = ctx.reload()
    assert ok is True
    assert ctx.config.capture.interface == "wlan0"


def test_context_reports_unknown_setting(tmp_path: Path) -> None:
    ctx = ShellContext(tmp_path / "config.yaml", tmp_path / ".env")
    ok, message = ctx.set("does.not.exist", "x")
    assert ok is False
    assert "unknown setting" in message


def test_checked_apply_raises_with_key_context(tmp_path: Path) -> None:
    ctx = ShellContext(tmp_path / "config.yaml", tmp_path / ".env")
    with pytest.raises(ValueError, match=r"capture\.interface"):
        _apply_set_checked(ctx, "capture.interface", "")


def test_shell_dispatches_commands_and_renders(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = tmp_path / "config.yaml"
    env_path = tmp_path / ".env"
    shell = Shell(config_path, env_path)
    shell.ctx.set("storage.db", str(tmp_path / "events.db"))

    shell._dispatch("help")
    shell._dispatch("get capture.interface")
    shell._dispatch("modules off port_scan")
    shell._dispatch("channels on desktop")
    shell._dispatch("show capture")
    shell._dispatch("events")
    shell._dispatch("status")
    shell._dispatch("bogus")

    output = capsys.readouterr().out
    assert "netaresenal interactive shell" in output
    assert "capture.interface = 'eth0'" in output
    assert "module port_scan turned off" in output
    assert "channel desktop turned on" in output
    assert "capture.interface" in output
    assert "no events recorded yet" in output
    assert "STOPPED" in output
    assert "unknown command 'bogus'" in output

    assert "port_scan" not in shell.ctx.config.detection.enabled
    assert "desktop" in shell.ctx.config.alerts.enabled


def test_shell_unknown_section_is_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("show nope")
    assert "unknown section" in capsys.readouterr().out


def test_shell_help_keeps_bracketed_usage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("help modules")

    output = capsys.readouterr().out
    assert "usage: modules [on|off] [name]" in output


def test_shell_clear_removes_all_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()
    shell._dispatch("clear")

    output = capsys.readouterr().out
    assert output == ""
    assert "\x1b" not in output


def test_shell_module_directory_navigation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    shell._dispatch("detectors")
    assert shell._prompt() == "netaresenal/detectors > "
    entered = capsys.readouterr().out
    assert "detectors — Turn individual detections on or off." in entered
    assert "off" in entered

    shell._dispatch("off port_scan")
    assert "port_scan" not in shell.ctx.config.detection.enabled
    assert "module port_scan turned off" in capsys.readouterr().out

    shell._dispatch("exit")
    assert shell._prompt() == "netaresenal > "
    assert "Modules (type a name to enter)" in capsys.readouterr().out


def test_shell_module_one_shot_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    shell._dispatch("config get capture.interface")

    output = capsys.readouterr().out
    assert "capture.interface = 'eth0'" in output
    assert shell._prompt() == "netaresenal > "


def test_shell_module_help_and_unknown_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi/")

    shell._dispatch("help channel")
    assert "usage: channel <n>" in capsys.readouterr().out

    shell._dispatch("bogus")
    assert "unknown command in wifi" in capsys.readouterr().out
    assert shell._prompt() == "netaresenal/wifi > "


def test_shell_module_shows_banner_and_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    shell._dispatch("wifi")

    output = capsys.readouterr().out
    assert "wifi — Monitor mode, access-point scans, deauth, handshakes, and pcaps." in output
    assert "Run `setup` first" in output
    assert "authorized to test" in output
    assert "scan" in output
    assert "handshake" in output


def test_shell_main_menu_has_no_trailing_slashes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    shell._dispatch("help")

    output = capsys.readouterr().out
    assert "wifi " in output
    assert "wifi/" not in output


def test_shell_ctrl_c_hint_names_exit_and_quit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    shell._interrupt_hint()
    root_hint = capsys.readouterr().out
    assert "quit" in root_hint
    assert "Ctrl+D" in root_hint

    shell._dispatch("wifi")
    capsys.readouterr()
    shell._interrupt_hint()
    module_hint = capsys.readouterr().out
    assert "wifi module" in module_hint
    assert "exit" in module_hint
    assert "quit" in module_hint


def test_shell_prompt_is_metasploit_style(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    assert shell._prompt() == "netaresenal > "
    root_prompt = shell._prompt_formatted()
    assert root_prompt[0][1] == "netaresenal"
    assert "ansired" in root_prompt[0][0]

    shell._dispatch("wifi")
    capsys.readouterr()
    assert shell._prompt() == "netaresenal/wifi > "
    module_prompt = shell._prompt_formatted()
    assert module_prompt[0][1] == "netaresenal/wifi"
    assert module_prompt[1][1] == " > "


def test_shell_wifi_module_exposes_toolkit_commands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")

    output = capsys.readouterr().out
    for command in (
        "setup",
        "install",
        "scan",
        "target",
        "kick",
        "handshake",
        "wpscrack",
        "eviltwins",
        "pcap",
        "restore",
    ):
        assert command in output


def test_shell_wifi_eviltwins_reports_status(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()

    shell._dispatch("eviltwins")
    output = capsys.readouterr().out
    assert "evil twin" in output
    assert "monitor interface" in output
    assert "strategy: both" in output
    assert "i-have-authorization" not in output


def test_shell_eviltwins_dry_run_uses_overrides(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(EvilTwinOrchestrator, "_interface_issues", lambda self, config: [])
    monkeypatch.setattr(EvilTwinOrchestrator, "_tool_issues", lambda self, config: [])
    monkeypatch.setattr(EvilTwinOrchestrator, "_privilege_issues", lambda self: [])

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()

    shell._dispatch(
        "eviltwins dry-run "
        "--monitor wlan1 --ap wlan2 --bssid aa:bb:cc:dd:ee:ff "
        "--ssid Authorized-Test --channel 6 --strategy evil_twin_only"
    )
    output = capsys.readouterr().out
    assert "dry run passed" in output


def test_shell_eviltwins_fills_target_from_selection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from netaresenal.evil_twin import EvilTwinOptions

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    ap = {
        "bssid": "AA:BB:CC:DD:EE:FF",
        "ssid": "HomeWifi",
        "channel": 6,
        "signal": -45.0,
    }
    shell._wifi_aps = [ap]
    shell._wifi_target = ap

    options = EvilTwinOptions()
    shell._wifi_evil_twin_resolve_target(options)

    assert options.bssid == "AA:BB:CC:DD:EE:FF"
    assert options.ssid == "HomeWifi"
    assert options.channel == 6


def test_shell_eviltwins_picks_strongest_ap_without_selection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from netaresenal.evil_twin import EvilTwinOptions

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._wifi_aps = [
        {"bssid": "11:11:11:11:11:11", "ssid": "Weak", "channel": 1, "signal": -80.0},
        {"bssid": "22:22:22:22:22:22", "ssid": "Strong", "channel": 11, "signal": -40.0},
    ]
    shell._wifi_target = None

    options = EvilTwinOptions()
    shell._wifi_evil_twin_resolve_target(options)

    assert options.ssid == "Strong"
    assert options.channel == 11
    assert "strongest AP" in capsys.readouterr().out


def test_shell_eviltwins_auto_scans_for_target(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netaresenal.evil_twin import EvilTwinOptions
    from netaresenal.shell import shell as shell_module

    aps = [
        {"bssid": "11:11:11:11:11:11", "ssid": "Weak", "channel": 1, "signal": -80.0},
        {"bssid": "22:22:22:22:22:22", "ssid": "Strong", "channel": 11, "signal": -40.0},
    ]
    monkeypatch.setattr(
        shell_module,
        "interface_wireless_info",
        lambda name: {"wireless": True, "monitor_mode": True},
    )
    monkeypatch.setattr(
        shell_module.wifi_toolkit,
        "scan",
        lambda interface, *, seconds, popup: (aps, None),
    )
    monkeypatch.setattr(
        shell_module.wifi_toolkit, "xterm_scan_available", lambda: False
    )

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._wifi_aps = []
    shell._wifi_target = None

    options = EvilTwinOptions()
    shell._wifi_evil_twin_resolve_target(options)

    assert options.bssid == "22:22:22:22:22:22"
    assert options.ssid == "Strong"
    assert options.channel == 11
    assert "scanning" in capsys.readouterr().out


def test_shell_eviltwins_start_wires_the_result_store(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class FakeStore:
        def __init__(self, path: Path) -> None:
            self.path = path
            self.closed = False
            created.append(self)

        def close(self) -> None:
            self.closed = True

    created: list[FakeStore] = []
    seen: dict[str, object] = {}

    def fake_run(self: EvilTwinOrchestrator) -> EvilTwinResult:
        seen["store"] = self.store
        return EvilTwinResult(
            state=EvilTwinState.TEARDOWN,
            message="session complete",
        )

    monkeypatch.setattr("netaresenal.shell.shell.EvilTwinStore", FakeStore)
    monkeypatch.setattr(EvilTwinOrchestrator, "run", fake_run)

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()

    shell._dispatch("eviltwins start")
    assert created, "the shell did not create a result store"
    assert seen["store"] is created[0]
    assert created[0].closed is True
    assert "session complete" in capsys.readouterr().out


def test_shell_wifi_setup_switches_driver(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netaresenal.shell import shell as shell_module

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()
    calls: list[tuple[str, str]] = []

    def fake_switch(interface: str, target: str) -> tuple[bool, str]:
        calls.append((interface, target))
        return True, f"{interface} switched to {target}"

    monkeypatch.setattr(shell_module, "switch_driver", fake_switch)

    shell._dispatch("setup driver fallback")

    output = capsys.readouterr().out
    assert calls == [(shell.ctx.config.capture.interface, "rtl8xxxu")]
    assert "switched to rtl8xxxu" in output


def test_shell_wifi_setup_toggles_monitor(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netaresenal.shell import shell as shell_module

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()
    calls: list[tuple[str, bool]] = []

    def fake_monitor(interface: str, *, enable: bool) -> tuple[bool, str]:
        calls.append((interface, enable))
        return True, "monitor mode disabled"

    monkeypatch.setattr(shell_module, "set_monitor_mode", fake_monitor)

    shell._dispatch("setup monitor off")

    assert calls == [(shell.ctx.config.capture.interface, False)]
    assert "monitor mode disabled" in capsys.readouterr().out


def test_shell_wifi_install_reports_missing_tools(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()
    monkeypatch.setattr(
        "netaresenal.capture.wifi_toolkit.missing_dependencies", lambda: ["iw"]
    )

    shell._dispatch("install")

    output = capsys.readouterr().out
    assert "missing tools: iw" in output
    assert "install with:" in output


def test_shell_wpscrack_reuses_existing_handshake(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netaresenal.capture import wifi_toolkit

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()
    target = {
        "bssid": "AA:BB:CC:DD:EE:FF",
        "ssid": "HomeWifi",
        "channel": 6,
        "signal": -45.0,
    }
    shell._wifi_aps = [target]
    shell._wifi_target = target
    handshake = tmp_path / "handshake.cap"
    handshake.write_bytes(b"capture")
    shell._wifi_handshake = handshake
    shell._wifi_handshake_bssid = str(target["bssid"])
    log = tmp_path / "crack.log"

    monkeypatch.setattr(
        wifi_toolkit,
        "capture_handshake",
        lambda *a, **k: pytest.fail("should reuse the existing handshake"),
    )
    monkeypatch.setattr(
        wifi_toolkit,
        "crack",
        lambda path, wordlist, bssid: (True, "KEY FOUND: secret", log),
    )

    shell._dispatch("wpscrack words.txt")

    output = capsys.readouterr().out
    assert "KEY FOUND: secret" in output
    assert str(log) in output


def test_shell_wifi_list_hides_the_hash_column(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._wifi_show_aps(
        [
            {
                "bssid": "AA:BB:CC:DD:EE:FF",
                "ssid": "HomeWifi",
                "channel": 6,
                "signal": -45.0,
            }
        ]
    )

    output = capsys.readouterr().out
    assert "#" not in output
    assert "HomeWifi" in output
    assert "AA:BB:CC:DD:EE:FF" in output


def test_shell_wifi_target_accepts_bssid_and_ssid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()
    ap = {
        "bssid": "AA:BB:CC:DD:EE:FF",
        "ssid": "HomeWifi",
        "channel": 6,
        "signal": -45.0,
    }
    shell._wifi_aps = [ap]

    shell._dispatch("target HomeWifi")
    assert shell._wifi_target == ap
    assert "target: HomeWifi" in capsys.readouterr().out

    shell._wifi_target = None
    shell._dispatch("target aa:bb:cc:dd:ee:ff")
    assert shell._wifi_target == ap

    spaced = {**ap, "ssid": "My Wifi"}
    shell._wifi_aps = [spaced]
    shell._wifi_target = None
    shell._dispatch("target My Wifi")
    assert shell._wifi_target == spaced


def test_completion_trees_are_nested_completer_safe() -> None:
    from prompt_toolkit.completion import NestedCompleter

    from netaresenal.shell.commands import (
        DIRECTORY_TABLE,
        completion_tree,
        directory_completion_tree,
    )

    NestedCompleter.from_nested_dict(completion_tree())
    for directory in DIRECTORY_TABLE:
        NestedCompleter.from_nested_dict(directory_completion_tree(directory))


def test_shell_completer_does_not_raise(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from prompt_toolkit.completion import CompleteEvent
    from prompt_toolkit.document import Document

    from netaresenal.shell.completer import ShellCompleter

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()

    completions = list(
        ShellCompleter(shell._completion_tree).get_completions(
            Document("s"), CompleteEvent()
        )
    )
    assert completions
    assert any(completion.text == "scan" for completion in completions)


def test_shell_module_completion_tree(tmp_path: Path) -> None:
    from netaresenal.shell.commands import directory_completion_tree, resolve_directory

    directory = resolve_directory("sniff")
    assert directory is not None
    tree = directory_completion_tree(directory)
    assert "packets" in tree
    assert "exit" in tree
    assert "run" not in tree


def test_shell_parse_seconds_clamps() -> None:
    assert Shell._parse_seconds([], default=7) == 7
    assert Shell._parse_seconds(["0"], default=7) == 1
    assert Shell._parse_seconds(["9999"], default=7) == 300
    assert Shell._parse_seconds(["nope"], default=7) == 7


def test_shell_local_time_formats_iso() -> None:
    assert Shell._local_time("2026-11-30T11:46:50Z").count(":") == 2
    assert Shell._local_time("not-a-date") == "not-a-date"
