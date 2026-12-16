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


def test_shell_wifi_menu_shows_adapter_state(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netaresenal.shell import shell as shell_module

    monkeypatch.setattr(
        shell_module,
        "interface_wireless_info",
        lambda name: {"wireless": True, "monitor_mode": True},
    )
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    shell._dispatch("wifi")

    output = capsys.readouterr().out
    assert "wifi — Monitor mode, access-point scans, deauth, handshakes, and pcaps." in output
    assert "Monitor mode is active" in output
    assert "authorized to test" in output
    assert "scan" in output
    assert "handshake" in output


def test_wifi_menu_groups_commands_under_titles(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    shell._dispatch("wifi")

    output = capsys.readouterr().out
    adapter = output.index("Adapter")
    recon = output.index("Recon")
    attacks = output.index("Capture & attacks")
    assert adapter < recon < attacks
    # Adapter commands come before Recon, which comes before attacks.
    assert adapter < output.index("\n  status") < recon
    assert recon < output.index("\n  scan") < attacks
    assert output.index("\n  eviltwins") > attacks


def test_other_module_menus_have_no_group_titles(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    shell._dispatch("detectors")

    output = capsys.readouterr().out
    assert "Adapter" not in output
    assert "Capture & attacks" not in output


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
    monkeypatch.setattr(
        EvilTwinOrchestrator,
        "_interface_issues",
        lambda self, config, *, probe=True: [],
    )
    monkeypatch.setattr(EvilTwinOrchestrator, "_tool_issues", lambda self, config: [])
    monkeypatch.setattr(
        EvilTwinOrchestrator,
        "_privilege_issues",
        lambda self, *, probe=True: [],
    )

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


def test_shell_scan_uses_an_already_monitor_interface(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netaresenal.capture.interfaces import InterfaceInfo
    from netaresenal.shell import shell as shell_module

    states = {
        "wlp4s0": {"wireless": True, "monitor_mode": False},
        "wlx-usb": {"wireless": True, "monitor_mode": True},
    }
    monkeypatch.setattr(
        shell_module,
        "interface_wireless_info",
        lambda name: states.get(name, {"wireless": False, "monitor_mode": False}),
    )
    monkeypatch.setattr(
        shell_module,
        "list_interfaces",
        lambda **_: [
            InterfaceInfo("wlp4s0", (), True),
            InterfaceInfo("wlx-usb", (), False),
        ],
    )
    monkeypatch.setattr(
        shell_module.wifi_toolkit, "xterm_scan_available", lambda: False
    )
    scanned: list[str] = []

    def fake_scan(
        interface: str, *, seconds: float, popup: bool
    ) -> tuple[list[dict[str, object]], None]:
        scanned.append(interface)
        return [], None

    monkeypatch.setattr(shell_module.wifi_toolkit, "scan", fake_scan)

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell.ctx.config = apply_set(shell.ctx.config, "capture.interface", "wlp4s0")
    shell._dispatch("wifi")
    capsys.readouterr()

    shell._dispatch("scan")

    output = capsys.readouterr().out
    assert scanned == ["wlx-usb"]
    assert "using monitor-mode interface wlx-usb" in output
    assert "run `setup`" not in output


def test_shell_scan_enables_monitor_instead_of_asking_for_setup(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netaresenal.capture.interfaces import InterfaceInfo
    from netaresenal.shell import shell as shell_module

    states = {"wlx-usb": {"wireless": True, "monitor_mode": False}}
    monkeypatch.setattr(
        shell_module,
        "interface_wireless_info",
        lambda name: states.get(name, {"wireless": False, "monitor_mode": False}),
    )
    monkeypatch.setattr(
        shell_module,
        "list_interfaces",
        lambda **_: [InterfaceInfo("wlx-usb", (), False)],
    )
    monkeypatch.setattr(
        shell_module.wifi_toolkit, "xterm_scan_available", lambda: False
    )
    prepared: list[str] = []

    def fake_prepare(interface: str) -> tuple[bool, str, str]:
        prepared.append(interface)
        states[interface] = {"wireless": True, "monitor_mode": True}
        return True, f"{interface}: monitor mode enabled", "yes"

    monkeypatch.setattr(shell_module.wifi_toolkit, "prepare", fake_prepare)
    scanned: list[str] = []
    monkeypatch.setattr(
        shell_module.wifi_toolkit,
        "scan",
        lambda interface, *, seconds, popup: (scanned.append(interface) or ([], None)),
    )

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell.ctx.config = apply_set(shell.ctx.config, "capture.interface", "wlx-usb")
    shell._dispatch("wifi")
    capsys.readouterr()

    shell._dispatch("scan")

    output = capsys.readouterr().out
    assert prepared == ["wlx-usb"]
    assert scanned == ["wlx-usb"]
    assert "enabling it" in output
    assert "run `setup`" not in output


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


def test_shell_wifi_setup_reuses_active_monitor_without_reprompting(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netaresenal.shell import shell as shell_module

    monkeypatch.setattr(
        shell_module,
        "interface_wireless_info",
        lambda name: {"wireless": True, "monitor_mode": True},
    )
    prepared: list[str] = []
    monkeypatch.setattr(
        shell_module.wifi_toolkit,
        "prepare",
        lambda interface: prepared.append(interface) or (True, "prepared", "yes"),
    )
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()

    shell._dispatch("setup")

    output = capsys.readouterr().out
    assert prepared == []
    assert "monitor mode already active" in output


def test_shell_wifi_setup_interface_persists_choice(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._dispatch("wifi")
    capsys.readouterr()

    shell._dispatch("setup interface wlx-usb")

    assert shell.ctx.config.capture.interface == "wlx-usb"
    assert shell.ctx.config.evil_twin.monitor_interface == "wlx-usb"
    reloaded = load_config(tmp_path / "config.yaml", tmp_path / ".env")
    assert reloaded.capture.interface == "wlx-usb"
    assert reloaded.evil_twin.monitor_interface == "wlx-usb"


def test_guided_setup_saves_chosen_capture_and_evil_twin_adapters(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netaresenal.capture.interfaces import InterfaceInfo
    from netaresenal.shell import shell as shell_module

    infos = [
        InterfaceInfo(
            name="wlp4s0",
            addresses=("192.168.1.9",),
            is_default=True,
            is_physical=True,
        ),
        InterfaceInfo(
            name="wlx-usb",
            addresses=(),
            is_default=False,
            is_usb=True,
            usb_name="USB Wi-Fi",
            is_physical=True,
        ),
    ]
    monkeypatch.setattr(shell_module, "list_interfaces", lambda **_: infos)
    monkeypatch.setattr(
        shell_module,
        "interface_wireless_info",
        lambda name: {"wireless": True, "monitor_mode": False},
    )

    def fake_prompt(message: str, *, default: str = "", **_: object) -> str:
        if message.startswith("capture interface"):
            return "2"
        if message.startswith("evil twin monitor interface"):
            return "2"
        if message.startswith("evil twin AP interface"):
            return "1"
        if message.startswith("provider"):
            return "ollama"
        return default

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._guided_setup(fake_prompt)

    output = capsys.readouterr().out
    assert "1. wlp4s0 (Wi-Fi, managed)" in output
    assert "2. wlx-usb (Wi-Fi, managed) — USB Wi-Fi" in output
    assert shell.ctx.config.capture.interface == "wlx-usb"
    assert shell.ctx.config.evil_twin.monitor_interface == "wlx-usb"
    assert shell.ctx.config.evil_twin.ap_interface == "wlp4s0"

    reloaded = load_config(tmp_path / "config.yaml", tmp_path / ".env")
    assert reloaded.capture.interface == "wlx-usb"
    assert reloaded.evil_twin.monitor_interface == "wlx-usb"
    assert reloaded.evil_twin.ap_interface == "wlp4s0"


def test_shell_eviltwins_auto_scan_uses_saved_capture_interface(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netaresenal.evil_twin import EvilTwinOptions
    from netaresenal.shell import shell as shell_module

    aps = [
        {"bssid": "22:22:22:22:22:22", "ssid": "Strong", "channel": 11, "signal": -40.0}
    ]
    scanned: list[str] = []

    monkeypatch.setattr(
        "netaresenal.evil_twin.orchestrator.interface_wireless_info",
        lambda name: {
            "wireless": name == "wlx-usb",
            "monitor_mode": name == "wlx-usb",
        },
    )
    monkeypatch.setattr(
        "netaresenal.evil_twin.orchestrator.autodetect_interfaces",
        lambda monitor, ap: (monitor or "wlan0", ap or "wlan1"),
    )
    monkeypatch.setattr(
        shell_module,
        "interface_wireless_info",
        lambda name: {"wireless": True, "monitor_mode": True},
    )

    def fake_scan(
        interface: str, *, seconds: float, popup: bool
    ) -> tuple[list[dict[str, object]], None]:
        scanned.append(interface)
        return aps, None

    monkeypatch.setattr(shell_module.wifi_toolkit, "scan", fake_scan)
    monkeypatch.setattr(
        shell_module.wifi_toolkit, "xterm_scan_available", lambda: False
    )

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell.ctx.config = apply_set(shell.ctx.config, "capture.interface", "wlx-usb")
    shell._wifi_aps = []
    shell._wifi_target = None

    options = EvilTwinOptions()
    shell._wifi_evil_twin_resolve_target(options)

    assert scanned == ["wlx-usb"]
    assert options.ssid == "Strong"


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


def test_shell_wifi_list_numbers_access_points(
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
            },
            {
                "bssid": "11:22:33:44:55:66",
                "ssid": "OfficeWifi",
                "channel": 11,
                "signal": -70.0,
            },
        ]
    )

    output = capsys.readouterr().out
    assert "HomeWifi" in output
    assert "OfficeWifi" in output
    assert "AA:BB:CC:DD:EE:FF" in output
    assert "target <n>" in output
    # Each access point gets a 1-based number for quick selection.
    home = next(line for line in output.splitlines() if "HomeWifi" in line)
    office = next(line for line in output.splitlines() if "OfficeWifi" in line)
    assert home.split()[0] == "1"
    assert office.split()[0] == "2"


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

    shell._wifi_aps = [ap, spaced]
    shell._wifi_target = None
    shell._dispatch("target 2")
    assert shell._wifi_target == spaced
    assert "target: My Wifi" in capsys.readouterr().out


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


class _FakeSniffRunner:
    """Minimal capture backend that yields a fixed packet list then stops."""

    def __init__(self, packets: list[object]) -> None:
        self._packets = list(packets)
        self.started = False
        self.stopped = False

    def start(self) -> None:
        self.started = True

    def read(self, timeout: float = 1.0) -> object | None:
        if self._packets:
            return self._packets.pop(0)
        return None

    def stop(self) -> None:
        self.stopped = True


def test_shell_sniff_worker_streams_and_records(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netaresenal.capture.packet_parser import Packet
    from netaresenal.shell import shell as shell_module

    packets: list[object] = [
        Packet(
            timestamp=1.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=1234,
            dst_port=443,
            protocol="TCP",
            length=120,
        ),
        Packet(
            timestamp=2.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.3",
            protocol="UDP",
            length=80,
        ),
    ]
    runner = _FakeSniffRunner(packets)

    def fake_read(timeout: float = 1.0) -> object | None:
        packet = _FakeSniffRunner.read(runner, timeout)
        if packet is None:
            shell._sniff_stop.set()
        return packet

    monkeypatch.setattr(shell_module, "create_runner", lambda capture: runner)
    monkeypatch.setattr(runner, "read", fake_read)

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._sniff_stop.clear()

    shell._sniff_worker("eth0", "ip")

    assert runner.started is True
    assert runner.stopped is True
    assert shell._sniff_count == 2
    assert shell._sniff_bytes == 200
    assert shell._sniff_protocols["TCP"] == 1
    assert shell._sniff_protocols["UDP"] == 1
    assert shell._sniff_talkers["10.0.0.1 -> 10.0.0.2"] == 1
    output = capsys.readouterr().out
    assert "TCP" in output
    assert "UDP" in output


def test_shell_sniff_status_and_stats(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import threading

    from netaresenal.capture.packet_parser import Packet

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._sniff_interface = "eth0"
    shell._sniff_filter = "ip"
    shell._sniff_started = 0.0
    shell._record_sniff_packet(
        Packet(timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", protocol="TCP", length=64)
    )

    stop = threading.Event()
    thread = threading.Thread(target=stop.wait, daemon=True)
    thread.start()
    shell._sniff_thread = thread
    try:
        shell.command_sniff_status([])
        shell.command_sniff_stats([])
    finally:
        stop.set()
        thread.join()

    output = capsys.readouterr().out
    assert "live sniffing: running" in output
    assert "interface: eth0" in output
    assert "filter:    ip" in output
    assert "Protocols (1 packets" in output
    assert "Top talkers" in output


def test_shell_sniff_stats_when_idle(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    shell.command_sniff_stats([])

    assert "no packets captured yet" in capsys.readouterr().out


def test_shell_sniff_commands_require_running_capture(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    shell.command_sniff_status([])
    assert "live sniffing: off" in capsys.readouterr().out

    shell.command_sniff_pause([])
    assert "not running" in capsys.readouterr().out

    shell.command_sniff_resume([])
    assert "not running" in capsys.readouterr().out

    shell.command_sniff_off([])
    assert "not running" in capsys.readouterr().out


def test_shell_sniff_filter_and_reset(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell._sniff_count = 5

    shell.command_sniff_filter(["tcp", "port", "443"])
    assert shell._sniff_filter == "tcp port 443"
    assert "capture filter set" in capsys.readouterr().out

    shell.command_sniff_filter([])
    assert "usage: sniff filter" in capsys.readouterr().out

    shell.command_sniff_reset([])
    assert shell._sniff_count == 0
    assert "counters reset" in capsys.readouterr().out


def test_shell_sniff_start_refuses_when_already_running(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import threading

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    stop = threading.Event()
    thread = threading.Thread(target=stop.wait, daemon=True)
    thread.start()
    shell._sniff_thread = thread
    try:
        shell.command_sniff_on([])
    finally:
        stop.set()
        thread.join()

    assert "already running" in capsys.readouterr().out


def test_shell_sniff_start_reports_permission_problem(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from netaresenal.shell import shell as shell_module

    monkeypatch.setattr(
        shell_module, "capture_permission_problem", lambda: "need capture permissions"
    )
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")

    shell.command_sniff_on([])

    assert "need capture permissions" in capsys.readouterr().out
    assert shell._sniff_thread is None


def test_shell_sniff_starts_and_stops_background_worker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from netaresenal.capture.packet_parser import Packet
    from netaresenal.shell import shell as shell_module

    packets: list[object] = [
        Packet(timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", protocol="TCP", length=10)
    ]
    runner = _FakeSniffRunner(packets)

    def fake_read(timeout: float = 1.0) -> object | None:
        packet = _FakeSniffRunner.read(runner, timeout)
        if packet is None:
            shell._sniff_stop.set()
        return packet

    monkeypatch.setattr(shell_module, "capture_permission_problem", lambda: None)
    monkeypatch.setattr(shell_module, "create_runner", lambda capture: runner)
    monkeypatch.setattr(runner, "read", fake_read)

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell.command_sniff_on(["tcp"])

    import time

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and shell._sniff_count == 0:
        time.sleep(0.01)

    assert shell._sniff_count == 1
    assert shell._sniff_filter == "tcp"
    assert runner.started is True


def test_shell_sniff_filter_all_disables_bpf(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import time

    from netaresenal.capture.packet_parser import Packet
    from netaresenal.shell import shell as shell_module

    runner = _FakeSniffRunner(
        [Packet(timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", protocol="TCP")]
    )

    def fake_read(timeout: float = 1.0) -> object | None:
        packet = _FakeSniffRunner.read(runner, timeout)
        if packet is None:
            shell._sniff_stop.set()
        return packet

    monkeypatch.setattr(shell_module, "capture_permission_problem", lambda: None)
    monkeypatch.setattr(shell_module, "create_runner", lambda capture: runner)
    monkeypatch.setattr(runner, "read", fake_read)

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell.command_sniff_on(["all"])

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and shell._sniff_count == 0:
        time.sleep(0.01)

    assert shell._sniff_filter == ""


def test_shell_sniff_on_uses_configured_bpf(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import time

    from netaresenal.capture.packet_parser import Packet
    from netaresenal.shell import shell as shell_module

    runner = _FakeSniffRunner(
        [Packet(timestamp=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", protocol="TCP")]
    )

    def fake_read(timeout: float = 1.0) -> object | None:
        packet = _FakeSniffRunner.read(runner, timeout)
        if packet is None:
            shell._sniff_stop.set()
        return packet

    monkeypatch.setattr(shell_module, "capture_permission_problem", lambda: None)
    monkeypatch.setattr(shell_module, "create_runner", lambda capture: runner)
    monkeypatch.setattr(runner, "read", fake_read)

    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell.ctx.config.capture.bpf_filter = "udp"
    shell._sniff_filter = None
    shell.command_sniff_on([])

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and shell._sniff_count == 0:
        time.sleep(0.01)

    assert shell._sniff_filter == "udp"


def _seed_agent_events(db_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    from netaresenal.config.models import Severity
    from netaresenal.detectors.base import Event
    from netaresenal.storage.db import Database

    database = Database(db_path)
    now = datetime.now(UTC)
    database.insert_event(
        Event(
            timestamp=now - timedelta(minutes=5),
            detector="port_scan",
            src_ip="10.0.0.66",
            dst_ip="10.0.0.10",
            severity_hint=Severity.HIGH,
            raw_features={"unique_ports": 25},
        )
    )
    database.close()


def test_shell_agent_status_and_tools_are_read_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell.ctx.set("storage.db", str(tmp_path / "events.db"))
    shell.ctx.set("agent.audit_path", str(tmp_path / "agent.jsonl"))

    shell._dispatch("agent status")
    shell._dispatch("agent tools")
    output = capsys.readouterr().out

    assert "Defensive agent" in output
    assert "query_events" in output
    assert "read" in output
    assert "block_ip" not in output
    assert shell._agent is not None

    shell._shutdown()
    assert shell._agent is None


def test_shell_agent_free_text_uses_local_fallback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "events.db"
    _seed_agent_events(db_path)
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell.ctx.set("storage.db", str(db_path))
    shell.ctx.set("agent.audit_path", str(tmp_path / "agent.jsonl"))
    shell.ctx.set("llm.enabled", "false")

    shell._dispatch("agent")
    shell._dispatch("agent what happened?")
    output = " ".join(capsys.readouterr().out.split())

    assert "No LLM provider is configured" in output
    assert "port_scan" in output
    assert "local fallback" in output
    shell._shutdown()


def test_shell_agent_incidents_and_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "events.db"
    _seed_agent_events(db_path)
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell.ctx.set("storage.db", str(db_path))
    shell.ctx.set("agent.audit_path", str(tmp_path / "agent.jsonl"))

    shell._dispatch("agent incidents 60")
    incidents = capsys.readouterr().out
    assert "Incidents (1)" in incidents
    assert "10.0.0.66" in incidents

    shell._dispatch("agent report 60")
    report = " ".join(capsys.readouterr().out.split())
    assert "# Defensive incident report" in report
    assert "No response action was taken" in report
    shell._shutdown()


def test_shell_agent_rejects_invalid_minutes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shell = Shell(tmp_path / "config.yaml", tmp_path / ".env")
    shell.ctx.set("storage.db", str(tmp_path / "events.db"))
    shell.ctx.set("agent.audit_path", str(tmp_path / "agent.jsonl"))

    shell._dispatch("agent incidents nonsense")
    assert "invalid minutes" in capsys.readouterr().out
    shell._shutdown()
