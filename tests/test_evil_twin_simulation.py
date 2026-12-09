"""End-to-end Evil Twin simulation with fake external tools.

The fake binaries emit the same log lines as hostapd/dnsmasq and accept the
same arguments, so the orchestrator's real event loop, process wrapper,
state machine, portal, and teardown path run without root or radio hardware.
"""

from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import httpx
import pytest

from netaresenal.config.models import (
    AppConfig,
    EvilTwinConfig,
    EvilTwinHostapdConfig,
    EvilTwinPortalConfig,
    EvilTwinStrategy,
    EvilTwinTarget,
    EvilTwinTimeouts,
    WpaMode,
)
from netaresenal.evil_twin import EvilTwinOptions, EvilTwinOrchestrator
from netaresenal.evil_twin.state import EvilTwinState
from netaresenal.storage.evil_twin import EvilTwinStore

FAKE_TOOLS = Path(__file__).resolve().parent / "fake_tools"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _config(tmp_path: Path, *, port: int) -> AppConfig:
    def tool(name: str) -> str:
        return str(FAKE_TOOLS / name)

    return AppConfig(
        evil_twin=EvilTwinConfig(
            monitor_interface="fakemon0",
            ap_interface="fakeap0",
            target=EvilTwinTarget(
                bssid="aa:bb:cc:dd:ee:ff",
                ssid="Simulated-Network",
                channel=6,
            ),
            strategy=EvilTwinStrategy.EVIL_TWIN_ONLY,
            portal=EvilTwinPortalConfig(
                ip="127.0.0.1",
                netmask=24,
                port=port,
                dhcp_start="127.0.0.10",
                dhcp_end="127.0.0.20",
            ),
            hostapd=EvilTwinHostapdConfig(
                binary=tool("hostapd"),
                wpa_mode=WpaMode.PERSONAL,
                ssid="Simulated-Network",
                wpa_passphrase="simulated-passphrase",
            ),
            dnsmasq_binary=tool("dnsmasq"),
            aireplay_binary=tool("aireplay-ng"),
            iptables_binary=tool("iptables"),
            iw_binary=tool("iw"),
            ip_binary=tool("ip"),
            timeouts=EvilTwinTimeouts(
                ap_up_seconds=5.0,
                client_assoc_seconds=5.0,
                portal_active_seconds=5.0,
                credential_seconds=5.0,
            ),
            open_xterm=False,
            output_dir=str(tmp_path / "sessions"),
            result_path=str(tmp_path / "evil_twin.jsonl"),
        )
    )


def _patch_host(monkeypatch: pytest.MonkeyPatch, orchestrator: EvilTwinOrchestrator) -> None:
    import netaresenal.evil_twin.orchestrator as orchestrator_module
    import netaresenal.evil_twin.process as process_module

    monkeypatch.setattr(orchestrator, "_interface_issues", lambda config, *, probe=True: [])
    monkeypatch.setattr(orchestrator, "_tool_issues", lambda config: [])
    monkeypatch.setattr(orchestrator, "_privilege_issues", lambda *, probe=True: [])
    monkeypatch.setattr(orchestrator, "_install_signals", lambda: None)
    monkeypatch.setattr(orchestrator, "_restore_signals", lambda: None)
    monkeypatch.setattr(
        orchestrator_module,
        "prepare_network_manager",
        lambda interface: (False, "NetworkManager skipped in simulation", None),
    )
    monkeypatch.setattr(process_module, "sudo_prefix", lambda: [])
    monkeypatch.setattr(process_module, "_interactive_sudo", lambda sudo: False)


def test_simulated_session_reaches_credential_capture_and_teardown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    port = _free_port()
    config = _config(tmp_path, port=port)
    store = EvilTwinStore(tmp_path / "evil_twin.jsonl")
    orchestrator = EvilTwinOrchestrator(
        config,
        options=EvilTwinOptions(),
        store=store,
        logger=None,
    )
    _patch_host(monkeypatch, orchestrator)

    posted = threading.Event()

    def submit_credentials() -> None:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            portal = orchestrator._portal
            if portal is not None:
                try:
                    response = httpx.post(
                        f"http://127.0.0.1:{portal.bound_port}/",
                        data={"username": "alice", "password": "simulated-secret"},
                        timeout=1.0,
                    )
                except httpx.HTTPError:
                    time.sleep(0.02)
                    continue
                if response.status_code == 200:
                    posted.set()
                    return
            time.sleep(0.02)

    thread = threading.Thread(target=submit_credentials, daemon=True)
    thread.start()
    try:
        result = orchestrator.run()
    finally:
        store.close()
        thread.join(timeout=2.0)

    assert posted.is_set()
    assert result.credentials_captured == 1
    assert result.credential is not None
    assert result.credential.username == "alice"
    assert result.credential.password == "simulated-secret"
    assert result.state is EvilTwinState.TEARDOWN
    assert result.session_dir is not None
    assert result.session_dir.stat().st_mode & 0o777 == 0o700
    assert (result.session_dir / "hostapd.log").exists()
    assert (result.session_dir / "dnsmasq.log").exists()
    assert not (tmp_path / "sessions" / "active_session.json").exists()

    records = EvilTwinStore.read(tmp_path / "evil_twin.jsonl")
    kinds = {record.get("kind") for record in records}
    assert {"session_start", "target", "state", "credential", "session_end"} <= kinds
    assert any(
        record.get("kind") == "credential"
        and record.get("password") == "***"
        for record in records
    )
