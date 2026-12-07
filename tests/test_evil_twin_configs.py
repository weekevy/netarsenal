"""Pure config-rendering tests for the Evil Twin tools."""

from __future__ import annotations

from pathlib import Path

from netaresenal.config.loader import redacted_config_dict
from netaresenal.config.models import (
    AppConfig,
    EvilTwinConfig,
    EvilTwinHostapdConfig,
    EvilTwinPortalConfig,
    WpaMode,
)
from netaresenal.evil_twin.configs import (
    interface_mode,
    iptables_rule_args,
    netmask_from_prefix,
    render_dnsmasq,
    render_hostapd,
)


def test_render_personal_hostapd() -> None:
    config = EvilTwinConfig(
        hostapd=EvilTwinHostapdConfig(
            wpa_mode=WpaMode.PERSONAL,
            wpa_passphrase="decoy-passphrase",
        )
    )

    body = render_hostapd(
        config,
        interface="wlan2",
        ssid="Free Wi-Fi",
        channel=6,
    )

    assert "interface=wlan2" in body
    assert "ssid=Free Wi-Fi" in body
    assert "channel=6" in body
    assert "wpa_key_mgmt=WPA-PSK" in body
    assert "wpa_passphrase=decoy-passphrase" in body
    assert "mana_wpe" not in body


def test_render_enterprise_hostapd_uses_mana(tmp_path: Path) -> None:
    config = EvilTwinConfig(
        hostapd=EvilTwinHostapdConfig(
            wpa_mode=WpaMode.ENTERPRISE,
            mana_wpe=True,
        )
    )
    credout = tmp_path / "enterprise.log"

    body = render_hostapd(
        config,
        interface="wlan2",
        ssid="Corp-Test",
        channel=44,
        credout=credout,
    )

    assert "wpa_key_mgmt=WPA-EAP" in body
    assert "ieee8021x=1" in body
    assert "eap_server=1" in body
    assert "mana_wpe=1" in body
    assert f"mana_credout={credout}" in body
    assert config.hostapd_binary() == "hostapd-mana"


def test_render_dnsmasq_hijacks_dns_and_serves_dhcp() -> None:
    config = EvilTwinConfig(
        portal=EvilTwinPortalConfig(
            ip="10.0.0.1",
            netmask=24,
            dhcp_start="10.0.0.10",
            dhcp_end="10.0.0.100",
            lease_time="1h",
        )
    )

    body = render_dnsmasq(config, interface="wlan2")

    assert "interface=wlan2" in body
    assert "bind-interfaces" in body
    assert "dhcp-range=10.0.0.10,10.0.0.100,255.255.255.0,1h" in body
    assert "dhcp-option=3,10.0.0.1" in body
    assert "address=/#/10.0.0.1" in body


def test_iptables_redirect_arguments() -> None:
    args = iptables_rule_args(
        "-A",
        ap_interface="wlan2",
        portal_ip="10.0.0.1",
        portal_port=80,
    )

    assert args[:6] == ["iptables", "-w", "-t", "nat", "-A", "PREROUTING"]
    assert "--to-destination" in args
    assert args[args.index("--to-destination") + 1] == "10.0.0.1:80"
    assert args[args.index("-i") + 1] == "wlan2"


def test_interface_mode_and_netmask_helpers() -> None:
    assert interface_mode("Interface wlan1\n\ttype monitor\n") == "monitor"
    assert interface_mode("type __ap") == "__ap"
    assert interface_mode("no interface here") is None
    assert netmask_from_prefix(24) == "255.255.255.0"


def test_redacted_config_hides_the_decoy_passphrase() -> None:
    config = AppConfig(
        evil_twin=EvilTwinConfig(
            hostapd=EvilTwinHostapdConfig(wpa_passphrase="decoy-passphrase")
        )
    )

    data = redacted_config_dict(config)

    assert data["evil_twin"]["hostapd"]["wpa_passphrase"] == "set"
    assert "decoy-passphrase" not in str(data)
