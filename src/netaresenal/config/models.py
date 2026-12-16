"""Pydantic models for configuration and shared domain enums.

All configuration crosses a validation boundary here.  Secrets are kept in a
separate model so they can be excluded from serialization and logs.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

KNOWN_DETECTORS: tuple[str, ...] = (
    "port_scan",
    "dns_tunnel",
    "arp_spoof",
    "traffic_spike",
    "wifi_deauth",
    "router_admin",
    "beaconing",
)
KNOWN_CHANNELS: tuple[str, ...] = ("telegram", "discord", "desktop")


class Severity(StrEnum):
    """Operational severity, ordered from least to most urgent."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 10,
    Severity.MEDIUM: 20,
    Severity.HIGH: 30,
    Severity.CRITICAL: 40,
}


def severity_rank(value: Severity | str) -> int:
    """Return the numeric rank of a severity, raising ValueError if invalid."""

    severity = value if isinstance(value, Severity) else Severity(str(value).lower())
    return _SEVERITY_RANK[severity]


def severity_at_least(value: Severity | str, threshold: Severity | str) -> bool:
    """Return True when ``value`` is at least as severe as ``threshold``."""

    return severity_rank(value) >= severity_rank(threshold)


def max_severity(*values: Severity | str) -> Severity:
    """Return the most severe value, defaulting to LOW for an empty input."""

    if not values:
        return Severity.LOW
    return max((v if isinstance(v, Severity) else Severity(str(v).lower()) for v in values), key=severity_rank)


class LLMProvider(StrEnum):
    OLLAMA = "ollama"
    OPENAI = "openai"
    DEEPSEEK = "deepseek"
    ANTHROPIC = "anthropic"
    CUSTOM = "custom"


class UITheme(StrEnum):
    """Built-in terminal color themes."""

    DEFAULT = "default"
    DARK = "dark"
    LIGHT = "light"
    MONO = "mono"
    CYBER = "cyber"


class EvilTwinStrategy(StrEnum):
    """Capture strategy for an Evil Twin session."""

    PMKID_FIRST = "pmkid_first"
    EVIL_TWIN_ONLY = "evil_twin_only"
    BOTH = "both"


class AgentProfile(StrEnum):
    """Agent operating profile."""

    DEFENSIVE = "defensive"
    ENGAGEMENT = "engagement"


class Autonomy(StrEnum):
    """How far the agent may act without operator approval."""

    SUGGEST = "suggest"
    APPROVE = "approve"
    AUTO_SCOPE = "auto_scope"


class WpaMode(StrEnum):
    """Rogue AP security mode."""

    PERSONAL = "personal"
    ENTERPRISE = "enterprise"


class CaptureConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    interface: str = Field(default="eth0", min_length=1)
    bpf_filter: str = "ip or arp"
    window_seconds: float = Field(default=10.0, gt=0, le=3600)
    buffer_size: int = Field(default=5000, ge=1, le=1_000_000)


class DetectionThresholds(BaseModel):
    """Thresholds shared by detectors.

    ``extra="allow"`` lets operators add parameters for custom detectors
    without changing this schema.
    """

    model_config = ConfigDict(extra="allow")

    port_scan_unique_ports: int = Field(default=20, ge=1)
    port_scan_window_seconds: float = Field(default=5.0, gt=0)
    dns_tunnel_entropy_threshold: float = Field(default=4.0, ge=0, le=8)
    dns_tunnel_min_queries: int = Field(default=10, ge=1)
    dns_tunnel_min_label_length: int = Field(default=20, ge=1)
    arp_spoof_window_seconds: float = Field(default=10.0, gt=0)
    arp_spoof_max_tracked_ips: int = Field(default=10_000, ge=1)
    traffic_spike_bytes_per_sec: float = Field(default=10_000_000, gt=0)
    traffic_spike_multiplier: float = Field(default=2.0, ge=1)
    traffic_spike_min_bytes: int = Field(default=100_000, ge=1)
    traffic_spike_baseline_windows: int = Field(default=5, ge=1, le=100)
    wifi_deauth_min_frames: int = Field(default=5, ge=1)
    wifi_deauth_window_seconds: float = Field(default=10.0, gt=0)
    router_admin_ip: str = ""
    router_admin_ports: str = "22,23,80,443,8000,8008,8080,8443,8888,5000,10443"
    router_admin_min_attempts: int = Field(default=1, ge=1)
    beaconing_min_beacons: int = Field(default=6, ge=3)
    beaconing_max_interval_seconds: float = Field(default=120.0, gt=0)
    beaconing_max_jitter: float = Field(default=0.35, ge=0)
    beaconing_max_tracked_flows: int = Field(default=2000, ge=1)
    beaconing_max_samples: int = Field(default=200, ge=6)


class DetectionConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: list[str] = Field(default_factory=lambda: list(KNOWN_DETECTORS))
    cooldown_seconds: float = Field(default=60.0, ge=0, le=86_400)
    thresholds: DetectionThresholds = Field(default_factory=DetectionThresholds)

    @field_validator("enabled")
    @classmethod
    def _validate_enabled(cls, values: list[str]) -> list[str]:
        unknown = sorted(set(values) - set(KNOWN_DETECTORS))
        if unknown:
            raise ValueError(
                f"unknown detector(s) in detection.enabled: {', '.join(unknown)}; "
                f"known detectors: {', '.join(KNOWN_DETECTORS)}"
            )
        # Preserve order while removing duplicates.
        return list(dict.fromkeys(values))


class LLMConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    min_severity_to_analyze: Severity = Severity.LOW
    timeout_seconds: float = Field(default=30.0, gt=0, le=600)


class AlertsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: list[str] = Field(default_factory=lambda: ["telegram", "discord"])
    min_severity: Severity = Severity.MEDIUM

    @field_validator("enabled")
    @classmethod
    def _validate_enabled(cls, values: list[str]) -> list[str]:
        unknown = sorted(set(values) - set(KNOWN_CHANNELS))
        if unknown:
            raise ValueError(
                f"unknown alert channel(s) in alerts.enabled: {', '.join(unknown)}; "
                f"known channels: {', '.join(KNOWN_CHANNELS)}"
            )
        return list(dict.fromkeys(values))


class StorageConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    db_path: str = "data/netaresenal.db"
    jsonl_path: str = "data/events.jsonl"


class UIConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    theme: UITheme = UITheme.DEFAULT


class AgentConfig(BaseModel):
    """Runtime settings for the interactive security agent.

    The agent is disabled by default. Active tools always require approval;
    ``tool_allowlist`` can only restrict the tools a profile offers, never add
    new ones.
    """

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    profile: AgentProfile = AgentProfile.DEFENSIVE
    autonomy: Autonomy = Autonomy.APPROVE
    auto_start: bool = False
    incident_window_seconds: float = Field(default=120.0, gt=0, le=86_400)
    incident_quiet_seconds: float = Field(default=30.0, ge=0, le=3600)
    max_steps: int = Field(default=12, ge=1, le=100)
    max_session_seconds: float = Field(default=300.0, gt=0, le=86_400)
    max_context_messages: int = Field(default=24, ge=2, le=500)
    dry_run_active: bool = True
    audit_path: str = "data/agent_audit.jsonl"
    scope_file: str = "config/engagement.yaml"
    model_timeout_seconds: float = Field(default=60.0, gt=0, le=600)
    tool_allowlist: list[str] = Field(default_factory=list)


class EvilTwinTarget(BaseModel):
    """Access point selected as the Evil Twin target."""

    model_config = ConfigDict(extra="forbid")

    bssid: str = ""
    ssid: str = ""
    channel: int = Field(default=0, ge=0, le=196)


class EvilTwinAllowlist(BaseModel):
    """Optional identifiers the operator has explicitly authorized."""

    model_config = ConfigDict(extra="forbid")

    bssids: list[str] = Field(default_factory=list)
    ssids: list[str] = Field(default_factory=list)


class EvilTwinPortalConfig(BaseModel):
    """Captive portal and DHCP settings."""

    model_config = ConfigDict(extra="forbid")

    ip: str = "10.0.0.1"
    netmask: int = Field(default=24, ge=8, le=30)
    port: int = Field(default=80, ge=1, le=65535)
    dhcp_start: str = "10.0.0.10"
    dhcp_end: str = "10.0.0.100"
    lease_time: str = "1h"
    server_name: str = "Free Wi-Fi"


class EvilTwinHostapdConfig(BaseModel):
    """hostapd / hostapd-mana settings."""

    model_config = ConfigDict(extra="forbid")

    binary: str = "hostapd"
    wpa_mode: WpaMode = WpaMode.PERSONAL
    ssid: str = "Free Wi-Fi"
    channel: int = Field(default=6, ge=1, le=196)
    hw_mode: str = "g"
    country_code: str = "US"
    wpa_passphrase: str = "netaresenal-decoy"
    mana_wpe: bool = True
    mana_credout: str = ""


class EvilTwinDeauthConfig(BaseModel):
    """aireplay-ng deauthentication loop settings."""

    model_config = ConfigDict(extra="forbid")

    count: int = Field(default=0, ge=0)
    interval_seconds: float = Field(default=5.0, gt=0, le=3600)
    target_client: str = ""


class EvilTwinTimeouts(BaseModel):
    """Hard deadlines for each event-driven wait."""

    model_config = ConfigDict(extra="forbid")

    ap_up_seconds: float = Field(default=20.0, gt=0, le=600)
    client_assoc_seconds: float = Field(default=120.0, gt=0, le=3600)
    portal_active_seconds: float = Field(default=30.0, gt=0, le=600)
    credential_seconds: float = Field(default=300.0, gt=0, le=3600)


class EvilTwinHcxdumptoolConfig(BaseModel):
    """Optional PMKID capture settings."""

    model_config = ConfigDict(extra="forbid")

    binary: str = "hcxdumptool"
    convert_binary: str = "hcxpcapngtool"
    args: list[str] = Field(default_factory=list)
    timeout_seconds: float = Field(default=60.0, gt=0, le=3600)


class EvilTwinConfig(BaseModel):
    """Configuration for the Evil Twin orchestration module.

    The orchestrator starts with whatever adapters and target it is given,
    auto-detecting missing adapters and falling back to the configured hostapd
    SSID/channel when no target is set. Only test networks you own or are
    explicitly authorized to assess.
    """

    model_config = ConfigDict(extra="forbid")

    # Kept for backward compatibility with existing config files; it is no
    # longer enforced.
    authorized: bool = False
    monitor_interface: str = ""
    ap_interface: str = ""
    target: EvilTwinTarget = Field(default_factory=EvilTwinTarget)
    allowlist: EvilTwinAllowlist = Field(default_factory=EvilTwinAllowlist)
    strategy: EvilTwinStrategy = EvilTwinStrategy.BOTH
    portal: EvilTwinPortalConfig = Field(default_factory=EvilTwinPortalConfig)
    hostapd: EvilTwinHostapdConfig = Field(default_factory=EvilTwinHostapdConfig)
    deauth: EvilTwinDeauthConfig = Field(default_factory=EvilTwinDeauthConfig)
    timeouts: EvilTwinTimeouts = Field(default_factory=EvilTwinTimeouts)
    hcxdumptool: EvilTwinHcxdumptoolConfig = Field(default_factory=EvilTwinHcxdumptoolConfig)
    ip_binary: str = "ip"
    iw_binary: str = "iw"
    dnsmasq_binary: str = "dnsmasq"
    aireplay_binary: str = "aireplay-ng"
    iptables_binary: str = "iptables"
    log_credentials: bool = False
    stop_after_capture: bool = True
    open_xterm: bool = True
    output_dir: str = "captures/evil_twin"
    result_path: str = "data/evil_twin.jsonl"

    def hostapd_binary(self) -> str:
        """Return the hostapd binary for the selected security mode."""

        if self.hostapd.wpa_mode is WpaMode.ENTERPRISE and self.hostapd.binary in {
            "",
            "hostapd",
        }:
            return "hostapd-mana"
        return self.hostapd.binary or "hostapd"


class Secrets(BaseModel):
    """Values sourced exclusively from environment variables / .env."""

    model_config = ConfigDict(extra="ignore")

    llm_provider: LLMProvider = LLMProvider.OLLAMA
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "mistral"
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4o-mini"
    deepseek_api_key: str = ""
    deepseek_base_url: str = "https://api.deepseek.com/v1"
    deepseek_model: str = "deepseek-chat"
    anthropic_api_key: str = ""
    anthropic_base_url: str = "https://api.anthropic.com/v1"
    anthropic_model: str = "claude-3-5-sonnet-latest"
    custom_api_key: str = ""
    custom_base_url: str = "http://localhost:8000/v1"
    custom_model: str = "local-model"
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    discord_webhook_url: str = ""

    def provider_settings(self) -> tuple[str, str, str]:
        """Return ``(api_key, base_url, model)`` for the selected provider."""

        if self.llm_provider is LLMProvider.OLLAMA:
            return "", self.ollama_base_url, self.ollama_model
        if self.llm_provider is LLMProvider.OPENAI:
            return self.openai_api_key, self.openai_base_url, self.openai_model
        if self.llm_provider is LLMProvider.DEEPSEEK:
            return self.deepseek_api_key, self.deepseek_base_url, self.deepseek_model
        if self.llm_provider is LLMProvider.ANTHROPIC:
            return self.anthropic_api_key, self.anthropic_base_url, self.anthropic_model
        return self.custom_api_key, self.custom_base_url, self.custom_model

    def with_provider_settings(
        self,
        provider: LLMProvider,
        *,
        api_key: str,
        base_url: str,
        model: str,
    ) -> Secrets:
        """Return a copy with the selected provider's connection updated."""

        fields: dict[str, str] = {}
        if provider is LLMProvider.OLLAMA:
            fields = {"ollama_base_url": base_url, "ollama_model": model}
        elif provider is LLMProvider.OPENAI:
            fields = {
                "openai_api_key": api_key,
                "openai_base_url": base_url,
                "openai_model": model,
            }
        elif provider is LLMProvider.DEEPSEEK:
            fields = {
                "deepseek_api_key": api_key,
                "deepseek_base_url": base_url,
                "deepseek_model": model,
            }
        elif provider is LLMProvider.ANTHROPIC:
            fields = {
                "anthropic_api_key": api_key,
                "anthropic_base_url": base_url,
                "anthropic_model": model,
            }
        else:
            fields = {
                "custom_api_key": api_key,
                "custom_base_url": base_url,
                "custom_model": model,
            }
        return Secrets.model_validate(
            {**self.model_dump(mode="json"), "llm_provider": provider.value, **fields}
        )

    def missing_for_run(self, *, llm_enabled: bool, alert_channels: list[str] | tuple[str, ...]) -> list[str]:
        """Return the names of required but empty settings."""

        missing: list[str] = []
        if llm_enabled:
            key, base_url, model = self.provider_settings()
            prefix = {
                LLMProvider.OLLAMA: "OLLAMA",
                LLMProvider.OPENAI: "OPENAI",
                LLMProvider.DEEPSEEK: "DEEPSEEK",
                LLMProvider.ANTHROPIC: "ANTHROPIC",
                LLMProvider.CUSTOM: "CUSTOM",
            }[self.llm_provider]
            if (
                self.llm_provider
                in {LLMProvider.OPENAI, LLMProvider.DEEPSEEK, LLMProvider.ANTHROPIC}
                and not key.strip()
            ):
                missing.append(f"{prefix}_API_KEY")
            if not base_url.strip():
                missing.append(f"{prefix}_BASE_URL")
            if not model.strip():
                missing.append(f"{prefix}_MODEL")

        channels = set(alert_channels)
        if "telegram" in channels:
            if not self.telegram_bot_token.strip():
                missing.append("TELEGRAM_BOT_TOKEN")
            if not self.telegram_chat_id.strip():
                missing.append("TELEGRAM_CHAT_ID")
        if "discord" in channels and not self.discord_webhook_url.strip():
            missing.append("DISCORD_WEBHOOK_URL")
        return missing


class DetectionRule(BaseModel):
    """One entry from config/detection_rules.json."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    detector: str = Field(min_length=1)
    params: dict[str, Any] = Field(default_factory=dict)
    severity: Severity
    enabled: bool = True

    @field_validator("detector")
    @classmethod
    def _validate_detector(cls, value: str) -> str:
        if value not in KNOWN_DETECTORS:
            raise ValueError(
                f"unknown detector {value!r}; known detectors: {', '.join(KNOWN_DETECTORS)}"
            )
        return value


class AppConfig(BaseModel):
    """Fully validated runtime configuration."""

    model_config = ConfigDict(extra="forbid")

    capture: CaptureConfig = Field(default_factory=CaptureConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    alerts: AlertsConfig = Field(default_factory=AlertsConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    ui: UIConfig = Field(default_factory=UIConfig)
    evil_twin: EvilTwinConfig = Field(default_factory=EvilTwinConfig)
    agent: AgentConfig = Field(default_factory=AgentConfig)
    secrets: Secrets = Field(default_factory=Secrets, exclude=True)

    def missing_required_settings(self) -> list[str]:
        return self.secrets.missing_for_run(
            llm_enabled=self.llm.enabled,
            alert_channels=self.alerts.enabled,
        )


Category = Literal["port_scan", "dns_tunnel", "arp_spoof", "traffic_spike", "other"]
