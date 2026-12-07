"""Shell session state: configuration mutation and run-state tracking.

The configuration mutation helpers are pure functions so they can be tested
without an interactive terminal. ``ShellContext`` binds them to a loaded
configuration and the on-disk paths.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from ..config.loader import load_config, write_config, write_env
from ..config.models import (
    KNOWN_CHANNELS,
    KNOWN_DETECTORS,
    AppConfig,
    DetectionThresholds,
    LLMProvider,
)
from ..errors import ConfigError

# Dotted key -> (section, field). Thresholds use the special
# ``detection.thresholds.<name>`` namespace.
_KEY_MAP: dict[str, tuple[str, str]] = {
    "capture.interface": ("capture", "interface"),
    "capture.bpf": ("capture", "bpf_filter"),
    "capture.window": ("capture", "window_seconds"),
    "capture.buffer": ("capture", "buffer_size"),
    "detection.cooldown": ("detection", "cooldown_seconds"),
    "llm.enabled": ("llm", "enabled"),
    "llm.min_severity": ("llm", "min_severity_to_analyze"),
    "llm.timeout": ("llm", "timeout_seconds"),
    "alerts.min_severity": ("alerts", "min_severity"),
    "storage.db": ("storage", "db_path"),
    "storage.jsonl": ("storage", "jsonl_path"),
    "ui.theme": ("ui", "theme"),
    "evil_twin.authorized": ("evil_twin", "authorized"),
    "evil_twin.monitor_interface": ("evil_twin", "monitor_interface"),
    "evil_twin.ap_interface": ("evil_twin", "ap_interface"),
    "evil_twin.strategy": ("evil_twin", "strategy"),
    "evil_twin.log_credentials": ("evil_twin", "log_credentials"),
    "evil_twin.open_xterm": ("evil_twin", "open_xterm"),
    "evil_twin.result_path": ("evil_twin", "result_path"),
    "evil_twin.output_dir": ("evil_twin", "output_dir"),
}

THRESHOLD_PREFIX = "detection.thresholds."
_SECRET_KEYS = {"llm.api_key"}


def _display_value(key: str, value: Any) -> Any:
    """Mask secrets so they never land in terminal scrollback or history."""

    if key.strip().lower() in _SECRET_KEYS:
        return "set" if str(value or "").strip() else "missing"
    return value


def known_keys() -> list[str]:
    """Return every supported ``set`` key, thresholds expanded."""

    keys = list(_KEY_MAP)
    keys.extend(
        [
            "llm.provider",
            "llm.model",
            "llm.base_url",
            "llm.api_key",
            "alerts.channels",
        ]
    )
    keys.extend(THRESHOLD_PREFIX + name for name in DetectionThresholds.model_fields)
    return keys


def _coerce(value: str, example: Any) -> Any:
    """Coerce a string to match the type of ``example``."""

    if isinstance(example, bool):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes", "on", "y"}:
            return True
        if lowered in {"false", "0", "no", "off", "n"}:
            return False
        raise ValueError(f"expected a boolean, got {value!r}")
    if isinstance(example, int):
        return int(value)
    if isinstance(example, float):
        return float(value)
    if isinstance(example, Enum):
        try:
            return type(example)(value.strip().lower())
        except ValueError as exc:
            choices = ", ".join(str(item.value) for item in type(example))
            raise ValueError(f"expected one of: {choices}") from exc
    return value


def _section_value(config: AppConfig, section: str, field: str) -> Any:
    return getattr(getattr(config, section), field)


def apply_set(config: AppConfig, key: str, raw: str) -> AppConfig:
    """Return a new ``AppConfig`` with ``key`` set to ``raw``.

    Raises ``ValueError`` for unknown keys or invalid values, so the caller can
    report a clean error to the user.
    """

    key = key.strip().lower()
    data = config.model_dump(mode="json", exclude={"secrets"})

    if key.startswith(THRESHOLD_PREFIX):
        field = key[len(THRESHOLD_PREFIX) :]
        if field not in DetectionThresholds.model_fields:
            raise ValueError(f"unknown threshold {field!r}")
        current = getattr(config.detection.thresholds, field)
        data["detection"]["thresholds"][field] = _coerce(raw, current)
        return AppConfig.model_validate({**data, "secrets": _secrets_dict(config)})

    if key in _KEY_MAP:
        section, field = _KEY_MAP[key]
        current = _section_value(config, section, field)
        data[section][field] = _coerce(raw, current)
        return AppConfig.model_validate({**data, "secrets": _secrets_dict(config)})

    if key in {"llm.provider", "llm.model", "llm.base_url", "llm.api_key"}:
        return _apply_secret(config, key, raw)

    if key == "alerts.channels":
        channels = [part.strip() for part in raw.split(",") if part.strip()]
        unknown = sorted(set(channels) - set(KNOWN_CHANNELS))
        if unknown:
            raise ValueError(f"unknown channel(s): {', '.join(unknown)}")
        data["alerts"]["enabled"] = list(dict.fromkeys(channels))
        return AppConfig.model_validate({**data, "secrets": _secrets_dict(config)})

    raise ValueError(
        f"unknown setting {key!r}; try `show` to list sections or `help set`"
    )


def _secrets_dict(config: AppConfig) -> dict[str, Any]:
    return config.secrets.model_dump(mode="json")


def _apply_secret(config: AppConfig, key: str, raw: str) -> AppConfig:
    secrets = config.secrets
    provider = secrets.llm_provider

    if key == "llm.provider":
        try:
            provider = LLMProvider(raw.strip().lower())
        except ValueError as exc:
            raise ValueError(
                f"unknown provider {raw!r}; choose from: "
                f"{', '.join(p.value for p in LLMProvider)}"
            ) from exc
        return AppConfig.model_validate(
            {
                **config.model_dump(mode="json", exclude={"secrets"}),
                "secrets": secrets.model_copy(
                    update={"llm_provider": provider}
                ).model_dump(mode="json"),
            }
        )

    api_key, base_url, model = secrets.provider_settings()

    if key == "llm.base_url":
        base_url = raw.strip()
    elif key == "llm.model":
        model = raw.strip()
    elif key == "llm.api_key":
        api_key = raw.strip()

    new_secrets = secrets.with_provider_settings(
        provider,
        api_key=api_key,
        base_url=base_url,
        model=model,
    )
    return AppConfig.model_validate(
        {
            **config.model_dump(mode="json", exclude={"secrets"}),
            "secrets": new_secrets.model_dump(mode="json"),
        }
    )


def get_value(config: AppConfig, key: str) -> Any:
    """Return the current value for a dotted key, or None when unknown."""

    key = key.strip().lower()
    if key.startswith(THRESHOLD_PREFIX):
        field = key[len(THRESHOLD_PREFIX) :]
        return getattr(config.detection.thresholds, field, None)
    if key in _KEY_MAP:
        section, field = _KEY_MAP[key]
        return _section_value(config, section, field)
    if key == "llm.provider":
        return config.secrets.llm_provider.value
    if key in {"llm.base_url", "llm.model", "llm.api_key"}:
        api_key, base_url, model = config.secrets.provider_settings()
        return {"llm.base_url": base_url, "llm.model": model, "llm.api_key": api_key}[key]
    if key == "alerts.channels":
        return config.alerts.enabled
    return None


def toggle_detector(config: AppConfig, name: str, enabled: bool) -> AppConfig:
    """Enable or disable a detector by name, validating the result."""

    if name not in KNOWN_DETECTORS:
        raise ValueError(
            f"unknown detector {name!r}; choose from: {', '.join(KNOWN_DETECTORS)}"
        )
    enabled_set = set(config.detection.enabled)
    if enabled:
        enabled_set.add(name)
    else:
        enabled_set.discard(name)
    ordered = [d for d in KNOWN_DETECTORS if d in enabled_set]
    data = config.model_dump(mode="json", exclude={"secrets"})
    data["detection"]["enabled"] = ordered
    return AppConfig.model_validate({**data, "secrets": _secrets_dict(config)})


def toggle_channel(config: AppConfig, name: str, enabled: bool) -> AppConfig:
    """Enable or disable an alert channel by name."""

    if name not in KNOWN_CHANNELS:
        raise ValueError(
            f"unknown channel {name!r}; choose from: {', '.join(KNOWN_CHANNELS)}"
        )
    enabled_set = set(config.alerts.enabled)
    if enabled:
        enabled_set.add(name)
    else:
        enabled_set.discard(name)
    data = config.model_dump(mode="json", exclude={"secrets"})
    data["alerts"]["enabled"] = [c for c in KNOWN_CHANNELS if c in enabled_set]
    return AppConfig.model_validate({**data, "secrets": _secrets_dict(config)})


class ShellContext:
    """Hold the loaded configuration, paths, and live run state."""

    def __init__(self, config_path: Path, env_path: Path) -> None:
        self.config_path = config_path
        self.env_path = env_path
        self.config: AppConfig
        self.missing_config = False
        try:
            self.config = load_config(config_path, env_path)
        except ConfigError:
            self.config = AppConfig()
            self.missing_config = True

        # Run-state (the monitor runs as a child process).
        self.state = "stopped"  # stopped | running | error
        self.process: Any = None
        self.last_counts = {"events": 0, "alerts": 0}

    # -- config ------------------------------------------------------------
    def set(self, key: str, value: str) -> tuple[bool, str]:
        try:
            self.config = apply_set(self.config, key, value)
        except (ValueError, ValidationError) as exc:
            return False, str(exc)
        return True, f"{key} = {_display_value(key, get_value(self.config, key))!r}"

    def get(self, key: str) -> Any:
        return get_value(self.config, key)

    def display(self, key: str) -> Any:
        value = get_value(self.config, key)
        if value is None:
            return None
        return _display_value(key, value)

    def set_detector(self, name: str, enabled: bool) -> tuple[bool, str]:
        try:
            self.config = toggle_detector(self.config, name, enabled)
        except ValueError as exc:
            return False, str(exc)
        state = "on" if enabled else "off"
        return True, f"module {name} turned {state}"

    def set_channel(self, name: str, enabled: bool) -> tuple[bool, str]:
        try:
            self.config = toggle_channel(self.config, name, enabled)
        except ValueError as exc:
            return False, str(exc)
        state = "on" if enabled else "off"
        return True, f"channel {name} turned {state}"

    def save(self) -> tuple[bool, str]:
        try:
            write_env(self.env_path, self.config.secrets)
            write_config(self.config_path, self.config)
        except OSError as exc:
            return False, f"could not save configuration: {exc}"
        self.missing_config = False
        return True, f"saved {self.config_path} and {self.env_path}"

    def reload(self) -> tuple[bool, str]:
        try:
            self.config = load_config(self.config_path, self.env_path)
        except ConfigError as exc:
            return False, str(exc)
        self.missing_config = False
        return True, "configuration reloaded"

    # -- validation --------------------------------------------------------
    def missing_required(self) -> list[str]:
        return self.config.missing_required_settings()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"ShellContext(state={self.state!r}, provider={self.config.secrets.llm_provider.value!r})"


__all__ = [
    "ShellContext",
    "apply_set",
    "get_value",
    "known_keys",
    "toggle_channel",
    "toggle_detector",
]
