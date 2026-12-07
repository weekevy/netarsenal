"""Configuration loading and atomic writers.

Resolution order:
1. Explicit path arguments.
2. ``NETARESENAL_CONFIG`` / ``NETARESENAL_ENV_FILE`` / ``NETARESENAL_RULES``.
3. ``./config`` when running from a checkout, otherwise the package checkout.
4. ``./.env``.

Secrets are read from the environment (optionally hydrated from ``.env``) and
are never written into ``config.yaml``.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import yaml
from dotenv import dotenv_values, load_dotenv
from pydantic import ValidationError

from ..errors import ConfigError
from ..utils.env import env
from .models import AppConfig, DetectionRule, LLMProvider, Secrets

ENV_KEYS: tuple[str, ...] = (
    "LLM_PROVIDER",
    "OLLAMA_BASE_URL",
    "OLLAMA_MODEL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
    "DEEPSEEK_API_KEY",
    "DEEPSEEK_BASE_URL",
    "DEEPSEEK_MODEL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_MODEL",
    "CUSTOM_API_KEY",
    "CUSTOM_BASE_URL",
    "CUSTOM_MODEL",
    "TELEGRAM_BOT_TOKEN",
    "TELEGRAM_CHAT_ID",
    "DISCORD_WEBHOOK_URL",
)


def project_root() -> Path:
    """Best-effort root of the checkout containing this package."""

    override = env("HOME")
    if override:
        return Path(override).expanduser().resolve()
    candidate = Path(__file__).resolve().parents[3]
    if (candidate / "config").is_dir():
        return candidate
    return Path.cwd()


def default_config_path() -> Path:
    override = env("CONFIG")
    if override:
        return Path(override).expanduser()
    cwd_candidate = Path.cwd() / "config" / "config.yaml"
    if cwd_candidate.exists():
        return cwd_candidate
    return project_root() / "config" / "config.yaml"


def default_env_path() -> Path:
    override = env("ENV_FILE")
    if override:
        return Path(override).expanduser()
    cwd_candidate = Path.cwd() / ".env"
    if cwd_candidate.exists():
        return cwd_candidate
    return project_root() / ".env"


def default_rules_path(config_path: Path | None = None) -> Path:
    override = env("RULES")
    if override:
        return Path(override).expanduser()
    cfg = (config_path or default_config_path()).expanduser()
    return cfg.parent / "detection_rules.json"


def resolve_storage_path(value: str, *, base: Path | None = None) -> Path:
    path = Path(value).expanduser()
    if path.is_absolute():
        return path
    return (base or Path.cwd()) / path


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise ConfigError(f"configuration file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if raw is None:
        raise ConfigError(f"configuration file is empty: {path}")
    if not isinstance(raw, dict):
        raise ConfigError(f"top-level YAML value in {path} must be a mapping")
    return raw


def _build_secrets() -> Secrets:
    provider_raw = os.getenv("LLM_PROVIDER", "ollama").strip().lower() or "ollama"
    try:
        provider = LLMProvider(provider_raw)
    except ValueError as exc:
        raise ConfigError(
            f"invalid LLM_PROVIDER={provider_raw!r}; expected one of: "
            f"{', '.join(p.value for p in LLMProvider)}"
        ) from exc

    return Secrets(
        llm_provider=provider,
        ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").strip(),
        ollama_model=os.getenv("OLLAMA_MODEL", "mistral").strip(),
        openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
        openai_base_url=os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").strip(),
        openai_model=os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip(),
        deepseek_api_key=os.getenv("DEEPSEEK_API_KEY", "").strip(),
        deepseek_base_url=os.getenv("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1").strip(),
        deepseek_model=os.getenv("DEEPSEEK_MODEL", "deepseek-chat").strip(),
        anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", "").strip(),
        anthropic_base_url=os.getenv("ANTHROPIC_BASE_URL", "https://api.anthropic.com/v1").strip(),
        anthropic_model=os.getenv("ANTHROPIC_MODEL", "claude-3-5-sonnet-latest").strip(),
        custom_api_key=os.getenv("CUSTOM_API_KEY", "").strip(),
        custom_base_url=os.getenv("CUSTOM_BASE_URL", "http://localhost:8000/v1").strip(),
        custom_model=os.getenv("CUSTOM_MODEL", "local-model").strip(),
        telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
        telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", "").strip(),
        discord_webhook_url=os.getenv("DISCORD_WEBHOOK_URL", "").strip(),
    )


def _format_validation_error(path: Path, exc: ValidationError) -> str:
    details: list[str] = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error.get("loc", ())) or "<root>"
        message = error.get("msg", "invalid value")
        details.append(f"  - {location}: {message}")
    return f"invalid configuration in {path}:\n" + "\n".join(details)


def load_config(
    config_path: str | Path | None = None,
    env_path: str | Path | None = None,
    *,
    load_env: bool = True,
) -> AppConfig:
    """Load, merge, and validate runtime configuration.

    Raises:
        ConfigError: when the file is missing, malformed, or fails validation.
    """

    cfg_path = Path(config_path).expanduser() if config_path else default_config_path()
    raw = _read_yaml(cfg_path)

    if load_env:
        env_file = Path(env_path).expanduser() if env_path else default_env_path()
        # override=False keeps real environment variables authoritative.
        load_dotenv(dotenv_path=env_file, override=False)

    # Never trust secrets embedded in YAML; environment always wins.
    raw["secrets"] = _build_secrets().model_dump()

    try:
        return AppConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(_format_validation_error(cfg_path, exc)) from exc


def load_rules(rules_path: str | Path | None = None, *, config_path: str | Path | None = None) -> list[DetectionRule]:
    """Load and validate detection rules from JSON."""

    path = Path(rules_path).expanduser() if rules_path else default_rules_path(
        Path(config_path).expanduser() if config_path else None
    )
    if not path.exists():
        raise ConfigError(f"detection rules file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {path}: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc

    if isinstance(raw, dict):
        raw = raw.get("rules")
    if not isinstance(raw, list):
        raise ConfigError(f"{path} must contain a JSON array of rules (or an object with a 'rules' array)")
    if not raw:
        raise ConfigError(f"{path} contains no detection rules")

    rules: list[DetectionRule] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        try:
            rule = DetectionRule.model_validate(item)
        except ValidationError as exc:
            location = f"{path}[{index}]"
            raise ConfigError(_format_validation_error(Path(location), exc)) from exc
        if rule.name in seen:
            raise ConfigError(f"duplicate rule name {rule.name!r} in {path}")
        seen.add(rule.name)
        rules.append(rule)
    return rules


def load_all(
    config_path: str | Path | None = None,
    env_path: str | Path | None = None,
    rules_path: str | Path | None = None,
) -> tuple[AppConfig, list[DetectionRule]]:
    """Load runtime configuration and detection rules together."""

    config = load_config(config_path, env_path)
    rules = load_rules(rules_path, config_path=config_path)
    return config, rules


def is_first_run(env_path: str | Path | None = None) -> bool:
    """Return True when no usable LLM provider is configured.

    Real environment variables are authoritative, matching ``load_config``.
    The ``.env`` file is consulted for values that are not already set.
    """

    path = Path(env_path).expanduser() if env_path else default_env_path()
    values: dict[str, str | None] = {}
    if path.exists():
        try:
            values = dict(dotenv_values(path))
        except (OSError, ValueError):
            values = {}

    def value(name: str, default: str = "") -> str:
        return os.getenv(name, "").strip() or (values.get(name) or "").strip() or default

    provider = value("LLM_PROVIDER").lower()
    if not provider:
        return True

    if provider == LLMProvider.OLLAMA.value:
        return False
    if provider == LLMProvider.OPENAI.value:
        return not value("OPENAI_API_KEY")
    if provider == LLMProvider.DEEPSEEK.value:
        return not value("DEEPSEEK_API_KEY")
    if provider == LLMProvider.ANTHROPIC.value:
        return not value("ANTHROPIC_API_KEY")
    if provider == LLMProvider.CUSTOM.value:
        return not value("CUSTOM_BASE_URL") or not value("CUSTOM_MODEL")
    return True


def config_to_dict(config: AppConfig) -> dict[str, Any]:
    """Serialize runtime config for YAML, excluding secrets."""

    return config.model_dump(mode="json", exclude={"secrets"})


def _secret_status(value: str) -> str:
    return "set" if value.strip() else "missing"


def redacted_config_dict(config: AppConfig) -> dict[str, Any]:
    """Serialize the effective configuration for display.

    Non-secret values are shown as-is. Secret values are replaced with
    ``set``/``missing`` so the output is safe to paste into a bug report.
    """

    data = config_to_dict(config)
    evil_twin = data.get("evil_twin")
    if isinstance(evil_twin, dict):
        hostapd = evil_twin.get("hostapd")
        if isinstance(hostapd, dict) and hostapd.get("wpa_passphrase"):
            hostapd["wpa_passphrase"] = "set"
    secrets = config.secrets
    data["secrets"] = {
        "llm_provider": secrets.llm_provider.value,
        "ollama_base_url": secrets.ollama_base_url,
        "ollama_model": secrets.ollama_model,
        "openai_base_url": secrets.openai_base_url,
        "openai_model": secrets.openai_model,
        "openai_api_key": _secret_status(secrets.openai_api_key),
        "deepseek_base_url": secrets.deepseek_base_url,
        "deepseek_model": secrets.deepseek_model,
        "deepseek_api_key": _secret_status(secrets.deepseek_api_key),
        "anthropic_base_url": secrets.anthropic_base_url,
        "anthropic_model": secrets.anthropic_model,
        "anthropic_api_key": _secret_status(secrets.anthropic_api_key),
        "custom_base_url": secrets.custom_base_url,
        "custom_model": secrets.custom_model,
        "custom_api_key": _secret_status(secrets.custom_api_key),
        "telegram_bot_token": _secret_status(secrets.telegram_bot_token),
        "telegram_chat_id": _secret_status(secrets.telegram_chat_id),
        "discord_webhook_url": _secret_status(secrets.discord_webhook_url),
    }
    return data


def _env_value(value: str) -> str:
    if value == "":
        return ""
    # Keep common token/URL characters readable; quote anything ambiguous.
    if re.fullmatch(r"[A-Za-z0-9_./:@+\-]+", value):
        return value
    return json.dumps(value)


def _atomic_write(path: Path, content: str, *, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.chmod(mode)
    os.replace(tmp, path)


def write_env(path: str | Path, secrets: Secrets) -> Path:
    """Write the .env file atomically with 0600 permissions."""

    target = Path(path).expanduser()
    mapping = {
        "LLM_PROVIDER": secrets.llm_provider.value,
        "OLLAMA_BASE_URL": secrets.ollama_base_url,
        "OLLAMA_MODEL": secrets.ollama_model,
        "OPENAI_API_KEY": secrets.openai_api_key,
        "OPENAI_BASE_URL": secrets.openai_base_url,
        "OPENAI_MODEL": secrets.openai_model,
        "DEEPSEEK_API_KEY": secrets.deepseek_api_key,
        "DEEPSEEK_BASE_URL": secrets.deepseek_base_url,
        "DEEPSEEK_MODEL": secrets.deepseek_model,
        "ANTHROPIC_API_KEY": secrets.anthropic_api_key,
        "ANTHROPIC_BASE_URL": secrets.anthropic_base_url,
        "ANTHROPIC_MODEL": secrets.anthropic_model,
        "CUSTOM_API_KEY": secrets.custom_api_key,
        "CUSTOM_BASE_URL": secrets.custom_base_url,
        "CUSTOM_MODEL": secrets.custom_model,
        "TELEGRAM_BOT_TOKEN": secrets.telegram_bot_token,
        "TELEGRAM_CHAT_ID": secrets.telegram_chat_id,
        "DISCORD_WEBHOOK_URL": secrets.discord_webhook_url,
    }
    lines = [
        "# netaresenal secrets - do not commit this file.",
        "# Generated by `netaresenal setup` / `netaresenal config`; edit with care.",
    ]
    for key in ENV_KEYS:
        lines.append(f"{key}={_env_value(mapping[key])}")
    _atomic_write(target, "\n".join(lines) + "\n", mode=0o600)
    return target


def write_config(path: str | Path, config: AppConfig) -> Path:
    """Write runtime YAML atomically, never including secrets."""

    target = Path(path).expanduser()
    body = yaml.safe_dump(config_to_dict(config), sort_keys=False, allow_unicode=True)
    _atomic_write(target, "# netaresenal runtime configuration.\n" + body, mode=0o644)
    return target
