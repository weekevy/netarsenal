"""Engagement scope loading and target matching for the engagement profile.

The scope is the hard boundary for active testing. It is validated here and
enforced by :mod:`netaresenal.agent.policy`; the model never gets to widen it.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from ..errors import ScopeError

_BSSID_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")


def _normalize_bssid(value: str) -> str:
    text = value.strip().replace("-", ":").upper()
    if not _BSSID_RE.match(text):
        raise ValueError(f"invalid BSSID: {value!r}")
    return text


def _ip_in_network(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    cidr: str,
) -> bool:
    network = ipaddress.ip_network(cidr)
    if isinstance(address, ipaddress.IPv4Address) and isinstance(
        network, ipaddress.IPv4Network
    ):
        return address in network
    if isinstance(address, ipaddress.IPv6Address) and isinstance(
        network, ipaddress.IPv6Network
    ):
        return address in network
    return False


class ScopeTargets(BaseModel):
    """Networks, access points, and SSIDs the engagement may touch."""

    model_config = ConfigDict(extra="forbid")

    cidrs: list[str] = Field(default_factory=list)
    bssids: list[str] = Field(default_factory=list)
    ssids: list[str] = Field(default_factory=list)

    @field_validator("cidrs")
    @classmethod
    def _validate_cidrs(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        for value in values:
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise ValueError(f"invalid CIDR {value!r}") from exc
            normalized.append(str(network))
        return normalized

    @field_validator("bssids")
    @classmethod
    def _validate_bssids(cls, values: list[str]) -> list[str]:
        return [_normalize_bssid(value) for value in values]

    @field_validator("ssids")
    @classmethod
    def _validate_ssids(cls, values: list[str]) -> list[str]:
        for value in values:
            if not value.strip():
                raise ValueError("SSIDs must not be empty")
            if len(value.encode("utf-8")) > 32:
                raise ValueError(f"SSID {value!r} exceeds the 32-byte 802.11 limit")
        return values

    @model_validator(mode="after")
    def _require_one_target(self) -> Self:
        if not (self.cidrs or self.bssids or self.ssids):
            raise ValueError("engagement scope needs at least one CIDR, BSSID, or SSID")
        return self


class ScopeLimits(BaseModel):
    """Hard bounds the policy engine clamps proposals against."""

    model_config = ConfigDict(extra="forbid")

    max_session_seconds: float = Field(default=600.0, gt=0, le=86_400)
    max_deauth_frames: int = Field(default=20, ge=0, le=10_000)
    max_crack_seconds: float = Field(default=900.0, gt=0, le=86_400)
    max_concurrent_sessions: int = Field(default=1, ge=1, le=10)
    max_targets_per_run: int = Field(default=1, ge=1, le=100)


class EngagementScope(BaseModel):
    """A validated, time-bounded authorization for active testing."""

    model_config = ConfigDict(extra="forbid")

    engagement: str = Field(min_length=1, max_length=200)
    authorized_by: str = Field(min_length=1, max_length=200)
    expires: datetime
    targets: ScopeTargets
    allowed_attacks: list[str] = Field(min_length=1)
    limits: ScopeLimits = Field(default_factory=ScopeLimits)

    @field_validator("expires")
    @classmethod
    def _require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("engagement expiry must include a timezone")
        return value.astimezone(UTC)

    @field_validator("allowed_attacks")
    @classmethod
    def _validate_attacks(cls, values: list[str]) -> list[str]:
        cleaned = [value.strip() for value in values]
        if any(not value for value in cleaned):
            raise ValueError("allowed_attacks entries must not be empty")
        if len(set(cleaned)) != len(cleaned):
            raise ValueError("allowed_attacks contains duplicate entries")
        return cleaned

    def is_active(self, now: datetime | None = None) -> bool:
        moment = now or datetime.now(UTC)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return moment < self.expires

    def allows(self, tool: str) -> bool:
        return tool in self.allowed_attacks

    def contains_ip(self, value: str) -> bool:
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError:
            return False
        return any(_ip_in_network(address, cidr) for cidr in self.targets.cidrs)

    def contains_bssid(self, value: str) -> bool:
        try:
            bssid = _normalize_bssid(value)
        except ValueError:
            return False
        return bssid in self.targets.bssids

    def contains_ssid(self, value: str) -> bool:
        return value in self.targets.ssids

    def contains_target(self, value: str) -> bool:
        """Match a BSSID, IP, or SSID against the engagement targets."""

        text = value.strip()
        if not text:
            return False
        if _BSSID_RE.match(text.replace("-", ":")):
            return self.contains_bssid(text)
        try:
            ipaddress.ip_address(text)
        except ValueError:
            return self.contains_ssid(text)
        return self.contains_ip(text)

    def clamp_session_seconds(self, value: float) -> float:
        return max(0.0, min(float(value), self.limits.max_session_seconds))

    def clamp_deauth_frames(self, value: int) -> int:
        return max(0, min(int(value), self.limits.max_deauth_frames))

    def clamp_crack_seconds(self, value: float) -> float:
        return max(0.0, min(float(value), self.limits.max_crack_seconds))


def _format_scope_error(path: Path, exc: ValidationError) -> str:
    details: list[str] = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error.get("loc", ())) or "<root>"
        details.append(f"  - {location}: {error.get('msg', 'invalid value')}")
    return f"invalid engagement scope in {path}:\n" + "\n".join(details)


def load_scope(path: str | Path, *, now: datetime | None = None) -> EngagementScope:
    """Load and validate an engagement scope, rejecting expired engagements."""

    scope_path = Path(path).expanduser()
    if not scope_path.exists():
        raise ScopeError(f"engagement scope not found: {scope_path}")
    try:
        raw: Any = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ScopeError(f"invalid YAML in {scope_path}: {exc}") from exc
    except OSError as exc:
        raise ScopeError(f"cannot read {scope_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ScopeError(f"engagement scope in {scope_path} must be a mapping")

    try:
        scope = EngagementScope.model_validate(raw)
    except ValidationError as exc:
        raise ScopeError(_format_scope_error(scope_path, exc)) from exc

    if not scope.is_active(now):
        raise ScopeError(
            f"engagement {scope.engagement!r} expired at {scope.expires.isoformat()}"
        )
    return scope


__all__ = [
    "EngagementScope",
    "ScopeLimits",
    "ScopeTargets",
    "load_scope",
]
