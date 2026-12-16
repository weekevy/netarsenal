"""Engagement scope loading, validation, and target matching tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from netaresenal.agent.scope import EngagementScope, ScopeLimits, ScopeTargets, load_scope
from netaresenal.errors import ScopeError


def scope_dict(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "engagement": "Lab AP validation",
        "authorized_by": "operator",
        "expires": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
        "targets": {
            "cidrs": ["192.168.50.0/24"],
            "bssids": ["aa:bb:cc:dd:ee:ff"],
            "ssids": ["Lab-Net"],
        },
        "allowed_attacks": ["wifi_recon", "evil_twin_start"],
    }
    payload.update(overrides)
    return payload


def write_scope(tmp_path: Path, payload: dict[str, Any]) -> Path:
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    return path


def test_targets_normalize_bssid_and_cidr() -> None:
    targets = ScopeTargets.model_validate(
        {"cidrs": ["192.168.50.5/24"], "bssids": ["aa-bb-cc-dd-ee-ff"]}
    )

    assert targets.cidrs == ["192.168.50.0/24"]
    assert targets.bssids == ["AA:BB:CC:DD:EE:FF"]


@pytest.mark.parametrize("value", ["", "not-a-bssid", "AA:BB:CC:DD:EE"])
def test_targets_reject_invalid_bssid(value: str) -> None:
    with pytest.raises(ValueError):
        ScopeTargets.model_validate({"bssids": [value]})


def test_targets_require_at_least_one_entry() -> None:
    with pytest.raises(ValueError):
        ScopeTargets.model_validate({})


def test_ssid_length_is_bounded() -> None:
    with pytest.raises(ValueError):
        ScopeTargets.model_validate({"ssids": ["x" * 33]})


def test_scope_rejects_naive_expiry() -> None:
    payload = scope_dict(expires="2026-12-31T23:59:59")
    with pytest.raises(ValueError):
        EngagementScope.model_validate(payload)


def test_scope_rejects_unknown_keys() -> None:
    payload = scope_dict()
    payload["extra"] = True
    with pytest.raises(ValueError):
        EngagementScope.model_validate(payload)


def test_scope_rejects_duplicate_attacks() -> None:
    payload = scope_dict(allowed_attacks=["wifi_recon", "wifi_recon"])
    with pytest.raises(ValueError):
        EngagementScope.model_validate(payload)


def test_contains_ip_checks_cidr_membership() -> None:
    scope = EngagementScope.model_validate(scope_dict())

    assert scope.contains_ip("192.168.50.10")
    assert not scope.contains_ip("10.0.0.1")
    assert not scope.contains_ip("not-an-ip")


def test_contains_bssid_is_case_and_separator_insensitive() -> None:
    scope = EngagementScope.model_validate(scope_dict())

    assert scope.contains_bssid("AA:BB:CC:DD:EE:FF")
    assert scope.contains_bssid("aa-bb-cc-dd-ee-ff")
    assert not scope.contains_bssid("11:22:33:44:55:66")


def test_contains_target_dispatches_by_shape() -> None:
    scope = EngagementScope.model_validate(scope_dict())

    assert scope.contains_target("192.168.50.20")
    assert scope.contains_target("AA:BB:CC:DD:EE:FF")
    assert scope.contains_target("Lab-Net")
    assert not scope.contains_target("Other-Net")
    assert not scope.contains_target("   ")


def test_allows_only_listed_tools() -> None:
    scope = EngagementScope.model_validate(scope_dict())

    assert scope.allows("wifi_recon")
    assert not scope.allows("deauth")


def test_is_active_honours_expiry() -> None:
    expired = EngagementScope.model_validate(
        scope_dict(expires=(datetime.now(UTC) - timedelta(seconds=1)).isoformat())
    )
    live = EngagementScope.model_validate(scope_dict())

    assert expired.is_active() is False
    assert live.is_active() is True


def test_clamps_respect_scope_limits() -> None:
    scope = EngagementScope.model_validate(
        scope_dict(limits={"max_session_seconds": 60, "max_deauth_frames": 5})
    )

    assert scope.clamp_session_seconds(600) == 60
    assert scope.clamp_session_seconds(-5) == 0
    assert scope.clamp_deauth_frames(50) == 5
    assert scope.clamp_crack_seconds(10**6) == scope.limits.max_crack_seconds


def test_limits_reject_negative_values() -> None:
    with pytest.raises(ValueError):
        ScopeLimits.model_validate({"max_session_seconds": 0})
    with pytest.raises(ValueError):
        ScopeLimits.model_validate({"max_deauth_frames": -1})


def test_load_scope_reads_valid_file(tmp_path: Path) -> None:
    path = write_scope(tmp_path, scope_dict())

    scope = load_scope(path)

    assert scope.engagement == "Lab AP validation"
    assert scope.contains_ip("192.168.50.1")


def test_load_scope_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match="not found"):
        load_scope(tmp_path / "missing.yaml")


def test_load_scope_rejects_expired_engagement(tmp_path: Path) -> None:
    path = write_scope(
        tmp_path,
        scope_dict(expires=(datetime.now(UTC) - timedelta(days=1)).isoformat()),
    )

    with pytest.raises(ScopeError, match="expired"):
        load_scope(path)


def test_load_scope_rejects_non_mapping(tmp_path: Path) -> None:
    path = tmp_path / "engagement.yaml"
    path.write_text("- just\n- a\n- list\n", encoding="utf-8")

    with pytest.raises(ScopeError, match="mapping"):
        load_scope(path)


def test_load_scope_reports_field_errors(tmp_path: Path) -> None:
    path = write_scope(tmp_path, scope_dict(targets={"bssids": ["nope"]}))

    with pytest.raises(ScopeError) as excinfo:
        load_scope(path)

    message = str(excinfo.value)
    assert "invalid engagement scope" in message
    assert "targets" in message
