"""PMKID log matching tests (no radio or hcxdumptool required)."""

from __future__ import annotations

from netaresenal.evil_twin.pmkid import _looks_like_pmkid_line


def test_pmkid_lines_must_match_the_target_bssid() -> None:
    target = "aa:bb:cc:dd:ee:ff"

    assert _looks_like_pmkid_line(
        "PMKID found for aa:bb:cc:dd:ee:ff", bssid=target
    )
    assert not _looks_like_pmkid_line(
        "PMKID found for 11:22:33:44:55:66", bssid=target
    )
    # Messages without an address are generic status, not another network.
    assert _looks_like_pmkid_line("PMKID capture starting", bssid=target)
    assert _looks_like_pmkid_line(
        "EAPOL M1 aa:bb:cc:dd:ee:ff", bssid=target
    )
    assert not _looks_like_pmkid_line(
        "EAPOL M1 11:22:33:44:55:66", bssid=target
    )
    assert not _looks_like_pmkid_line("beacon from aa:bb:cc:dd:ee:ff", bssid=target)
