"""Captive portal tests over loopback."""

from __future__ import annotations

import httpx

from netaresenal.config.models import EvilTwinConfig, EvilTwinPortalConfig
from netaresenal.evil_twin.portal import PortalServer, render_portal_page


def test_portal_page_is_self_contained_and_escapes_name() -> None:
    page = render_portal_page("<script>alert(1)</script>")

    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert "name=\"password\"" in page
    assert "http://" not in page
    assert "https://" not in page


def test_portal_captures_credentials_over_loopback() -> None:
    config = EvilTwinConfig(
        portal=EvilTwinPortalConfig(
            ip="10.0.0.1",
            port=80,
            server_name="Test Wi-Fi",
        )
    )
    hits: list[int] = []
    portal = PortalServer(
        config,
        host="127.0.0.1",
        port=0,
        on_first_hit=lambda: hits.append(1),
    )
    portal.start()
    try:
        base = f"http://127.0.0.1:{portal.bound_port}"

        response = httpx.get(f"{base}/generate_204", timeout=5.0)
        assert response.status_code == 302
        assert response.headers["location"] == "/"

        response = httpx.get(f"{base}/hotspot-detect.html", timeout=5.0)
        assert response.status_code == 200
        assert "Sign in to Test Wi-Fi" in response.text
        assert hits == [1]

        response = httpx.post(
            f"{base}/",
            data={"username": "alice", "password": "correct-horse"},
            timeout=5.0,
        )
        assert response.status_code == 200
        assert hits == [1]

        credential = portal.wait_for_credential(timeout=2.0)
        assert credential is not None
        assert credential.username == "alice"
        assert credential.password == "correct-horse"
        assert credential.client == "127.0.0.1"

        assert portal.wait_for_credential(timeout=0.01) is None
    finally:
        portal.stop()
