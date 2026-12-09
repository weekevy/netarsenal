"""Storage and alert-channel tests."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from netaresenal.alerts.base import build_test_alert, format_alert_text
from netaresenal.alerts.discord import DiscordChannel
from netaresenal.alerts.telegram import TelegramChannel
from netaresenal.config.models import Severity
from netaresenal.detectors.base import Event
from netaresenal.llm.base import LLMAnalysis
from netaresenal.storage.db import Database
from netaresenal.storage.events import EventStore, read_events


def make_event() -> Event:
    return Event(
        detector="port_scan",
        src_ip="10.0.0.66",
        dst_ip="10.0.0.10",
        severity_hint=Severity.HIGH,
        raw_features={"unique_ports": 25},
    )


def test_database_round_trip(tmp_path: Path) -> None:
    db = Database(tmp_path / "netaresenal.db")
    try:
        event = make_event()
        analysis = LLMAnalysis(
            severity=Severity.HIGH,
            category="port_scan",
            summary="Port scan detected.",
            evidence=["25 ports"],
            recommended_action="Block the source.",
            confidence=0.9,
        )
        alert = build_test_alert(Severity.HIGH)
        alert.event = event
        alert.analysis = analysis
        alert.final_severity = Severity.HIGH

        db.insert_event(event)
        db.insert_alert(alert)
        db.update_alert_dispatched(alert.id, ["telegram"])

        assert db.count_events() == 1
        assert db.count_alerts() == 1
        rows = db.recent_alerts(5)
        assert rows[0]["detector"] == "port_scan"
        assert rows[0]["dispatched_to"] == ["telegram"]
        assert db.severity_counts()["high"] == 1

        events = db.recent_events(5)
        assert events[0]["detector"] == "port_scan"
        assert events[0]["raw_features"] == {"unique_ports": 25}

        feedback_id = db.insert_review_feedback(
            verdict="false_positive",
            severity="high",
            summary="Operator marked this as a false positive.",
            flows=[{"src_ip": "10.0.0.66", "score": 60}],
            provider="deepseek",
            model="deepseek-chat",
        )
        assert len(feedback_id) == 32
        assert db.feedback_counts()["false_positive"] == 1
    finally:
        db.close()


def test_review_findings_merge_into_dashboard(tmp_path: Path) -> None:
    db = Database(tmp_path / "netaresenal.db")
    try:
        event = make_event()
        analysis = LLMAnalysis(
            severity=Severity.HIGH,
            category="port_scan",
            summary="Port scan detected.",
            evidence=["25 ports"],
            confidence=0.9,
        )
        alert = build_test_alert(Severity.HIGH)
        alert.event = event
        alert.analysis = analysis
        alert.final_severity = Severity.HIGH
        db.insert_event(event)
        db.insert_alert(alert)

        finding_id = db.insert_review_finding(
            severity="medium",
            summary="ARP activity looks suspicious.",
            confidence=0.55,
            evidence=["multiple ARP announcements"],
            flows=[{"src_ip": "192.168.1.50", "score": 32}],
            src_ip="192.168.1.50",
            dst_ip="192.168.1.1",
            provider="deepseek",
            model="deepseek-chat",
        )
        assert len(finding_id) == 32
        assert db.count_review_findings() == 1

        rows = db.recent_findings(10)
        assert len(rows) == 2
        by_kind = {row["kind"]: row for row in rows}
        assert by_kind["alert"]["detector"] == "port_scan"
        assert by_kind["review"]["detector"] == "llm_review"
        assert by_kind["review"]["final_severity"] == "medium"
        assert by_kind["review"]["summary"] == "ARP activity looks suspicious."
    finally:
        db.close()


def test_clear_threats(tmp_path: Path) -> None:
    db = Database(tmp_path / "netaresenal.db")
    try:
        event = make_event()
        analysis = LLMAnalysis(
            severity=Severity.HIGH,
            category="port_scan",
            summary="Port scan detected.",
            confidence=0.9,
        )
        alert = build_test_alert(Severity.HIGH)
        alert.event = event
        alert.analysis = analysis
        alert.final_severity = Severity.HIGH
        db.insert_event(event)
        db.insert_alert(alert)
        db.insert_review_finding(
            severity="medium",
            summary="Suspicious ARP.",
            confidence=0.6,
            evidence=["arp"],
            flows=[{"src_ip": "192.168.1.50", "score": 40}],
        )
        assert db.count_alerts() == 1
        assert db.count_review_findings() == 1

        assert db.clear_alerts() == 1
        assert db.clear_review_findings() == 1
        assert db.count_alerts() == 0
        assert db.count_review_findings() == 0
        assert db.recent_findings(10) == []
    finally:
        db.close()


def test_jsonl_event_store(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    event = make_event()
    analysis = LLMAnalysis(
        severity=Severity.MEDIUM,
        category="port_scan",
        summary="Suspicious scan.",
        confidence=0.5,
    )
    store = EventStore(path)
    store.append(event, analysis)
    store.append(event)
    store.close()

    records = read_events(path)
    assert len(records) == 2
    assert records[0]["event"]["id"] == event.id
    assert records[0]["analysis"]["summary"] == "Suspicious scan."
    assert "analysis" not in records[1]


def test_telegram_channel_sends_html() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/sendMessage")
        body = json.loads(request.content)
        assert body["parse_mode"] == "HTML"
        assert body["chat_id"] == "123"
        assert "HIGH" in body["text"]
        return httpx.Response(200, json={"ok": True})

    channel = TelegramChannel(
        bot_token="123:token",
        chat_id="123",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        assert channel.is_configured() is True
        assert channel.send(build_test_alert()) is True
    finally:
        channel.close()


def test_discord_channel_sends_embed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["username"] == "netaresenal"
        assert body["embeds"][0]["title"].startswith("[HIGH]")
        assert body["allowed_mentions"] == {"parse": []}
        return httpx.Response(204)

    channel = DiscordChannel(
        webhook_url="https://discord.example/api/webhooks/1/abc",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    try:
        assert channel.is_configured() is True
        assert channel.send(build_test_alert()) is True
    finally:
        channel.close()


def test_discord_rejects_invalid_webhook() -> None:
    channel = DiscordChannel(webhook_url="not-a-url")
    try:
        assert channel.is_configured() is False
        assert channel.send(build_test_alert()) is False
    finally:
        channel.close()


def test_alert_text_contains_operator_context() -> None:
    text = format_alert_text(build_test_alert())
    assert "Source:" in text
    assert "Recommended action:" in text
    assert "Confidence: 100%" in text


def test_database_uses_wal_normal_sync_and_timestamp_index(tmp_path: Path) -> None:
    db = Database(tmp_path / "netaresenal.db")
    try:
        indexes = {
            row[0]
            for row in db._conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            )
        }
        assert "idx_events_timestamp" in indexes
        assert db._conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        # SQLite's NORMAL synchronous mode is 1.
        assert db._conn.execute("PRAGMA synchronous").fetchone()[0] == 1
    finally:
        db.close()
