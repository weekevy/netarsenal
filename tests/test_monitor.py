"""End-to-end monitor pipeline tests with an in-memory alert channel."""

from __future__ import annotations

import time
from collections.abc import Sequence
from pathlib import Path

import pytest

from netaresenal.alerts.base import Alert, AlertChannel
from netaresenal.capture.packet_parser import Packet
from netaresenal.capture.tshark_runner import load_capture_source
from netaresenal.config.loader import load_all
from netaresenal.config.models import Severity, severity_rank
from netaresenal.detectors.base import Detector, Event
from netaresenal.detectors.registry import DetectorRegistry
from netaresenal.errors import ConfigError, LLMError
from netaresenal.llm.base import LLMAnalysis, LLMClient, MockLLMClient
from netaresenal.main import Monitor, run_monitor
from netaresenal.storage.db import Database
from netaresenal.storage.events import EventStore, read_events

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "tests" / "fixtures" / "sample_packets.json"
CONFIG = REPO / "config" / "config.yaml"


class RecordingChannel(AlertChannel):
    name = "recording"

    def __init__(self) -> None:
        super().__init__()
        self.alerts: list[Alert] = []

    def is_configured(self) -> bool:
        return True

    def send(self, alert: Alert) -> bool:
        self.alerts.append(alert)
        return True


class FailingLLM(LLMClient):
    name = "failing"

    def analyze(self, event: Event) -> LLMAnalysis:
        raise LLMError("provider is down")

    def health_check(self) -> bool:
        return False


class LowSeverityLLM(LLMClient):
    name = "low"

    def analyze(self, event: Event) -> LLMAnalysis:
        return LLMAnalysis(
            severity=Severity.LOW,
            category=event.detector,
            summary="The model thinks this is low priority.",
            confidence=0.1,
        )

    def health_check(self) -> bool:
        return True


class OrderRecordingDetector(Detector):
    """Detector that records the order of packets it receives."""

    name = "order"

    def __init__(self) -> None:
        super().__init__(rule_name="order", severity=Severity.LOW)
        self.timestamps: list[float] = []

    def analyze(self, window: Sequence[Packet]) -> list[Event]:
        self.timestamps = [packet.timestamp for packet in window]
        return []


def build_monitor(
    tmp_path: Path, channels: list[AlertChannel]
) -> tuple[Monitor, Database, EventStore]:
    config, rules = load_all(CONFIG, tmp_path / "missing.env")
    config.alerts.min_severity = Severity.LOW
    detectors = DetectorRegistry.build(config, rules)
    db = Database(tmp_path / "netaresenal.db")
    events = EventStore(tmp_path / "events.jsonl")
    monitor = Monitor(
        config=config,
        detectors=detectors,
        llm=MockLLMClient(),
        channels=channels,
        db=db,
        events=events,
    )
    return monitor, db, events


def test_monitor_sorts_each_window_once_before_detectors(tmp_path: Path) -> None:
    monitor, _, _ = build_monitor(tmp_path, [])
    recorder = OrderRecordingDetector()
    monitor.detectors = [recorder]
    packets = list(reversed(load_capture_source(FIXTURE)))

    try:
        monitor._process_window(packets)
    finally:
        monitor._shutdown()

    assert recorder.timestamps == sorted(packet.timestamp for packet in packets)


def test_monitor_persists_dispatches_and_dedupes(tmp_path: Path) -> None:
    channel = RecordingChannel()
    monitor, db, events = build_monitor(tmp_path, [channel])
    packets = load_capture_source(FIXTURE)

    try:
        monitor._process_window(packets)

        assert db.count_events() == 4
        assert db.count_alerts() == 4
        assert len(channel.alerts) == 4
        rows = db.recent_alerts(10)
        assert len(rows) == 4
        assert all(row["dispatched_to"] == ["recording"] for row in rows)

        # The same window immediately afterwards is inside the cooldown.
        monitor._process_window(packets)
        assert db.count_events() == 4
        assert len(channel.alerts) == 4
    finally:
        monitor._shutdown()

    records = read_events(events.path)
    assert len(records) == 4
    assert {record["event"]["detector"] for record in records} == {
        "port_scan",
        "dns_tunnel",
        "arp_spoof",
        "traffic_spike",
    }


def test_llm_cannot_de_escalate_detector_severity(tmp_path: Path) -> None:
    channel = RecordingChannel()
    monitor, _, _ = build_monitor(tmp_path, [channel])
    monitor.llm = LowSeverityLLM()
    try:
        monitor._process_window(load_capture_source(FIXTURE))
    finally:
        monitor._shutdown()

    assert len(channel.alerts) == 4
    for alert in channel.alerts:
        assert severity_rank(alert.final_severity) >= severity_rank(alert.event.severity_hint)


def test_monitor_falls_back_when_the_llm_fails(tmp_path: Path) -> None:
    monitor, _, _ = build_monitor(tmp_path, [])
    monitor.llm = FailingLLM()
    event = Event(
        detector="port_scan",
        src_ip="10.0.0.66",
        dst_ip="10.0.0.10",
        severity_hint=Severity.HIGH,
        raw_features={"unique_ports": 25},
    )
    try:
        analysis = monitor._analyze(event)
    finally:
        monitor._shutdown()

    assert analysis.category == "port_scan"
    assert analysis.confidence == 0.35
    assert "25" in analysis.summary


def test_run_monitor_requires_setup_on_first_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import netaresenal.main as main_module

    monkeypatch.setattr(main_module, "is_first_run", lambda env_path=None: True)

    with pytest.raises(ConfigError, match="netaresenal setup"):
        run_monitor(
            config_path=str(tmp_path / "config.yaml"),
            env_path=str(tmp_path / ".env"),
        )


def test_worker_analyzes_events_off_the_capture_loop(tmp_path: Path) -> None:
    channel = RecordingChannel()
    monitor, db, events = build_monitor(tmp_path, [channel])
    monitor._start_worker()
    try:
        monitor._process_window(load_capture_source(FIXTURE))
        # The raw event is persisted before analysis completes; alerts and the
        # LLM-derived records arrive from the worker.
        assert db.count_events() == 4
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and db.count_alerts() < 4:
            time.sleep(0.02)
        assert db.count_alerts() == 4
        assert len(channel.alerts) == 4
    finally:
        monitor._shutdown()

    assert len(read_events(events.path)) == 4
