"""Pipeline entrypoint: capture -> detect -> LLM -> persist -> alert."""

from __future__ import annotations

import contextlib
import logging
import queue
import signal
import threading
import time
from types import FrameType
from typing import Any

from .alerts import AlertChannel, build_channels
from .capture.packet_parser import Packet
from .capture.tshark_runner import BaseRunner, create_runner
from .config.loader import (
    is_first_run,
    load_all,
    resolve_storage_path,
)
from .config.models import AppConfig, max_severity, severity_at_least
from .detectors.base import Detector, Event
from .detectors.registry import DetectorRegistry
from .errors import CaptureError, ConfigError, NetaresenalError
from .llm import LLMClient, build_llm_client
from .llm.base import LLMAnalysis, heuristic_analysis
from .storage.db import Database
from .storage.events import EventStore
from .utils.logger import setup_logging

logger = logging.getLogger(__name__)

_EVENT_QUEUE_SIZE = 4096
_WORKER_JOIN_SECONDS = 5.0


class Monitor:
    """Owns the rolling-window loop and all pipeline side effects."""

    def __init__(
        self,
        *,
        config: AppConfig,
        detectors: list[Detector],
        llm: LLMClient | None,
        channels: list[AlertChannel],
        db: Database,
        events: EventStore,
    ) -> None:
        self.config = config
        self.detectors = detectors
        self.llm = llm
        self.channels = channels
        self.db = db
        self.events = events
        self._stop_requested = False
        self._closed = False
        self._cooldown: dict[tuple[str, str, str], float] = {}
        self._old_handlers: dict[int, Any] = {}
        self._queue: queue.Queue[Event | None] = queue.Queue(
            maxsize=_EVENT_QUEUE_SIZE
        )
        self._worker: threading.Thread | None = None
        self._dropped_events = 0

    # -- lifecycle ---------------------------------------------------------
    def run(self) -> None:
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                self._old_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, self._handle_signal)
            except (ValueError, OSError):  # pragma: no cover - non-main thread
                logger.debug("Could not install handler for signal %s", sig)

        runner: BaseRunner | None = None
        try:
            runner = create_runner(self.config.capture)
            logger.info(
                "Monitoring interface %s (filter=%r, window=%ss, detectors=%s)",
                self.config.capture.interface,
                self.config.capture.bpf_filter,
                self.config.capture.window_seconds,
                ", ".join(detector.name for detector in self.detectors),
            )
            with runner:
                self._start_worker()
                try:
                    self._loop(runner)
                finally:
                    self._stop_worker()
        finally:
            if runner is not None:
                runner.stop()
            self._restore_signals()
            self._shutdown()

    def _handle_signal(self, signum: int, frame: FrameType | None) -> None:
        logger.info("Received signal %s; shutting down gracefully", signum)
        self._stop_requested = True

    def _restore_signals(self) -> None:
        for sig, handler in self._old_handlers.items():
            with contextlib.suppress(ValueError, OSError):  # pragma: no cover
                signal.signal(sig, handler)
        self._old_handlers.clear()

    def _loop(self, runner: BaseRunner) -> None:
        window: list[Packet] = []
        window_start_ts: float | None = None
        window_started_at = time.monotonic()
        window_seconds = float(self.config.capture.window_seconds)
        buffer_size = int(self.config.capture.buffer_size)

        while not self._stop_requested:
            try:
                packet = runner.read(timeout=0.5)
            except CaptureError:
                if self._stop_requested:
                    logger.debug("Capture ended during shutdown")
                    break
                raise
            now = time.monotonic()

            if packet is not None:
                if not window:
                    window_start_ts = packet.timestamp
                    window_started_at = now
                window.append(packet)
                span = packet.timestamp - (window_start_ts if window_start_ts is not None else packet.timestamp)
                if span >= window_seconds or len(window) >= buffer_size:
                    self._process_window(window)
                    window = []
                    window_start_ts = None
            elif window and (now - window_started_at) >= window_seconds:
                self._process_window(window)
                window = []
                window_start_ts = None

        if window:
            logger.info("Flushing final window of %d packet(s)", len(window))
            self._process_window(window)

    # -- pipeline ----------------------------------------------------------
    def _process_window(self, window: list[Packet]) -> None:
        if not window:
            return
        # Sort once for every detector. Detectors used to sort their own copy of
        # the window, which repeated the same O(n log n) work per detector.
        ordered = sorted(window, key=lambda packet: packet.timestamp)
        events: list[Event] = []
        for detector in self.detectors:
            try:
                events.extend(detector.analyze(ordered))
            except Exception:  # pragma: no cover - defensive detector boundary
                logger.exception("Detector %s failed on a window", detector.rule_name)

        logger.debug("Window of %d packets produced %d event(s)", len(window), len(events))
        for event in events:
            try:
                self._handle_event(event)
            except Exception:  # pragma: no cover - keep monitoring on persistence errors
                logger.exception("Failed to process event %s", event.id)

    def _handle_event(self, event: Event) -> None:
        cooldown = float(self.config.detection.cooldown_seconds)
        key = (event.detector, event.src_ip or "", event.dst_ip or "")
        now = time.monotonic()
        last = self._cooldown.get(key)
        if cooldown > 0 and last is not None and now - last < cooldown:
            logger.debug("Suppressing duplicate event for %s", key)
            return
        self._cooldown[key] = now
        if len(self._cooldown) > 10_000:
            cutoff = now - max(cooldown, 1.0)
            self._cooldown = {k: v for k, v in self._cooldown.items() if v >= cutoff}

        # Persist the raw event immediately so a slow LLM or alert channel can
        # never drop it. Analysis and delivery are moved off the capture loop.
        self.db.insert_event(event)
        if self._worker is None:
            self._consume_event(event)
            return
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            self._dropped_events += 1
            if self._dropped_events == 1 or self._dropped_events % 100 == 0:
                logger.warning(
                    "analysis queue full (%d slots); dropping event %s "
                    "(total dropped: %d)",
                    _EVENT_QUEUE_SIZE,
                    event.id,
                    self._dropped_events,
                )

    def _consume_event(self, event: Event) -> None:
        """Analyze, persist, and dispatch a single already-stored event."""

        analysis = self._analyze(event)
        final_severity = max_severity(event.severity_hint, analysis.severity)
        from .alerts.base import Alert  # local import avoids an import cycle at module load

        alert = Alert(event=event, analysis=analysis, final_severity=final_severity)

        self.events.append(event, analysis)
        self.db.insert_alert(alert)

        dispatched: list[str] = []
        if self.channels and severity_at_least(final_severity, self.config.alerts.min_severity):
            for channel in self.channels:
                try:
                    if channel.send(alert):
                        dispatched.append(channel.name)
                except Exception:  # pragma: no cover - channel boundary
                    logger.exception("Alert channel %s failed", channel.name)
        if dispatched:
            alert.dispatched_to = dispatched
            self.db.update_alert_dispatched(alert.id, dispatched)

        logger.info(
            "ALERT [%s] %s %s -> %s | %s",
            final_severity.value.upper(),
            event.detector,
            event.src_ip or "?",
            event.dst_ip or "?",
            analysis.summary,
        )

    # -- analysis worker ---------------------------------------------------
    def _start_worker(self) -> None:
        """Start the bounded analysis worker that keeps the capture loop hot."""

        if self._worker is not None:
            return
        self._worker = threading.Thread(
            target=self._worker_loop,
            name="netaresenal-analysis",
            daemon=True,
        )
        self._worker.start()
        logger.debug("started analysis worker")

    def _stop_worker(self) -> None:
        """Drain queued events (bounded) and stop the analysis worker."""

        worker = self._worker
        if worker is None:
            return
        self._worker = None
        deadline = time.monotonic() + _WORKER_JOIN_SECONDS
        while worker.is_alive() and time.monotonic() < deadline:
            try:
                self._queue.put(None, timeout=0.1)
                break
            except queue.Full:
                continue
        worker.join(timeout=max(0.0, deadline - time.monotonic()))
        if worker.is_alive():
            logger.warning(
                "analysis worker still busy after %.1fs; %d queued event(s) "
                "may be unprocessed",
                _WORKER_JOIN_SECONDS,
                self._queue.qsize(),
            )
        if self._dropped_events:
            logger.warning(
                "dropped %d event(s) because the analysis queue was full",
                self._dropped_events,
            )

    def _worker_loop(self) -> None:
        while True:
            try:
                event = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if event is None:
                return
            started = time.monotonic()
            try:
                self._consume_event(event)
            except Exception:  # pragma: no cover - worker boundary
                logger.exception("Failed to process event %s", event.id)
            else:
                logger.debug(
                    "analyzed event %s in %.3fs (queue=%d)",
                    event.id,
                    time.monotonic() - started,
                    self._queue.qsize(),
                )

    def _analyze(self, event: Event) -> LLMAnalysis:
        if self.llm is None or not severity_at_least(
            event.severity_hint, self.config.llm.min_severity_to_analyze
        ):
            return heuristic_analysis(event)
        try:
            return self.llm.analyze(event)
        except Exception as exc:  # provider failures must not stop monitoring
            logger.warning("LLM analysis failed (%s); using deterministic fallback", type(exc).__name__)
            return heuristic_analysis(event)

    def _shutdown(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop_worker()
        for channel in self.channels:
            try:
                channel.close()
            except Exception:  # pragma: no cover
                logger.debug("Error closing channel %s", channel.name, exc_info=True)
        if self.llm is not None:
            try:
                self.llm.close()
            except Exception:  # pragma: no cover
                logger.debug("Error closing LLM client", exc_info=True)
        try:
            self.db.close()
        except Exception:  # pragma: no cover
            logger.debug("Error closing database", exc_info=True)
        try:
            self.events.close()
        except Exception:  # pragma: no cover
            logger.debug("Error closing event store", exc_info=True)
        logger.info("netaresenal stopped")


def run_monitor(
    *,
    config_path: str | None = None,
    env_path: str | None = None,
    interface: str | None = None,
    no_llm: bool = False,
    no_alerts: bool = False,
    log_level: str | None = None,
) -> int:
    """Start the monitoring pipeline, running the wizard on first use."""

    setup_logging(level=log_level)

    if is_first_run(env_path):
        raise ConfigError(
            "no usable LLM configuration found. Run `netaresenal setup` "
            "(or `make setup`) in an interactive terminal on the host, then "
            "start the monitor again. The container does not run interactive setup."
        )

    config, rules = load_all(config_path, env_path)
    if "wifi_deauth" in config.detection.enabled:
        bpf = config.capture.bpf_filter.lower()
        if bpf and "wlan" not in bpf and "802.11" not in bpf:
            logger.warning(
                "wifi_deauth is enabled but the BPF filter excludes 802.11; "
                "use a monitor-mode interface with an empty or WLAN filter"
            )
    if interface:
        config.capture.interface = interface
    if no_llm:
        config.llm.enabled = False
    if no_alerts:
        config.alerts.enabled = []

    missing = config.missing_required_settings()
    if missing:
        raise ConfigError(
            "missing required settings: "
            + ", ".join(missing)
            + ". Run `netaresenal setup` to configure them."
        )

    detectors = DetectorRegistry.build(config, rules)
    llm = build_llm_client(config)
    channels = build_channels(config)
    if config.alerts.enabled and not channels:
        logger.warning("No alert channels are currently deliverable; check credentials")

    db = Database(resolve_storage_path(config.storage.db_path))
    events = EventStore(resolve_storage_path(config.storage.jsonl_path))

    monitor = Monitor(
        config=config,
        detectors=detectors,
        llm=llm,
        channels=channels,
        db=db,
        events=events,
    )
    monitor.run()
    return 0


def main() -> int:
    """Console entrypoint for ``python -m netaresenal.main``."""

    try:
        return run_monitor()
    except NetaresenalError as exc:
        logging.getLogger(__name__).error("%s", exc)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
