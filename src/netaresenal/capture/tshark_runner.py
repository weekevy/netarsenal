"""Packet capture backends: tshark primary, Scapy fallback."""

from __future__ import annotations

import getpass
import json
import logging
import os
import queue
import shutil
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from pathlib import Path
from types import TracebackType
from typing import Any

from ..config.models import CaptureConfig
from ..errors import CaptureError
from .packet_parser import Packet, load_packet_file, packet_from_scapy, parse_ek_packet

logger = logging.getLogger(__name__)

_TSHARK_FIELDS: tuple[str, ...] = (
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "eth.src",
    "eth.dst",
    "arp.src.hw_mac",
    "arp.dst.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
    "dns.qry.name",
    "dns.qry.type",
    "wlan.fc.type_subtype",
    "wlan.fc.type",
    "wlan.fc.subtype",
    "wlan.sa",
    "wlan.da",
    "wlan.bssid",
    "wlan.fixed.reason_code",
    "http.request.method",
    "http.request.uri",
    "http.user_agent",
    "http.response.code",
    "http.authbasic",
    "tcp.flags.str",
    "_ws.col.Protocol",
    "_ws.col.Info",
)

_SENTINEL = object()


def tshark_available() -> bool:
    return shutil.which("tshark") is not None


def capture_permission_problem() -> str | None:
    """Return an actionable message when live capture is not permitted."""

    if not tshark_available() or os.geteuid() == 0:
        return None
    dumpcap = shutil.which("dumpcap")
    if dumpcap is None:
        dumpcap = next(
            (
                str(candidate)
                for candidate in (
                    Path("/usr/bin/dumpcap"),
                    Path("/usr/sbin/dumpcap"),
                    Path("/usr/local/bin/dumpcap"),
                )
                if candidate.exists()
            ),
            None,
        )
    if dumpcap is None:
        return None
    if os.access(dumpcap, os.X_OK):
        return None
    user = getpass.getuser()
    return (
        f"{dumpcap} is not executable by {user}, so tshark cannot capture packets. "
        "Run `sudo ./scripts/install_host_tools.sh` "
        "(or the `install_tshark.sh` wrapper; adds a capture ACL for your user), "
        "or add yourself to the wireshark group and log out/in."
    )


def _field_args() -> list[str]:
    args: list[str] = []
    for field in _TSHARK_FIELDS:
        args.extend(["-e", field])
    return args


def build_tshark_command(
    *,
    interface: str | None = None,
    bpf_filter: str = "",
    pcap: str | Path | None = None,
) -> list[str]:
    """Build a safe argument list for tshark (never a shell string)."""

    cmd = ["tshark", "-n"]
    if pcap is not None:
        cmd.extend(["-r", str(pcap)])
    else:
        if not interface:
            raise CaptureError("an interface is required for live capture")
        cmd.extend(["-l", "-i", interface])
        if bpf_filter.strip():
            cmd.extend(["-f", bpf_filter.strip()])
    cmd.extend(["-T", "ek", *_field_args()])
    return cmd


class BaseRunner(ABC):
    """Common context-manager interface for capture backends."""

    @abstractmethod
    def start(self) -> None: ...

    @abstractmethod
    def read(self, timeout: float = 1.0) -> Packet | None:
        """Return the next packet, or None when the timeout expires."""

    @abstractmethod
    def stop(self) -> None: ...

    def __enter__(self) -> BaseRunner:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()


class TsharkRunner(BaseRunner):
    """Stream packets from a long-running ``tshark -T ek`` subprocess."""

    def __init__(self, interface: str, bpf_filter: str = "ip or arp") -> None:
        self.interface = interface
        self.bpf_filter = bpf_filter
        self._queue: queue.Queue[Any] = queue.Queue(maxsize=50_000)
        self._stderr_lines: list[str] = []
        self._proc: subprocess.Popen[str] | None = None
        self._reader: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._ended = False
        self._lock = threading.Lock()

    def start(self) -> None:
        if not tshark_available():
            raise CaptureError("tshark is not installed; install it or use the Scapy fallback")
        cmd = build_tshark_command(interface=self.interface, bpf_filter=self.bpf_filter)
        logger.info("Starting capture: %s", " ".join(cmd))
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            raise CaptureError(f"could not start tshark: {exc}") from exc

        self._reader = threading.Thread(target=self._read_loop, name="tshark-reader", daemon=True)
        self._stderr_thread = threading.Thread(target=self._stderr_loop, name="tshark-stderr", daemon=True)
        self._reader.start()
        self._stderr_thread.start()

        # Give tshark a moment to fail fast on bad interfaces/permissions.
        time.sleep(0.25)
        if self._proc.poll() is not None:
            message = self._stderr_text() or "tshark exited immediately"
            raise CaptureError(message)

    def _read_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            self._queue.put(_SENTINEL)
            return
        try:
            for line in proc.stdout:
                if self._stop_event.is_set():
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    logger.debug("Ignoring malformed tshark JSON line")
                    continue
                packet = parse_ek_packet(obj)
                if packet is not None:
                    try:
                        self._queue.put(packet, timeout=1.0)
                    except queue.Full:
                        logger.warning("Packet queue full; dropping packet")
        except Exception:  # pragma: no cover - defensive thread boundary
            logger.exception("tshark reader thread failed")
        finally:
            self._queue.put(_SENTINEL)

    def _stderr_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        for line in proc.stderr:
            line = line.strip()
            if not line:
                continue
            with self._lock:
                self._stderr_lines.append(line)
                if len(self._stderr_lines) > 50:
                    self._stderr_lines.pop(0)
            logger.debug("tshark: %s", line)

    def _stderr_text(self) -> str:
        with self._lock:
            return " | ".join(self._stderr_lines[-5:])

    def read(self, timeout: float = 1.0) -> Packet | None:
        try:
            item = self._queue.get(timeout=timeout)
        except queue.Empty:
            proc = self._proc
            if proc is not None and proc.poll() not in (None, 0) and not self._stop_event.is_set():
                raise CaptureError(
                    f"tshark stopped unexpectedly: {self._stderr_text() or proc.returncode}"
                ) from None
            return None

        if item is _SENTINEL:
            self._ended = True
            proc = self._proc
            if proc is not None and not self._stop_event.is_set():
                try:
                    code = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    code = None
                detail = self._stderr_text() or f"exit code {code}"
                raise CaptureError(f"tshark stopped unexpectedly: {detail}")
            return None

        if not isinstance(item, Packet):  # pragma: no cover - defensive
            return None
        return item

    def stop(self) -> None:
        self._stop_event.set()
        proc = self._proc
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        for thread in (self._reader, self._stderr_thread):
            if thread is not None and thread.is_alive() and thread is not threading.current_thread():
                thread.join(timeout=2)
        self._proc = None


class ScapyRunner(BaseRunner):
    """Fallback capture backend using Scapy's AsyncSniffer."""

    def __init__(self, interface: str, bpf_filter: str = "ip or arp") -> None:
        self.interface = interface
        self.bpf_filter = bpf_filter
        self._queue: queue.Queue[Packet] = queue.Queue(maxsize=50_000)
        self._sniffer: Any = None
        self._stop_event = threading.Event()

    def start(self) -> None:
        try:
            from scapy.all import AsyncSniffer
        except ImportError as exc:  # pragma: no cover - dependency is declared
            raise CaptureError("Scapy is not installed; cannot use fallback capture") from exc

        iface = None if self.interface in {"any", "*"} else self.interface
        logger.info("Starting Scapy capture on %s (filter=%r)", iface or "default", self.bpf_filter)
        try:
            self._sniffer = AsyncSniffer(
                iface=iface,
                filter=self.bpf_filter or None,
                prn=self._on_packet,
                store=False,
            )
            self._sniffer.start()
        except Exception as exc:
            raise CaptureError(f"could not start Scapy capture: {exc}") from exc

    def _on_packet(self, pkt: Any) -> None:
        if self._stop_event.is_set():
            return
        try:
            packet = packet_from_scapy(pkt)
        except Exception:  # pragma: no cover - malformed packet boundary
            logger.debug("Could not parse Scapy packet", exc_info=True)
            return
        try:
            self._queue.put(packet, timeout=1.0)
        except queue.Full:
            logger.warning("Packet queue full; dropping packet")

    def read(self, timeout: float = 1.0) -> Packet | None:
        try:
            return self._queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def stop(self) -> None:
        self._stop_event.set()
        sniffer = self._sniffer
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:  # pragma: no cover - best-effort shutdown
                logger.debug("Error stopping Scapy sniffer", exc_info=True)
        self._sniffer = None


def create_runner(config: CaptureConfig) -> BaseRunner:
    """Create the best available live capture backend."""

    if tshark_available():
        problem = capture_permission_problem()
        if problem is not None:
            raise CaptureError(problem)
        return TsharkRunner(config.interface, config.bpf_filter)
    logger.warning("tshark not found; falling back to Scapy capture")
    return ScapyRunner(config.interface, config.bpf_filter)


def read_pcap(path: str | Path) -> list[Packet]:
    """Read a pcap/pcapng file using tshark, falling back to Scapy."""

    source = Path(path)
    if not source.exists():
        raise CaptureError(f"pcap file not found: {source}")

    if tshark_available():
        cmd = build_tshark_command(pcap=source)
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CaptureError(f"tshark could not read {source}: {exc}") from exc
        if result.returncode != 0:
            raise CaptureError(f"tshark failed to read {source}: {result.stderr.strip()[:500]}")
        packets: list[Packet] = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            packet = parse_ek_packet(obj)
            if packet is not None:
                packets.append(packet)
        return packets

    try:
        from scapy.all import rdpcap
    except ImportError as exc:  # pragma: no cover
        raise CaptureError("tshark and Scapy are both unavailable; cannot read pcap") from exc

    try:
        raw_packets = rdpcap(str(source))
    except Exception as exc:
        raise CaptureError(f"Scapy could not read {source}: {exc}") from exc
    return [packet_from_scapy(pkt) for pkt in raw_packets]


def load_capture_source(path: str | Path) -> list[Packet]:
    """Load packets from a pcap or a JSON/JSONL fixture."""

    source = Path(path)
    suffix = source.suffix.lower()
    if suffix in {".json", ".jsonl"}:
        try:
            return load_packet_file(source)
        except (OSError, ValueError) as exc:
            raise CaptureError(str(exc)) from exc
    return read_pcap(source)
