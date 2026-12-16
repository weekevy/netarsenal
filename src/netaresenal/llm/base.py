"""LLM client abstraction, response validation, and deterministic fallbacks."""

from __future__ import annotations

import json
import logging
import re
from abc import ABC, abstractmethod
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..config.models import Severity
from ..detectors.base import Event
from ..errors import LLMError

logger = logging.getLogger(__name__)

CATEGORIES = {
    "port_scan",
    "dns_tunnel",
    "arp_spoof",
    "traffic_spike",
    "wifi_deauth",
    "router_admin",
    "beaconing",
    "other",
}


class LLMAnalysis(BaseModel):
    """The strict JSON contract the LLM must satisfy."""

    model_config = ConfigDict(extra="ignore")

    severity: Severity
    category: str = "other"
    summary: str = Field(min_length=1, max_length=2000)
    evidence: list[str] = Field(default_factory=list)
    recommended_action: str = Field(default="", max_length=4000)
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("category", mode="before")
    @classmethod
    def _normalize_category(cls, value: Any) -> str:
        text = str(value or "other").strip().lower()
        return text if text in CATEGORIES else "other"

    @field_validator("evidence", mode="before")
    @classmethod
    def _normalize_evidence(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return [value]
        if isinstance(value, (list, tuple)):
            return [str(item) for item in value if item is not None]
        return [str(value)]

    @field_validator("evidence")
    @classmethod
    def _trim_evidence(cls, value: list[str]) -> list[str]:
        return [item[:500] for item in value[:20]]


class LLMClient(ABC):
    """Provider-independent analysis interface."""

    name: ClassVar[str] = "base"

    def __init__(self, timeout: float = 30.0) -> None:
        self.timeout = timeout

    @abstractmethod
    def analyze(self, event: Event) -> LLMAnalysis:
        """Analyze one event and return a validated analysis."""

    @abstractmethod
    def health_check(self) -> bool:
        """Return True when the provider is reachable and configured."""

    def chat(self, messages: list[dict[str, str]]) -> str:
        """Return a raw conversation response.

        Implemented by conversation-capable providers. The agent validates the
        response itself, so a provider cannot execute anything by replying.
        """

        raise LLMError(f"{self.name} does not support conversational chat")

    def close(self) -> None:
        """Release provider resources (no-op by default)."""
        return None


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract the first JSON object from a model response."""

    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        if start < 0:
            raise ValueError("response contains no JSON object") from None
        parsed, _ = json.JSONDecoder().raw_decode(cleaned[start:])
    if not isinstance(parsed, dict):
        raise ValueError("response JSON is not an object")
    return parsed


def fallback_analysis(reason: str) -> LLMAnalysis:
    """Conservative analysis used when the LLM is unavailable or malformed."""

    return LLMAnalysis(
        severity=Severity.LOW,
        category="other",
        summary=f"LLM analysis unavailable: {reason}"[:2000],
        evidence=[],
        recommended_action="Review the raw event manually before taking action.",
        confidence=0.0,
    )


def parse_llm_analysis(text: str) -> LLMAnalysis:
    """Validate a model response, logging and downgrading on failure."""

    try:
        return LLMAnalysis.model_validate(extract_json_object(text))
    except Exception as exc:
        logger.warning(
            "LLM response failed validation (%s); raw response (truncated): %r",
            type(exc).__name__,
            text[:2000],
        )
        return fallback_analysis("response did not match the required JSON schema")


def heuristic_analysis(event: Event) -> LLMAnalysis:
    """Deterministic analysis used when the LLM is disabled or unreachable."""

    features = event.raw_features
    src = event.src_ip or "unknown source"
    dst = event.dst_ip or "unknown destination"

    if event.detector == "port_scan":
        summary = (
            f"{src} contacted {features.get('unique_ports', 'many')} distinct ports on {dst} "
            f"within {features.get('window_seconds', '?')} seconds."
        )
        action = "Confirm whether the source is authorized, then block it at the firewall if not."
    elif event.detector == "dns_tunnel":
        summary = (
            f"{src} sent {features.get('high_entropy_queries', 'many')} long, high-entropy DNS "
            f"queries (average entropy {features.get('avg_entropy', '?')})."
        )
        action = "Inspect the queried domains and isolate the host if DNS tunneling is confirmed."
    elif event.detector == "arp_spoof":
        summary = f"{src} was advertised by {features.get('mac_count', 'multiple')} different MAC addresses."
        action = "Locate the conflicting device, clear the ARP cache, and enable dynamic ARP inspection."
    elif event.detector == "traffic_spike":
        summary = (
            f"{src} generated {features.get('bytes_per_sec', 'an unusual amount of')} bytes/second "
            f"to {dst}."
        )
        action = "Verify the transfer with the host owner and investigate for data exfiltration."
    elif event.detector == "wifi_deauth":
        summary = (
            f"{src} sent {features.get('frame_count', 'multiple')} deauthentication/"
            f"disassociation frames toward BSSID {dst}."
        )
        action = "Locate the transmitting device, enable management-frame protection, and inspect nearby clients."
    elif event.detector == "router_admin":
        summary = (
            f"{src} made {features.get('attempts', 'multiple')} access/login attempts "
            f"to router {features.get('router_ip', dst)} on ports "
            f"{features.get('ports', 'unknown')}."
        )
        action = "Confirm this was an authorized administrator; otherwise investigate the source immediately."
    elif event.detector == "beaconing":
        summary = (
            f"{src} contacted {dst}:{features.get('dst_port', '?')} "
            f"{features.get('beacons', 'multiple')} times every "
            f"{features.get('interval_seconds', '?')} seconds with low jitter."
        )
        action = "Investigate for command-and-control or periodic data exfiltration."
    else:
        summary = f"Detector {event.detector} produced an event involving {src} and {dst}."
        action = "Review the raw event and correlate it with other telemetry."

    evidence = [
        f"{key}: {value}"
        for key, value in features.items()
        if key not in {"rule"} and not isinstance(value, (dict, list))
    ][:8]
    return LLMAnalysis(
        severity=event.severity_hint,
        category=event.detector if event.detector in CATEGORIES else "other",
        summary=summary[:2000],
        evidence=evidence,
        recommended_action=action,
        confidence=0.35,
    )


class MockLLMClient(LLMClient):
    """Offline client used by replay and tests when no provider is configured."""

    name = "mock"

    def analyze(self, event: Event) -> LLMAnalysis:
        base = heuristic_analysis(event)
        return base.model_copy(
            update={
                "summary": f"[mock] {base.summary}",
                "confidence": 0.55,
                "evidence": [*base.evidence, "Generated by the offline mock LLM client."],
            }
        )

    def health_check(self) -> bool:
        return True

    def chat(self, messages: list[dict[str, str]]) -> str:
        return json.dumps(
            {
                "type": "answer",
                "text": (
                    "The offline mock LLM only supports event analysis; "
                    "configure a provider for conversational answers."
                ),
            }
        )
