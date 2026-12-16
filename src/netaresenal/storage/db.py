"""SQLite persistence for events and alerts."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..alerts.base import Alert
from ..detectors.base import Event

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    detector TEXT NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    severity_hint TEXT NOT NULL,
    raw_features TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    final_severity TEXT NOT NULL,
    category TEXT NOT NULL,
    summary TEXT NOT NULL,
    confidence REAL NOT NULL,
    analysis TEXT NOT NULL,
    dispatched_to TEXT NOT NULL,
    FOREIGN KEY (event_id) REFERENCES events (id)
);

CREATE TABLE IF NOT EXISTS review_feedback (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    flows TEXT NOT NULL,
    provider TEXT,
    model TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (final_severity);
CREATE INDEX IF NOT EXISTS idx_events_detector ON events (detector);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp DESC);
CREATE TABLE IF NOT EXISTS review_findings (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    final_severity TEXT NOT NULL,
    detector TEXT NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    summary TEXT NOT NULL,
    confidence REAL NOT NULL,
    evidence TEXT NOT NULL,
    flows TEXT NOT NULL,
    provider TEXT,
    model TEXT
);

CREATE INDEX IF NOT EXISTS idx_review_feedback_created_at ON review_feedback (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_review_findings_created_at ON review_findings (created_at DESC);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    detectors TEXT NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    summary TEXT NOT NULL,
    event_ids TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_sessions (
    id TEXT PRIMARY KEY,
    profile TEXT NOT NULL,
    autonomy TEXT NOT NULL,
    scope_name TEXT,
    model TEXT,
    started_at TEXT NOT NULL,
    ended_at TEXT
);

CREATE TABLE IF NOT EXISTS agent_messages (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES agent_sessions (id)
);

CREATE TABLE IF NOT EXISTS agent_proposals (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    args_json TEXT NOT NULL,
    risk TEXT NOT NULL,
    why TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decided_at TEXT,
    approved_by TEXT,
    FOREIGN KEY (session_id) REFERENCES agent_sessions (id)
);

CREATE TABLE IF NOT EXISTS agent_executions (
    id TEXT PRIMARY KEY,
    proposal_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    argv_json TEXT NOT NULL,
    result_json TEXT NOT NULL,
    artifacts_json TEXT NOT NULL,
    rollback_token TEXT,
    FOREIGN KEY (proposal_id) REFERENCES agent_proposals (id)
);

CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_agent_messages_session ON agent_messages (session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_proposals_session ON agent_proposals (session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_agent_executions_proposal ON agent_executions (proposal_id);
"""


def _event_row(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    raw = item.get("raw_features")
    try:
        item["raw_features"] = json.loads(raw) if raw is not None else {}
    except (TypeError, json.JSONDecodeError):
        item["raw_features"] = {}
    return item


class Database:
    """Small, thread-safe SQLite wrapper used by the monitor and dashboard."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA busy_timeout=5000")
        with self._conn:
            self._conn.executescript(_SCHEMA)

    def insert_event(self, event: Event) -> None:
        payload = event.model_dump(mode="json")
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO events
                    (id, timestamp, detector, src_ip, dst_ip, severity_hint, raw_features)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["id"],
                    payload["timestamp"],
                    payload["detector"],
                    payload.get("src_ip"),
                    payload.get("dst_ip"),
                    payload["severity_hint"],
                    json.dumps(payload.get("raw_features", {}), ensure_ascii=False),
                ),
            )

    def insert_alert(self, alert: Alert) -> None:
        payload = alert.model_dump(mode="json")
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO alerts
                    (id, event_id, created_at, final_severity, category, summary,
                     confidence, analysis, dispatched_to)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["id"],
                    payload["event"]["id"],
                    payload["created_at"],
                    payload["final_severity"],
                    payload["analysis"]["category"],
                    payload["analysis"]["summary"],
                    float(payload["analysis"]["confidence"]),
                    json.dumps(payload["analysis"], ensure_ascii=False),
                    json.dumps(payload.get("dispatched_to", []), ensure_ascii=False),
                ),
            )

    def update_alert_dispatched(self, alert_id: str, channels: list[str]) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE alerts SET dispatched_to = ? WHERE id = ?",
                (json.dumps(channels, ensure_ascii=False), alert_id),
            )

    def insert_review_feedback(
        self,
        *,
        verdict: str,
        severity: str,
        summary: str,
        flows: list[dict[str, Any]],
        provider: str = "",
        model: str = "",
    ) -> str:
        """Record an operator true-positive/false-positive label."""

        feedback_id = uuid.uuid4().hex
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO review_feedback
                    (id, created_at, verdict, severity, summary, flows, provider, model)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    feedback_id,
                    datetime.now(UTC).isoformat(),
                    verdict,
                    severity,
                    summary,
                    json.dumps(flows, ensure_ascii=False),
                    provider,
                    model,
                ),
            )
        return feedback_id

    def insert_review_finding(
        self,
        *,
        severity: str,
        summary: str,
        confidence: float,
        evidence: list[str],
        flows: list[dict[str, Any]],
        src_ip: str | None = None,
        dst_ip: str | None = None,
        provider: str = "",
        model: str = "",
    ) -> str:
        """Persist a suspicious LLM review so the Threats view can show it."""

        finding_id = uuid.uuid4().hex
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO review_findings
                    (id, created_at, final_severity, detector, src_ip, dst_ip,
                     summary, confidence, evidence, flows, provider, model)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    datetime.now(UTC).isoformat(),
                    severity,
                    "llm_review",
                    src_ip,
                    dst_ip,
                    summary,
                    confidence,
                    json.dumps(evidence, ensure_ascii=False),
                    json.dumps(flows, ensure_ascii=False),
                    provider,
                    model,
                ),
            )
        return finding_id

    def count_review_findings(self, *, since: str | None = None) -> int:
        query = "SELECT COUNT(*) AS count FROM review_findings"
        params: tuple[Any, ...] = ()
        if since:
            query += " WHERE created_at >= ?"
            params = (since,)
        with self._lock:
            row = self._conn.execute(query, params).fetchone()
        return int(row["count"]) if row else 0

    def recent_findings(
        self, limit: int = 30, *, since: str | None = None
    ) -> list[dict[str, Any]]:
        """Return detector alerts and LLM review findings in one timeline.

        ``since`` limits the timeline to findings created at or after that ISO
        timestamp, which lets the dashboard and shell show a clean session view
        while keeping
        older rows in storage.
        """

        alert_filter = " AND a.created_at >= ?" if since else ""
        review_filter = " AND r.created_at >= ?" if since else ""
        params: list[Any] = []
        if since:
            params.extend((since, since))
        params.append(max(1, min(limit, 500)))
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT a.created_at, a.final_severity, e.detector,
                       e.src_ip, e.dst_ip, a.summary, 'alert' AS kind
                FROM alerts a
                JOIN events e ON e.id = a.event_id
                WHERE 1=1{alert_filter}
                UNION ALL
                SELECT r.created_at, r.final_severity, r.detector,
                       r.src_ip, r.dst_ip, r.summary, 'review' AS kind
                FROM review_findings r
                WHERE 1=1{review_filter}
                ORDER BY created_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def feedback_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT verdict, COUNT(*) AS count FROM review_feedback GROUP BY verdict"
            ).fetchall()
        return {str(row["verdict"]): int(row["count"]) for row in rows}

    def recent_events(
        self, limit: int = 50, *, since: str | None = None
    ) -> list[dict[str, Any]]:
        query = """
            SELECT id, timestamp, detector, src_ip, dst_ip, severity_hint, raw_features
            FROM events
        """
        params: list[Any] = []
        if since:
            query += " WHERE timestamp >= ?"
            params.append(since)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [_event_row(row) for row in rows]

    def search_events(
        self,
        *,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        detector: str | None = None,
        since: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Return events matching optional filters, newest first.

        Filters are exact matches, which is enough for the read-only agent:
        it can narrow by host, detector, and time without exposing raw SQL.
        """

        query = """
            SELECT id, timestamp, detector, src_ip, dst_ip, severity_hint, raw_features
            FROM events
            WHERE 1=1
        """
        params: list[Any] = []
        if src_ip:
            query += " AND src_ip = ?"
            params.append(src_ip)
        if dst_ip:
            query += " AND dst_ip = ?"
            params.append(dst_ip)
        if detector:
            query += " AND detector = ?"
            params.append(detector)
        if since:
            query += " AND timestamp >= ?"
            params.append(since)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [_event_row(row) for row in rows]

    def recent_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT a.id, a.created_at, a.final_severity, a.category, a.summary,
                       a.confidence, a.dispatched_to, e.detector, e.src_ip, e.dst_ip
                FROM alerts a
                JOIN events e ON e.id = a.event_id
                ORDER BY a.created_at DESC
                LIMIT ?
                """,
                (max(1, min(limit, 500)),),
            ).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["dispatched_to"] = json.loads(item["dispatched_to"])
            except (TypeError, json.JSONDecodeError):
                item["dispatched_to"] = []
            result.append(item)
        return result

    def severity_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT final_severity, COUNT(*) AS count FROM alerts GROUP BY final_severity"
            ).fetchall()
        return {str(row["final_severity"]): int(row["count"]) for row in rows}

    def count_events(self, *, since: str | None = None) -> int:
        query = "SELECT COUNT(*) AS count FROM events"
        params: tuple[Any, ...] = ()
        if since:
            query += " WHERE timestamp >= ?"
            params = (since,)
        with self._lock:
            row = self._conn.execute(query, params).fetchone()
        return int(row["count"]) if row else 0

    def count_alerts(self, *, since: str | None = None) -> int:
        query = "SELECT COUNT(*) AS count FROM alerts"
        params: tuple[Any, ...] = ()
        if since:
            query += " WHERE created_at >= ?"
            params = (since,)
        with self._lock:
            row = self._conn.execute(query, params).fetchone()
        return int(row["count"]) if row else 0

    def clear_alerts(self) -> int:
        """Delete every alert; returns the number of rows removed."""

        with self._lock, self._conn:
            cursor = self._conn.execute("DELETE FROM alerts")
            return cursor.rowcount

    def clear_review_findings(self) -> int:
        """Delete every LLM review finding; returns the number of rows removed."""

        with self._lock, self._conn:
            cursor = self._conn.execute("DELETE FROM review_findings")
            return cursor.rowcount

    def close(self) -> None:
        with self._lock, contextlib.suppress(sqlite3.Error):
            self._conn.close()
