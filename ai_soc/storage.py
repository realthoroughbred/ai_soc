"""Small SQLite repository with transactional deduplication and durable history."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ai_soc.models import AnalysisResult, Event


def _utc(value: datetime | str | None) -> str | None:
    if value is None:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00")) if isinstance(value, str) else value
    if parsed.tzinfo is None:
        raise ValueError("Time filters must include timezone")
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")


class Repository:
    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._connection:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL UNIQUE,
                    timestamp TEXT,
                    source_ip TEXT,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS events_source_time ON events(source_ip, timestamp);
                CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
                CREATE TABLE IF NOT EXISTS analyses (
                    analysis_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS analyses_event ON analyses(event_id, timestamp);
                CREATE TABLE IF NOT EXISTS tool_traces (
                    trace_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    analysis_id TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS traces_analysis ON tool_traces(analysis_id, trace_id);
            """)

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "Repository":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def insert_events(self, events: list[Event]) -> dict[str, int]:
        counts = {"inserted": 0, "duplicates": 0}
        with self._lock, self._connection:
            for event in events:
                content = event.raw or event.model_dump(mode="json", exclude={"source", "normalization_warnings"})
                canonical = json.dumps(content, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
                fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                existing = self._connection.execute("SELECT event_id, fingerprint FROM events WHERE event_id=? OR fingerprint=?", (event.event_id, fingerprint)).fetchall()
                if any(row["fingerprint"] == fingerprint for row in existing):
                    counts["duplicates"] += 1
                    continue
                if existing:
                    raise ValueError("An event ID already exists with different event content")
                self._connection.execute("INSERT INTO events(event_id, fingerprint, timestamp, source_ip, payload) VALUES(?,?,?,?,?)", (event.event_id, fingerprint, _utc(event.timestamp), event.source_ip, event.model_dump_json()))
                counts["inserted"] += 1
        return counts

    def list_events(self, source_ip: str | None = None, limit: int | None = 10000, before: datetime | str | None = None, since: datetime | str | None = None) -> list[Event]:
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 1):
            raise ValueError("limit must be a positive integer or None")
        clauses: list[str] = []
        params: list[Any] = []
        if source_ip is not None:
            clauses.append("source_ip=?")
            params.append(source_ip)
        if before is not None:
            clauses.append("timestamp<=?")
            params.append(_utc(before))
        if since is not None:
            clauses.append("timestamp>=?")
            params.append(_utc(since))
        query = "SELECT payload FROM events"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY timestamp DESC, event_id ASC"
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)
        with self._lock:
            rows = self._connection.execute(query, params).fetchall()
        return [Event.model_validate_json(row["payload"]) for row in rows]

    def get_event(self, event_id: str) -> Event | None:
        with self._lock:
            row = self._connection.execute("SELECT payload FROM events WHERE event_id=?", (event_id,)).fetchone()
        return Event.model_validate_json(row["payload"]) if row else None

    def event_count(self) -> int:
        with self._lock:
            return int(self._connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def save_analysis(self, result: AnalysisResult) -> str:
        with self._lock, self._connection:
            self._connection.execute("INSERT INTO analyses(analysis_id, event_id, timestamp, payload) VALUES(?,?,?,?) ON CONFLICT(analysis_id) DO UPDATE SET event_id=excluded.event_id, timestamp=excluded.timestamp, payload=excluded.payload", (result.analysis_id, result.event_id, _utc(result.timestamp), result.model_dump_json()))
        return result.analysis_id

    def list_analyses(self, limit: int | None = None) -> list[AnalysisResult]:
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 1):
            raise ValueError("limit must be a positive integer or None")
        query = "SELECT payload FROM analyses ORDER BY timestamp DESC, analysis_id ASC"
        params: tuple[Any, ...] = ()
        if limit is not None:
            query += " LIMIT ?"
            params = (limit,)
        with self._lock:
            rows = self._connection.execute(query, params).fetchall()
        return [AnalysisResult.model_validate_json(row["payload"]) for row in rows]

    def get_analysis(self, analysis_id: str) -> AnalysisResult | None:
        with self._lock:
            row = self._connection.execute("SELECT payload FROM analyses WHERE analysis_id=?", (analysis_id,)).fetchone()
        return AnalysisResult.model_validate_json(row["payload"]) if row else None

    def save_tool_trace(self, analysis_id: str, trace: dict[str, Any]) -> None:
        payload = json.dumps(trace, ensure_ascii=False, allow_nan=False)
        with self._lock, self._connection:
            self._connection.execute("INSERT INTO tool_traces(analysis_id, payload) VALUES(?,?)", (analysis_id, payload))

    def list_tool_traces(self, analysis_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute("SELECT payload FROM tool_traces WHERE analysis_id=? ORDER BY trace_id ASC", (analysis_id,)).fetchall()
        return [json.loads(row["payload"]) for row in rows]
