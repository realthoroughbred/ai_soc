"""Durable automatic jobs, attempts, specialist runs, and local telemetry.

Every method opens and closes its own SQLite connection. Claims and transitions
are transactions; expired owners cannot finish a newer worker's attempt. Manual
retry resets the current retry budget while retaining all lifetime attempt data.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

JOB_STATUSES = ("pending", "running", "completed", "failed", "deferred", "awaiting_approval")
FINAL_STATUSES = ("completed", "failed", "deferred", "awaiting_approval")
RUN_FINAL_STATUSES = (*FINAL_STATUSES, "skipped")
MODES = ("demo_rules", "agent")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("Time boundaries must include timezone")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _identifier(value: Any, field: str = "identifier") -> str:
    if not isinstance(value, str) or not value or value != value.strip() or len(value) > 256 or any(ord(char) < 32 for char in value):
        raise ValueError(f"{field} must be a nonempty identifier of at most 256 characters")
    return value


def _error(value: str | None) -> str | None:
    if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value)):
        raise ValueError("error_code must be a short code without free text or credentials")
    return value


def _json(value: Any) -> str:
    try:
        payload = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        if len(payload.encode("utf-8")) > 2_000_000:
            raise ValueError("too large")
    except (ValueError, TypeError, RecursionError):
        raise ValueError("Task data must be finite JSON of at most 2 MB") from None
    return payload


def _lease(value: float) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 86400:
        raise ValueError("lease_seconds must be positive, finite, and at most 86400")
    return float(value)


def _limit(value: int | None) -> None:
    if value is not None and (type(value) is not int or value < 1):
        raise ValueError("limit must be a positive integer or None")


def _elapsed(started_at: str, finished: datetime) -> float:
    return max(0.0, (finished - datetime.fromisoformat(started_at)).total_seconds() * 1000)


class TaskStore:
    def __init__(self, path: str | Path):
        if str(path) == ":memory:":
            raise ValueError("TaskStore requires a persistent SQLite file path")
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection, connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS task_jobs (
                    job_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL CHECK(status IN ('pending','running','completed','failed','deferred','awaiting_approval')),
                    mode TEXT NOT NULL CHECK(mode IN ('demo_rules','agent')),
                    model TEXT,
                    attempt INTEGER NOT NULL DEFAULT 0,
                    total_attempt INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    available_at TEXT NOT NULL,
                    lease_until TEXT,
                    worker_id TEXT,
                    error_code TEXT,
                    result_analysis_id TEXT
                );
                CREATE INDEX IF NOT EXISTS task_jobs_ready ON task_jobs(status,available_at,created_at);
                CREATE TABLE IF NOT EXISTS task_attempts (
                    attempt_id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL REFERENCES task_jobs(job_id),
                    attempt INTEGER NOT NULL,
                    total_attempt INTEGER NOT NULL,
                    worker_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    elapsed_ms REAL,
                    error_code TEXT,
                    result_analysis_id TEXT,
                    UNIQUE(job_id,total_attempt)
                );
                CREATE INDEX IF NOT EXISTS task_attempts_finished ON task_attempts(finished_at,status);
                CREATE TABLE IF NOT EXISTS task_runs (
                    run_id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL REFERENCES task_jobs(job_id),
                    agent_name TEXT NOT NULL,
                    attempt INTEGER NOT NULL,
                    total_attempt INTEGER NOT NULL,
                    worker_id TEXT NOT NULL,
                    model TEXT,
                    status TEXT NOT NULL,
                    input_data TEXT NOT NULL,
                    output_data TEXT,
                    tool_trace TEXT NOT NULL DEFAULT '[]',
                    error_code TEXT,
                    created_at TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    elapsed_ms REAL
                );
                CREATE INDEX IF NOT EXISTS task_runs_job ON task_runs(job_id,started_at);
                CREATE INDEX IF NOT EXISTS task_runs_agent ON task_runs(agent_name,started_at);
                CREATE TABLE IF NOT EXISTS task_handoffs (
                    handoff_id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL REFERENCES task_jobs(job_id),
                    from_run_id TEXT NOT NULL REFERENCES task_runs(run_id),
                    to_run_id TEXT NOT NULL REFERENCES task_runs(run_id),
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(job_id,from_run_id,to_run_id)
                );
                CREATE TABLE IF NOT EXISTS task_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
            """)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def close(self) -> None:
        """Compatibility helper: there is no persistent connection to close."""

    def __enter__(self) -> TaskStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def enqueue(self, event_ids: Iterable[str], mode: str = "demo_rules", model: str | None = None, max_attempts: int = 3) -> int:
        if mode not in MODES:
            raise ValueError("Automatic job mode must be demo_rules or agent")
        if type(max_attempts) is not int or not 1 <= max_attempts <= 20:
            raise ValueError("max_attempts must be an integer from 1 through 20")
        if model is not None:
            _identifier(model, "model")
        if isinstance(event_ids, (str, bytes)):
            raise ValueError("event_ids must be an iterable of event identifiers")
        inserted = 0
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            timestamp = _iso(_now())
            for event_id in event_ids:
                _identifier(event_id, "event_id")
                try:
                    existing = connection.execute("SELECT 1 FROM events WHERE event_id=?", (event_id,)).fetchone()
                except sqlite3.OperationalError:
                    raise ValueError("Persist events before enqueuing automatic jobs") from None
                if existing is None:
                    raise ValueError("Cannot enqueue an event that is not stored")
                cursor = connection.execute(
                    "INSERT INTO task_jobs(job_id,event_id,status,mode,model,max_attempts,created_at,updated_at,available_at) VALUES(?,?,'pending',?,?,?,?,?,?) ON CONFLICT(event_id) DO NOTHING",
                    (uuid4().hex, event_id, mode, model, max_attempts, timestamp, timestamp, timestamp),
                )
                inserted += int(cursor.rowcount == 1)
        return inserted

    @staticmethod
    def _owned(connection: sqlite3.Connection, job_id: str, worker_id: str, now: datetime) -> sqlite3.Row | None:
        return connection.execute(
            "SELECT * FROM task_jobs WHERE job_id=? AND worker_id=? AND status='running' AND lease_until>?",
            (job_id, worker_id, _iso(now)),
        ).fetchone()

    @staticmethod
    def _end_unfinished_runs(connection: sqlite3.Connection, job: sqlite3.Row, now: datetime, code: str) -> None:
        rows = connection.execute("SELECT run_id,started_at FROM task_runs WHERE job_id=? AND total_attempt=? AND status='running'", (job["job_id"], job["total_attempt"])).fetchall()
        for row in rows:
            connection.execute("UPDATE task_runs SET status='failed',finished_at=?,elapsed_ms=?,error_code=? WHERE run_id=? AND status='running'", (_iso(now), _elapsed(row["started_at"], now), code, row["run_id"]))

    @staticmethod
    def _end_attempt(connection: sqlite3.Connection, job: sqlite3.Row, now: datetime, status: str, error_code: str | None, analysis_id: str | None = None) -> None:
        connection.execute(
            "UPDATE task_attempts SET status=?,finished_at=?,elapsed_ms=?,error_code=?,result_analysis_id=? WHERE job_id=? AND total_attempt=? AND status='running'",
            (status, _iso(now), _elapsed(job["started_at"], now), error_code, analysis_id, job["job_id"], job["total_attempt"]),
        )

    def _recover(self, connection: sqlite3.Connection, now: datetime) -> None:
        expired = connection.execute("SELECT * FROM task_jobs WHERE status='running' AND (lease_until IS NULL OR lease_until<=?)", (_iso(now),)).fetchall()
        for job in expired:
            self._end_unfinished_runs(connection, job, now, "lease_expired")
            self._end_attempt(connection, job, now, "failed", "lease_expired")
            exhausted = job["attempt"] >= job["max_attempts"]
            connection.execute(
                "UPDATE task_jobs SET status=?,updated_at=?,finished_at=?,available_at=?,lease_until=NULL,worker_id=NULL,error_code='lease_expired' WHERE job_id=?",
                ("failed" if exhausted else "pending", _iso(now), _iso(now) if exhausted else None, _iso(now), job["job_id"]),
            )

    def claim(self, worker_id: str, lease_seconds: float = 120, mode: str | None = None) -> dict | None:
        _identifier(worker_id, "worker_id")
        duration = _lease(lease_seconds)
        if mode is not None and mode not in MODES:
            raise ValueError("Automatic job mode must be demo_rules or agent")
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            now = _now()
            self._recover(connection, now)
            query = "SELECT * FROM task_jobs WHERE status='pending' AND available_at<=? AND attempt<max_attempts"
            params: list[Any] = [_iso(now)]
            if mode is not None:
                query += " AND mode=?"
                params.append(mode)
            job = connection.execute(query + " ORDER BY created_at ASC,rowid ASC LIMIT 1", params).fetchone()
            if job is None:
                return None
            connection.execute(
                "UPDATE task_jobs SET status='running',attempt=attempt+1,total_attempt=total_attempt+1,updated_at=?,started_at=?,finished_at=NULL,lease_until=?,worker_id=?,error_code=NULL,result_analysis_id=NULL WHERE job_id=?",
                (_iso(now), _iso(now), _iso(now + timedelta(seconds=duration)), worker_id, job["job_id"]),
            )
            claimed = connection.execute("SELECT * FROM task_jobs WHERE job_id=?", (job["job_id"],)).fetchone()
            connection.execute(
                "INSERT INTO task_attempts(attempt_id,job_id,attempt,total_attempt,worker_id,status,started_at) VALUES(?,?,?,?,?,'running',?)",
                (uuid4().hex, claimed["job_id"], claimed["attempt"], claimed["total_attempt"], worker_id, _iso(now)),
            )
        return dict(claimed)

    def heartbeat(self, job_id: str, worker_id: str, lease_seconds: float = 120) -> bool:
        _identifier(job_id, "job_id")
        _identifier(worker_id, "worker_id")
        duration = _lease(lease_seconds)
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            now = _now()
            cursor = connection.execute(
                "UPDATE task_jobs SET lease_until=?,updated_at=? WHERE job_id=? AND worker_id=? AND status='running' AND lease_until>?",
                (_iso(now + timedelta(seconds=duration)), _iso(now), job_id, worker_id, _iso(now)),
            )
        return cursor.rowcount == 1

    def finish(self, job_id: str, worker_id: str, status: str, result_analysis_id: str | None = None, error_code: str | None = None) -> bool:
        _identifier(job_id, "job_id")
        _identifier(worker_id, "worker_id")
        if status not in FINAL_STATUSES:
            raise ValueError("finish requires a terminal job status")
        _error(error_code)
        if result_analysis_id is not None:
            _identifier(result_analysis_id, "result_analysis_id")
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            now = _now()
            job = self._owned(connection, job_id, worker_id, now)
            if job is None:
                return False
            if result_analysis_id is not None:
                try:
                    analysis = connection.execute("SELECT event_id FROM analyses WHERE analysis_id=?", (result_analysis_id,)).fetchone()
                except sqlite3.OperationalError:
                    analysis = None
                if analysis is None or analysis["event_id"] != job["event_id"]:
                    raise ValueError("Result analysis must exist and belong to the job event")
            self._end_unfinished_runs(connection, job, now, error_code or "job_finished_before_run")
            self._end_attempt(connection, job, now, status, error_code, result_analysis_id)
            connection.execute(
                "UPDATE task_jobs SET status=?,updated_at=?,finished_at=?,lease_until=NULL,worker_id=NULL,error_code=?,result_analysis_id=? WHERE job_id=?",
                (status, _iso(now), _iso(now), error_code, result_analysis_id, job_id),
            )
        return True

    def fail(self, job_id: str, worker_id: str, error_code: str, retryable: bool = True, result_analysis_id: str | None = None) -> bool:
        _identifier(job_id, "job_id")
        _identifier(worker_id, "worker_id")
        if _error(error_code) is None or type(retryable) is not bool:
            raise ValueError("fail requires an error code and boolean retryable")
        if result_analysis_id is not None:
            _identifier(result_analysis_id, "result_analysis_id")
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            now = _now()
            job = self._owned(connection, job_id, worker_id, now)
            if job is None:
                return False
            if result_analysis_id is not None:
                try:
                    analysis = connection.execute("SELECT event_id FROM analyses WHERE analysis_id=?", (result_analysis_id,)).fetchone()
                except sqlite3.OperationalError:
                    analysis = None
                if analysis is None or analysis["event_id"] != job["event_id"]:
                    raise ValueError("Result analysis must exist and belong to the job event")
            self._end_unfinished_runs(connection, job, now, error_code)
            self._end_attempt(connection, job, now, "failed", error_code, result_analysis_id)
            retry = retryable and job["attempt"] < job["max_attempts"]
            available = now + timedelta(seconds=min(60, 2 ** (job["attempt"] - 1))) if retry else now
            connection.execute(
                "UPDATE task_jobs SET status=?,updated_at=?,finished_at=?,available_at=?,lease_until=NULL,worker_id=NULL,error_code=?,result_analysis_id=? WHERE job_id=?",
                ("pending" if retry else "failed", _iso(now), None if retry else _iso(now), _iso(available), error_code, result_analysis_id, job_id),
            )
        return True

    def retry(self, job_id: str) -> bool:
        """Explicitly grant a fresh budget; previous attempts/runs stay intact."""
        _identifier(job_id, "job_id")
        with closing(self._connect()) as connection, connection:
            timestamp = _iso(_now())
            cursor = connection.execute(
                "UPDATE task_jobs SET status='pending',attempt=0,updated_at=?,started_at=NULL,finished_at=NULL,available_at=?,lease_until=NULL,worker_id=NULL,error_code=NULL,result_analysis_id=NULL WHERE job_id=? AND status IN ('failed','deferred')",
                (timestamp, timestamp, job_id),
            )
        return cursor.rowcount == 1

    def get_job(self, job_id: str) -> dict | None:
        _identifier(job_id, "job_id")
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT * FROM task_jobs WHERE job_id=?", (job_id,)).fetchone()
        return dict(row) if row else None

    def resolve_approval(self, job_id: str) -> bool:
        """Complete a waiting job after every local policy proposal was reviewed."""
        from ai_soc.policy_store import _resolve_approval

        _identifier(job_id, "job_id")
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            return _resolve_approval(connection, job_id, _iso(_now()))

    def list_jobs(self, limit: int | None = 200, status: str | None = None) -> list[dict]:
        _limit(limit)
        if status is not None and status not in JOB_STATUSES:
            raise ValueError("Unknown job status")
        query, params = "SELECT * FROM task_jobs", []
        if status is not None:
            query += " WHERE status=?"
            params.append(status)
        query += " ORDER BY created_at DESC,rowid DESC"
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)
        with closing(self._connect()) as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def counts(self) -> dict[str, int]:
        counts = dict.fromkeys(JOB_STATUSES, 0)
        with closing(self._connect()) as connection:
            for row in connection.execute("SELECT status,COUNT(*) AS count FROM task_jobs GROUP BY status"):
                counts[row["status"]] = row["count"]
        return {**counts, "total": sum(counts.values())}

    def start_run(self, job_id: str, worker_id: str, agent_name: str, input_data: Any, model: str | None = None) -> str:
        _identifier(job_id, "job_id")
        _identifier(worker_id, "worker_id")
        _identifier(agent_name, "agent_name")
        if model is not None:
            _identifier(model, "model")
        serialized = _json(input_data)
        run_id = uuid4().hex
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            now = _now()
            job = self._owned(connection, job_id, worker_id, now)
            if job is None:
                raise ValueError("Worker does not own an active job lease")
            connection.execute(
                "INSERT INTO task_runs(run_id,job_id,agent_name,attempt,total_attempt,worker_id,model,status,input_data,created_at,started_at) VALUES(?,?,?,?,?,?,?,'running',?,?,?)",
                (run_id, job_id, agent_name, job["attempt"], job["total_attempt"], worker_id, model, serialized, _iso(now), _iso(now)),
            )
        return run_id

    def finish_run(self, run_id: str, status: str, output_data: Any = None, error_code: str | None = None, tool_trace: list | None = None) -> bool:
        _identifier(run_id, "run_id")
        if status not in RUN_FINAL_STATUSES:
            raise ValueError("finish_run requires a terminal run status")
        _error(error_code)
        if tool_trace is not None and not isinstance(tool_trace, list):
            raise ValueError("tool_trace must be a list")
        output = _json(output_data)
        trace = _json(tool_trace if tool_trace is not None else [])
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            now = _now()
            run = connection.execute("SELECT * FROM task_runs WHERE run_id=? AND status='running'", (run_id,)).fetchone()
            if run is None:
                return False
            job = self._owned(connection, run["job_id"], run["worker_id"], now)
            if job is None or job["total_attempt"] != run["total_attempt"]:
                return False
            connection.execute(
                "UPDATE task_runs SET status=?,output_data=?,error_code=?,tool_trace=?,finished_at=?,elapsed_ms=? WHERE run_id=?",
                (status, output, error_code, trace, _iso(now), _elapsed(run["started_at"], now), run_id),
            )
        return True

    def list_runs(self, job_id: str | None = None, agent_name: str | None = None, limit: int | None = 200) -> list[dict]:
        _limit(limit)
        clauses, params = [], []
        for key, value in (("job_id", job_id), ("agent_name", agent_name)):
            if value is not None:
                _identifier(value, key)
                clauses.append(key + "=?")
                params.append(value)
        query = "SELECT * FROM task_runs"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY started_at DESC,rowid DESC"
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)
        with closing(self._connect()) as connection:
            rows = connection.execute(query, params).fetchall()
        result = []
        for row in rows:
            entry = dict(row)
            for field in ("input_data", "output_data", "tool_trace"):
                entry[field] = json.loads(entry[field]) if entry[field] is not None else None
            result.append(entry)
        return result

    def add_handoff(self, job_id: str, from_run_id: str, to_run_id: str, payload: Any) -> str:
        for field, value in (("job_id", job_id), ("from_run_id", from_run_id), ("to_run_id", to_run_id)):
            _identifier(value, field)
        if from_run_id == to_run_id:
            raise ValueError("A handoff requires two different runs")
        serialized = _json(payload)
        handoff_id = hashlib.sha256(_json([job_id, from_run_id, to_run_id]).encode("utf-8")).hexdigest()
        with closing(self._connect()) as connection, connection:
            rows = connection.execute("SELECT job_id,total_attempt FROM task_runs WHERE run_id IN (?,?)", (from_run_id, to_run_id)).fetchall()
            if len(rows) != 2 or any(row["job_id"] != job_id for row in rows) or rows[0]["total_attempt"] != rows[1]["total_attempt"]:
                raise ValueError("Handoff runs must belong to the same job and attempt")
            connection.execute(
                "INSERT INTO task_handoffs(handoff_id,job_id,from_run_id,to_run_id,payload,created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(job_id,from_run_id,to_run_id) DO NOTHING",
                (handoff_id, job_id, from_run_id, to_run_id, serialized, _iso(_now())),
            )
        return handoff_id

    def list_handoffs(self, job_id: str) -> list[dict]:
        _identifier(job_id, "job_id")
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT h.*,f.agent_name AS from_agent,t.agent_name AS to_agent FROM task_handoffs h JOIN task_runs f ON f.run_id=h.from_run_id JOIN task_runs t ON t.run_id=h.to_run_id WHERE h.job_id=? ORDER BY h.created_at,h.rowid",
                (job_id,),
            ).fetchall()
        return [{**dict(row), "payload": json.loads(row["payload"])} for row in rows]

    def set_state(self, key: str, value: Any) -> None:
        _identifier(key, "key")
        serialized = _json(value)
        with closing(self._connect()) as connection, connection:
            connection.execute("INSERT INTO task_state(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at", (key, serialized, _iso(_now())))

    def get_state(self, key: str, default: Any = None) -> Any:
        _identifier(key, "key")
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT value FROM task_state WHERE key=?", (key,)).fetchone()
        return json.loads(row["value"]) if row else default

    def touch_worker(self, worker_id: str) -> bool:
        """Refresh liveness without overwriting a concurrent current-job update."""
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT value FROM task_state WHERE key='worker'").fetchone()
            state = json.loads(row["value"]) if row else {}
            if state.get("worker_id") != worker_id or state.get("status") == "stopped":
                return False
            timestamp = _iso(_now())
            state["heartbeat_at"] = timestamp
            connection.execute("UPDATE task_state SET value=?,updated_at=? WHERE key='worker'", (_json(state), timestamp))
        return True

    def metrics(self, since: datetime | None = None) -> dict[str, Any]:
        """Actual jobs and attempts in a UTC window, never tool calls as tasks.

        Starts use started_at; terminal counts and durations use finished_at.
        Retry totals retain expired/crashed/previous manually retried attempts.
        Tool counts include traces recorded on runs finished in the window.
        """
        from ai_soc.specialists import actual_tool_calls

        now = _now()
        start = since if since is not None else now - timedelta(hours=24)
        lower, upper = _iso(start), _iso(now)
        if start > now:
            raise ValueError("Metrics since must not be in the future")
        with closing(self._connect()) as connection:
            jobs_created = connection.execute("SELECT COUNT(*) FROM task_jobs WHERE created_at>=? AND created_at<=?", (lower, upper)).fetchone()[0]
            jobs_failed = connection.execute("SELECT COUNT(*) FROM task_jobs WHERE status='failed' AND finished_at>=? AND finished_at<=?", (lower, upper)).fetchone()[0]
            jobs_completed = connection.execute("SELECT COUNT(*) FROM task_jobs WHERE status='completed' AND finished_at>=? AND finished_at<=?", (lower, upper)).fetchone()[0]
            attempts = connection.execute("SELECT * FROM task_attempts WHERE started_at<=? AND (started_at>=? OR finished_at>=?)", (upper, lower, lower)).fetchall()
            runs = connection.execute("SELECT * FROM task_runs WHERE started_at<=? AND (started_at>=? OR finished_at>=?)", (upper, lower, lower)).fetchall()
        started = [row for row in attempts if lower <= row["started_at"] <= upper]
        finished = [row for row in attempts if row["finished_at"] is not None and lower <= row["finished_at"] <= upper]
        run_starts = [row for row in runs if lower <= row["started_at"] <= upper]
        run_ends = [row for row in runs if row["finished_at"] is not None and lower <= row["finished_at"] <= upper]

        def mean(rows: list) -> float | None:
            values = [row["elapsed_ms"] for row in rows if row["elapsed_ms"] is not None]
            return sum(values) / len(values) if values else None

        agents = {}
        for name in sorted({row["agent_name"] for row in runs}):
            subset = [row for row in run_ends if row["agent_name"] == name]
            agents[name] = {"runs": sum(row["agent_name"] == name for row in run_starts), **{status: sum(row["status"] == status for row in subset) for status in RUN_FINAL_STATUSES}, "mean_duration_ms": mean(subset)}
        traces = [item for row in run_ends for item in json.loads(row["tool_trace"]) if isinstance(item, dict)]
        # Use the same dispatch discriminator as the specialists and control UI.
        # Persisted arbitrary JSON must not crash aggregation on malformed fields.
        calls = [item for item in traces
                 if isinstance(item.get("tool"), str) and isinstance(item.get("status"), str)
                 and (item.get("status") != "rejected" or isinstance(item.get("error"), str))
                 and actual_tool_calls([item])]
        completed = sum(row["status"] == "completed" for row in finished)
        return {
            "since": lower, "as_of": upper, "jobs_created": jobs_created,
            "jobs_completed": jobs_completed,
            "jobs_failed": jobs_failed,
            "attempts_started": len(started), "attempts_finished": len(finished),
            **{f"attempts_{status}": sum(row["status"] == status for row in finished) for status in FINAL_STATUSES},
            "retry_attempts": sum(row["total_attempt"] > 1 for row in started),
            "mean_attempt_duration_ms": mean(finished),
            "runs_started": len(run_starts), "runs_completed": sum(row["status"] == "completed" for row in run_ends),
            "runs_failed": sum(row["status"] == "failed" for row in run_ends),
            "mean_run_duration_ms": mean(run_ends),
            "completion_rate": completed / len(finished) if finished else None,
            "tool_calls": len(calls), "tool_calls_failed": sum(row.get("status") in ("failed", "error", "rejected") for row in calls),
            "agents": agents,
        }
