"""Local policy proposals and self-declared human reviews, never deployment."""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ai_soc.models import AnalysisResult, Event


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _id(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or len(value) > 256 or any(ord(char) < 32 for char in value):
        raise ValueError("A nonempty identifier of at most 256 characters is required")
    return value


def completed_analysis(result: AnalysisResult) -> bool:
    if result.status == "completed":
        return True
    if result.status != "agent_unsupported_fallback":
        return False
    fallback = [item for item in result.tool_trace if isinstance(item, dict) and item.get("tool") == "plain_ollama_fallback"]
    return bool(fallback) and all(item.get("status") == "completed" for item in fallback)


def eligible_analysis(event: Event, result: AnalysisResult) -> bool:
    return (
        isinstance(event, Event) and isinstance(result, AnalysisResult)
        and result.event_id == event.event_id and result.source_ip == event.source_ip
        and event.source_ip is not None and event.timestamp is not None
        and completed_analysis(result) and result.classification != "deferred"
        and type(result.confidence) in (int, float) and math.isfinite(result.confidence)
        and 0 <= result.confidence <= 1 and bool(result.evidence)
        and all(isinstance(item, str) and item.strip() for item in result.evidence)
    )


def _resolve_approval(connection: sqlite3.Connection, job_id: str, timestamp: str) -> bool:
    """Run inside the caller's transaction; preserve attempt/run audit statuses."""
    try:
        counts = connection.execute("SELECT COUNT(*) AS total,SUM(approval_status='pending') AS pending FROM policy_proposals WHERE job_id=?", (job_id,)).fetchone()
    except sqlite3.OperationalError:
        return False
    if counts["total"] == 0 or counts["pending"]:
        return False
    cursor = connection.execute("UPDATE task_jobs SET status='completed',updated_at=?,finished_at=? WHERE job_id=? AND status='awaiting_approval'", (timestamp, timestamp, job_id))
    return cursor.rowcount == 1


class PolicyStore:
    def __init__(self, path: str | Path):
        if str(path) == ":memory:":
            raise ValueError("PolicyStore requires a persistent SQLite file path")
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection, connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS policy_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    analysis_id TEXT NOT NULL,
                    proposal TEXT NOT NULL,
                    approval_status TEXT NOT NULL DEFAULT 'pending' CHECK(approval_status IN ('pending','approved','rejected')),
                    applied INTEGER NOT NULL DEFAULT 0 CHECK(applied=0),
                    reviewer TEXT,
                    review_note TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    reviewed_at TEXT
                );
                CREATE INDEX IF NOT EXISTS policy_proposals_job ON policy_proposals(job_id,created_at);
                CREATE TABLE IF NOT EXISTS policy_reviews (
                    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    proposal_id TEXT NOT NULL UNIQUE REFERENCES policy_proposals(proposal_id),
                    from_status TEXT NOT NULL CHECK(from_status='pending'),
                    to_status TEXT NOT NULL CHECK(to_status IN ('approved','rejected')),
                    reviewer TEXT NOT NULL,
                    note TEXT NOT NULL,
                    reviewed_at TEXT NOT NULL
                );
            """)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def close(self) -> None:
        """No persistent connections are held."""

    def __enter__(self) -> PolicyStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def save(self, job_id: str, event: Event, result: AnalysisResult, proposal: dict[str, Any]) -> str:
        _id(job_id)
        _id(event.event_id)
        _id(result.analysis_id)
        if not eligible_analysis(event, result):
            raise ValueError("Policy proposals require a completed, matching analysis with evidence")
        if not isinstance(proposal, dict):
            raise ValueError("Policy proposal must be an object")
        if "applied" in proposal and proposal["applied"] is not False:
            raise ValueError("A policy proposal cannot declare itself applied")
        if proposal.get("approval_status") not in (None, "pending", "pending_admin_review") or proposal.get("reviewer") is not None:
            raise ValueError("A proposal cannot approve itself or declare a reviewer")
        payload = {**proposal, "applied": False, "synthetic": event.synthetic, "source": event.source}
        try:
            serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
            if len(serialized.encode("utf-8")) > 262_144:
                raise ValueError("too large")
        except (TypeError, ValueError, RecursionError):
            raise ValueError("Policy proposal must be finite JSON of at most 256 KB") from None
        proposal_id = hashlib.sha256((job_id + "\n" + serialized).encode("utf-8")).hexdigest()
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                job = connection.execute("SELECT event_id FROM task_jobs WHERE job_id=?", (job_id,)).fetchone()
                analysis = connection.execute("SELECT payload FROM analyses WHERE analysis_id=?", (result.analysis_id,)).fetchone()
                stored_event = connection.execute("SELECT payload FROM events WHERE event_id=?", (event.event_id,)).fetchone()
            except sqlite3.OperationalError:
                raise ValueError("Persist the job, event, and analysis before proposing a policy") from None
            if job is None or analysis is None or stored_event is None or job["event_id"] != event.event_id:
                raise ValueError("Policy proposal must refer to a stored matching job, event, and analysis")
            persisted = AnalysisResult.model_validate_json(analysis["payload"])
            persisted_event = Event.model_validate_json(stored_event["payload"])
            if not eligible_analysis(persisted_event, persisted):
                raise ValueError("Stored analysis is not eligible for a policy proposal")
            if any(getattr(persisted, field) != getattr(result, field) for field in ("event_id", "source_ip", "classification", "status", "confidence", "evidence")):
                raise ValueError("Policy proposal does not match the saved analysis")
            if persisted_event.source != event.source or persisted_event.synthetic != event.synthetic:
                raise ValueError("Policy proposal provenance does not match the stored event")
            timestamp = _now()
            connection.execute(
                "INSERT INTO policy_proposals(proposal_id,job_id,event_id,analysis_id,proposal,created_at,updated_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(proposal_id) DO NOTHING",
                (proposal_id, job_id, event.event_id, result.analysis_id, serialized, timestamp, timestamp),
            )
        return proposal_id

    @staticmethod
    def _view(row: sqlite3.Row) -> dict[str, Any]:
        return {**dict(row), "proposal": json.loads(row["proposal"]), "applied": False, "reviewer_identity": "self_declared_not_authenticated"}

    def list_proposals(self, job_id: str | None = None, limit: int | None = None) -> list[dict]:
        if limit is not None and (type(limit) is not int or limit < 1):
            raise ValueError("limit must be a positive integer or None")
        query, params = "SELECT * FROM policy_proposals", []
        if job_id is not None:
            _id(job_id)
            query += " WHERE job_id=?"
            params.append(job_id)
        query += " ORDER BY created_at DESC,rowid DESC"
        if limit is not None:
            query += " LIMIT ?"
            params.append(limit)
        with closing(self._connect()) as connection:
            rows = connection.execute(query, params).fetchall()
        return [self._view(row) for row in rows]

    def get_proposal(self, proposal_id: str) -> dict | None:
        _id(proposal_id)
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT * FROM policy_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
        return self._view(row) if row else None

    def review(self, proposal_id: str, decision: str, reviewer: str, note: str) -> bool:
        _id(proposal_id)
        if decision not in ("approved", "rejected"):
            raise ValueError("Review decision must be approved or rejected")
        if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer.strip()) > 100 or any(ord(char) < 32 for char in reviewer):
            raise ValueError("A self-declared reviewer name of 1 through 100 characters is required")
        if not isinstance(note, str) or len(note) > 2000 or "\x00" in note:
            raise ValueError("Review note must be a string of at most 2000 characters")
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT job_id,approval_status FROM policy_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
            if row is None or row["approval_status"] != "pending":
                return False
            timestamp = _now()
            connection.execute("UPDATE policy_proposals SET approval_status=?,reviewer=?,review_note=?,updated_at=?,reviewed_at=? WHERE proposal_id=? AND approval_status='pending'", (decision, reviewer.strip(), note.strip(), timestamp, timestamp, proposal_id))
            connection.execute("INSERT INTO policy_reviews(proposal_id,from_status,to_status,reviewer,note,reviewed_at) VALUES(?,'pending',?,?,?,?)", (proposal_id, decision, reviewer.strip(), note.strip(), timestamp))
            _resolve_approval(connection, row["job_id"], timestamp)
        return True

    def list_review_history(self, proposal_id: str) -> list[dict]:
        _id(proposal_id)
        with closing(self._connect()) as connection:
            rows = connection.execute("SELECT * FROM policy_reviews WHERE proposal_id=? ORDER BY history_id", (proposal_id,)).fetchall()
        return [dict(row) for row in rows]
