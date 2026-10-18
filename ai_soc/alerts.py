"""Durable local alerts and human review records; no enforcement operations.

Reviewer names are self-declared labels, not authenticated identities. Review
history is append-only through this API, not a tamper-proof external audit log.
Approval records a local review decision only. ``applied`` is always False.
"""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from ai_soc.models import AnalysisResult, Event

MAX_XML_CHARACTERS = 65_536
MAX_PROPOSAL_BYTES = 262_144


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _identifier(value: str, name: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or len(value) > 256 or any(ord(character) < 32 for character in value):
        raise ValueError(f"{name} must be a nonempty identifier of at most 256 characters")
    return value


def _timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("Observation timestamps must include timezone")
    return value.astimezone(timezone.utc).isoformat()


def _digest(*parts: str) -> str:
    canonical = json.dumps(parts, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _completed(result: AnalysisResult) -> bool:
    if result.status == "completed":
        return True
    if result.status != "agent_unsupported_fallback":
        return False
    fallbacks = [entry for entry in result.tool_trace if isinstance(entry, dict) and entry.get("tool") == "plain_ollama_fallback"]
    return bool(fallbacks) and all(entry.get("status") == "completed" for entry in fallbacks)


def _validate_pair(event: Event, result: AnalysisResult) -> None:
    if not isinstance(event, Event) or not isinstance(result, AnalysisResult):
        raise ValueError("An Event and an AnalysisResult are required")
    _identifier(event.event_id, "event_id")
    _identifier(result.analysis_id, "analysis_id")
    if result.event_id != event.event_id:
        raise ValueError("Analysis event_id does not match the event")
    if result.source_ip != event.source_ip:
        raise ValueError("Analysis source_ip does not match the event")


def _has_valid_observations(event: Event, result: AnalysisResult) -> bool:
    return (
        event.source_ip is not None
        and event.timestamp is not None
        and event.timestamp.tzinfo is not None
        and result.timestamp.tzinfo is not None
        and isinstance(result.evidence, list)
        and bool(result.evidence)
        and all(isinstance(item, str) and bool(item.strip()) for item in result.evidence)
        and type(result.confidence) in (float, int)
        and math.isfinite(result.confidence)
        and 0 <= result.confidence <= 1
    )


class RiskStore:
    """Share the application's SQLite file using a short connection per call."""

    def __init__(self, path: str | Path):
        if str(path) == ":memory:":
            raise ValueError("RiskStore requires a persistent SQLite file path")
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection, connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS risk_alerts (
                    alert_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    kind TEXT NOT NULL CHECK(kind IN ('wazuh_high_level', 'analysis_attack')),
                    payload TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'acknowledged')),
                    created_at TEXT NOT NULL,
                    acknowledged_at TEXT,
                    UNIQUE(event_id, kind)
                );
                CREATE INDEX IF NOT EXISTS risk_alerts_created ON risk_alerts(created_at);
                CREATE TABLE IF NOT EXISTS risk_alert_actions (
                    action_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL REFERENCES risk_alerts(alert_id),
                    action TEXT NOT NULL CHECK(action = 'acknowledged'),
                    timestamp TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS risk_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    analysis_id TEXT NOT NULL,
                    proposal TEXT NOT NULL,
                    approval_status TEXT NOT NULL DEFAULT 'pending' CHECK(approval_status IN ('pending', 'approved', 'rejected')),
                    applied INTEGER NOT NULL DEFAULT 0 CHECK(applied = 0),
                    reviewer TEXT,
                    review_note TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    reviewed_at TEXT
                );
                CREATE INDEX IF NOT EXISTS risk_proposals_created ON risk_proposals(created_at);
                CREATE TABLE IF NOT EXISTS risk_proposal_reviews (
                    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    proposal_id TEXT NOT NULL UNIQUE REFERENCES risk_proposals(proposal_id),
                    from_status TEXT NOT NULL CHECK(from_status = 'pending'),
                    to_status TEXT NOT NULL CHECK(to_status IN ('approved', 'rejected')),
                    reviewer TEXT NOT NULL,
                    note TEXT NOT NULL,
                    reviewed_at TEXT NOT NULL
                );
            """)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    @staticmethod
    def _event_context(event: Event) -> dict[str, Any]:
        return {
            "event_id": event.event_id, "event_timestamp": _timestamp(event.timestamp),
            "source_ip": event.source_ip, "rule_id": event.rule_id,
            "rule_level": event.rule_level, "category": event.category,
            "synthetic": event.synthetic, "source": event.source,
        }

    @staticmethod
    def _insert_alert(connection: sqlite3.Connection, event: Event, kind: str, payload: dict[str, Any]) -> tuple[str, bool]:
        alert_id = _digest(event.event_id, kind)
        cursor = connection.execute(
            "INSERT INTO risk_alerts(alert_id,event_id,kind,payload,created_at) VALUES(?,?,?,?,?) ON CONFLICT(event_id,kind) DO NOTHING",
            (alert_id, event.event_id, kind, json.dumps(payload, ensure_ascii=False, allow_nan=False), _now()),
        )
        return alert_id, cursor.rowcount == 1

    def record_events(self, events: list[Event]) -> int:
        """Create one rule-level alert per event, independently of AI decisions."""
        inserted = 0
        with closing(self._connect()) as connection, connection:
            for event in events:
                if not isinstance(event, Event):
                    raise ValueError("record_events expects Event records")
                _identifier(event.event_id, "event_id")
                level = event.rule_level
                if level is None:
                    continue
                if type(level) is not int or not 0 <= level <= 16:
                    raise ValueError("rule_level must be an integer from 0 through 16")
                if level < 10:
                    continue
                payload = {
                    **self._event_context(event), "analysis_id": None,
                    "severity": "critical" if level >= 14 else "high",
                    "classification": None, "confidence": None,
                    "summary": "높은 Wazuh 탐지 레벨입니다. 규칙 경보이며 실제 침해 확정을 의미하지 않습니다.",
                    "evidence": [f"event.rule_level={level}"],
                    "mode": None,
                }
                _, created = self._insert_alert(connection, event, "wazuh_high_level", payload)
                inserted += int(created)
        return inserted

    def record_analysis(self, event: Event, result: AnalysisResult) -> str | None:
        """Persist the first valid high-confidence attack judgment for an event."""
        _validate_pair(event, result)
        if result.classification != "attack" or not _completed(result) or not _has_valid_observations(event, result) or result.confidence < 0.7:
            return None
        payload = {
            **self._event_context(event), "analysis_id": result.analysis_id,
            "severity": result.severity, "classification": result.classification,
            "confidence": result.confidence, "summary": result.summary,
            "evidence": list(result.evidence), "mode": result.mode,
            "analysis_status": result.status, "analysis_timestamp": _timestamp(result.timestamp),
        }
        with closing(self._connect()) as connection, connection:
            alert_id, _ = self._insert_alert(connection, event, "analysis_attack", payload)
        return alert_id

    def list_alerts(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as connection:
            rows = connection.execute("SELECT * FROM risk_alerts ORDER BY created_at DESC, alert_id ASC").fetchall()
            actions = connection.execute("SELECT alert_id, action, timestamp FROM risk_alert_actions ORDER BY action_id").fetchall()
        histories: dict[str, list[dict]] = {}
        for action in actions:
            histories.setdefault(action["alert_id"], []).append({"action": action["action"], "timestamp": action["timestamp"]})
        return [{
            **json.loads(row["payload"]), "alert_id": row["alert_id"],
            "event_id": row["event_id"], "kind": row["kind"], "status": row["status"],
            "created_at": row["created_at"], "acknowledged_at": row["acknowledged_at"],
            "history": histories.get(row["alert_id"], []),
        } for row in rows]

    def acknowledge(self, alert_id: str) -> bool:
        _identifier(alert_id, "alert_id")
        timestamp = _now()
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute("UPDATE risk_alerts SET status='acknowledged', acknowledged_at=? WHERE alert_id=? AND status='open'", (timestamp, alert_id))
            if cursor.rowcount != 1:
                return False
            connection.execute("INSERT INTO risk_alert_actions(alert_id, action, timestamp) VALUES(?, 'acknowledged', ?)", (alert_id, timestamp))
        return True

    @staticmethod
    def _proposal_payload(proposal: dict[str, Any], event_id: str, analysis_id: str) -> tuple[str, str]:
        if not isinstance(proposal, dict) or proposal.get("status") != "ready":
            raise ValueError("Only ready rule proposals can be saved")
        rule_xml = proposal.get("rule_xml")
        if not isinstance(rule_xml, str) or not rule_xml.strip() or len(rule_xml) > MAX_XML_CHARACTERS:
            raise ValueError("Proposal rule_xml must be a nonempty bounded XML string")
        rule_xml = rule_xml.strip()
        if "<!DOCTYPE" in rule_xml.upper() or "<!ENTITY" in rule_xml.upper():
            raise ValueError("Rule proposal XML must not declare entities or document types")
        try:
            root = ElementTree.fromstring(rule_xml)
        except (ElementTree.ParseError, ValueError):
            raise ValueError("Rule proposal XML is malformed") from None
        if root.tag not in {"rule", "group"} or not list(root.iter("rule")):
            raise ValueError("Rule proposal XML must contain a Wazuh rule or rule group")
        for field, expected in (("event_id", event_id), ("analysis_id", analysis_id)):
            if field in proposal and proposal[field] != expected:
                raise ValueError("Proposal identifiers do not match the selected analysis")
        if "applied" in proposal and proposal["applied"] is not False:
            raise ValueError("A rule proposal cannot declare itself applied")
        if proposal.get("approval_status") not in (None, "pending", "pending_admin_review"):
            raise ValueError("A rule proposal cannot approve or reject itself")
        if any(proposal.get(key) is not None for key in ("reviewer", "reviewed_at", "approved_by")):
            raise ValueError("Reviewer identity must be provided through local review")
        payload = {**proposal, "rule_xml": rule_xml, "applied": False, "approval_status": "pending"}
        try:
            serialized = json.dumps(payload, ensure_ascii=False, allow_nan=False)
        except (ValueError, TypeError, RecursionError):
            raise ValueError("Rule proposal must contain finite JSON data") from None
        if len(serialized.encode("utf-8")) > MAX_PROPOSAL_BYTES:
            raise ValueError("Rule proposal is too large")
        return rule_xml, serialized

    def save_proposal(self, event_id: str, analysis_id: str, proposal: dict[str, Any]) -> str:
        _identifier(event_id, "event_id")
        _identifier(analysis_id, "analysis_id")
        rule_xml, serialized = self._proposal_payload(proposal, event_id, analysis_id)
        proposal_id = _digest(event_id, rule_xml)
        with closing(self._connect()) as connection, connection:
            try:
                event_row = connection.execute("SELECT payload FROM events WHERE event_id=?", (event_id,)).fetchone()
                result_row = connection.execute("SELECT payload FROM analyses WHERE analysis_id=?", (analysis_id,)).fetchone()
            except sqlite3.OperationalError:
                raise ValueError("Persist the event and analysis before saving a proposal") from None
            if event_row is None or result_row is None:
                raise ValueError("Persist the event and analysis before saving a proposal")
            event = Event.model_validate_json(event_row["payload"])
            result = AnalysisResult.model_validate_json(result_row["payload"])
            _validate_pair(event, result)
            if result.analysis_id != analysis_id or event.event_id != event_id:
                raise ValueError("Stored records do not match proposal identifiers")
            if result.classification == "deferred" or not _completed(result) or not _has_valid_observations(event, result):
                raise ValueError("Rule proposals require a completed analysis with observed evidence")
            # Provenance is application-owned, not taken from a model preview.
            payload = json.loads(serialized)
            payload.update(source=event.source, synthetic=event.synthetic)
            timestamp = _now()
            connection.execute(
                "INSERT INTO risk_proposals(proposal_id,event_id,analysis_id,proposal,created_at,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(proposal_id) DO NOTHING",
                (proposal_id, event_id, analysis_id, json.dumps(payload, ensure_ascii=False, allow_nan=False), timestamp, timestamp),
            )
        return proposal_id

    @staticmethod
    def _proposal_view(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "proposal_id": row["proposal_id"], "event_id": row["event_id"],
            "analysis_id": row["analysis_id"], "proposal": json.loads(row["proposal"]),
            "approval_status": row["approval_status"], "applied": False,
            "reviewer": row["reviewer"], "review_note": row["review_note"],
            "created_at": row["created_at"], "updated_at": row["updated_at"],
            "reviewed_at": row["reviewed_at"], "reviewer_identity": "self_declared_not_authenticated",
        }

    def list_proposals(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as connection:
            rows = connection.execute("SELECT * FROM risk_proposals ORDER BY created_at DESC, proposal_id ASC").fetchall()
        return [self._proposal_view(row) for row in rows]

    def get_proposal(self, proposal_id: str) -> dict[str, Any] | None:
        _identifier(proposal_id, "proposal_id")
        with closing(self._connect()) as connection:
            row = connection.execute("SELECT * FROM risk_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
        return self._proposal_view(row) if row else None

    def review_proposal(self, proposal_id: str, status: str, reviewer: str, note: str) -> dict[str, Any]:
        _identifier(proposal_id, "proposal_id")
        if status not in ("approved", "rejected"):
            raise ValueError("Review status must be approved or rejected")
        if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer.strip()) > 100 or any(ord(character) < 32 for character in reviewer):
            raise ValueError("A self-declared reviewer name of 1 to 100 characters is required")
        if not isinstance(note, str) or len(note) > 2000 or "\x00" in note:
            raise ValueError("Review note must be a string of at most 2000 characters")
        reviewer, note = reviewer.strip(), note.strip()
        timestamp = _now()
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute("SELECT approval_status FROM risk_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
            if current is None:
                raise ValueError("Rule proposal was not found")
            if current["approval_status"] != "pending":
                raise ValueError("Rule proposal has already been reviewed")
            connection.execute(
                "UPDATE risk_proposals SET approval_status=?, reviewer=?, review_note=?, reviewed_at=?, updated_at=? WHERE proposal_id=? AND approval_status='pending'",
                (status, reviewer, note, timestamp, timestamp, proposal_id),
            )
            connection.execute(
                "INSERT INTO risk_proposal_reviews(proposal_id,from_status,to_status,reviewer,note,reviewed_at) VALUES(?,'pending',?,?,?,?)",
                (proposal_id, status, reviewer, note, timestamp),
            )
            row = connection.execute("SELECT * FROM risk_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
        return self._proposal_view(row)

    def list_review_history(self, proposal_id: str) -> list[dict[str, Any]]:
        _identifier(proposal_id, "proposal_id")
        with closing(self._connect()) as connection:
            rows = connection.execute("SELECT * FROM risk_proposal_reviews WHERE proposal_id=? ORDER BY history_id", (proposal_id,)).fetchall()
        return [dict(row) for row in rows]
