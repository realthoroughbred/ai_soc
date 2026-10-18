"""Normalize Wazuh alerts without inventing missing observations."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ai_soc.models import Event


def _lookup(record: dict[str, Any], *paths: str) -> Any:
    for path in paths:
        if path in record and record[path] not in (None, ""):
            return record[path]
        value: Any = record
        for component in path.split("."):
            if not isinstance(value, dict):
                value = None
                break
            value = value.get(component)
        if value is not None and value != "":
            return value
    return None


def _text(value: Any, field: str, warnings: list[str]) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        return str(value).strip() or None
    warnings.append(f"{field}: expected a string or integer")
    return None


def _ip(value: Any, field: str, warnings: list[str]) -> str | None:
    if value is None or value in ("", "-"):
        warnings.append(f"{field}: missing")
        return None
    if not isinstance(value, str):
        warnings.append(f"{field}: invalid IP address")
        return None
    try:
        parsed = ipaddress.ip_address(value.strip())
        if parsed.is_unspecified:
            warnings.append(f"{field}: unspecified IP address")
            return None
        return str(parsed)
    except ValueError:
        warnings.append(f"{field}: invalid IP address")
        return None


def _timestamp(value: Any, warnings: list[str]) -> datetime | None:
    if value is None or value == "":
        warnings.append("timestamp: missing")
        return None
    try:
        if isinstance(value, (float, int)) and not isinstance(value, bool):
            # Wazuh/Indexer exports may encode UNIX seconds or milliseconds.
            seconds = value / 1000 if abs(value) >= 100_000_000_000 else value
            return datetime.fromtimestamp(seconds, timezone.utc)
        if not isinstance(value, str):
            raise ValueError("unsupported type")
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            warnings.append("timestamp: timezone absent; value not assumed to be UTC")
            return None
        return parsed.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError, OSError):
        warnings.append("timestamp: invalid")
        return None


def canonical_payload(raw: dict[str, Any]) -> str:
    return json.dumps(raw, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def normalize_event(raw: dict[str, Any], source: str = "file") -> Event:
    """Accept a Wazuh alert or an Indexer hit containing ``_source``.

    Content-addressed IDs preserve distinct alerts even if upstream IDs are
    reused. Wrapper metadata is excluded so file and Indexer reads deduplicate.
    """
    if not isinstance(raw, dict):
        raise ValueError("Wazuh alert must be a JSON object")
    payload = raw.get("_source", raw)
    if not isinstance(payload, dict):
        raise ValueError("Indexer _source must be a JSON object")
    warnings: list[str] = []
    serialized = canonical_payload(payload)
    event_id = hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    groups = _lookup(payload, "rule.groups", "groups") or []
    if isinstance(groups, str):
        groups = [groups]
    if not isinstance(groups, list):
        warnings.append("rule.groups: expected a list")
        groups = []
    group_set = {str(group).lower() for group in groups if isinstance(group, str)}
    windows_id = str(_lookup(payload, "data.win.system.eventID", "data.win.system.eventId", "win.system.eventID", "event.code") or "")
    category = _text(_lookup(payload, "category", "event.category"), "category", warnings)
    if category is None:
        if group_set & {"sshd", "ssh"}:
            category = "ssh"
        elif windows_id in {"4624", "4625"} or any("authentication" in group for group in group_set):
            category = "authentication"
        elif group_set & {"syscheck", "fim", "file_integrity"}:
            category = "file_integrity"
        elif group_set & {"malware", "rootcheck", "virustotal"}:
            category = "malware"
        elif group_set & {"firewall", "ids", "network"}:
            category = "network"
        elif "windows" in group_set:
            category = "windows"
        else:
            category = "unknown"

    outcome = "unknown"
    if windows_id == "4625" or group_set & {"authentication_failed", "authentication_failure", "authentication_failures"}:
        outcome = "failure"
    elif windows_id == "4624" or "authentication_success" in group_set:
        outcome = "success"
    elif category in {"ssh", "authentication", "login"}:
        observed_outcome = _lookup(payload, "outcome", "event.outcome", "data.outcome")
        if observed_outcome in ("success", "failure"):
            outcome = observed_outcome

    level_value = _lookup(payload, "rule.level", "rule_level")
    level = None
    if level_value is not None:
        try:
            if isinstance(level_value, bool) or isinstance(level_value, (float, dict, list)):
                raise ValueError("not an integer")
            level = int(level_value)
            if not 0 <= level <= 16:
                raise ValueError("outside Wazuh levels")
        except (TypeError, ValueError):
            warnings.append("rule_level: expected an integer from 0 to 16")
            level = None
    else:
        warnings.append("rule_level: missing")
    description = _text(_lookup(payload, "rule.description", "rule_description"), "rule_description", warnings)
    full_log = _text(_lookup(payload, "full_log", "message", "data.win.system.message"), "full_log", warnings)
    source_ip = _ip(_lookup(payload, "data.srcip", "data.src_ip", "data.source_ip", "srcip", "src_ip", "source_ip", "source.ip", "data.win.eventdata.ipAddress", "data.win.eventdata.ipaddress", "data.win.eventdata.sourceAddress", "win.eventdata.ipAddress"), "source_ip", warnings)
    destination_ip = _ip(_lookup(payload, "data.dstip", "data.dst_ip", "data.destination_ip", "dstip", "dst_ip", "destination_ip", "destination.ip", "data.win.eventdata.destinationIp", "data.win.eventdata.destinationAddress"), "destination_ip", warnings)
    agent_id = _text(_lookup(payload, "agent.id", "agent_id"), "agent_id", warnings)
    rule_id = _text(_lookup(payload, "rule.id", "rule_id"), "rule_id", warnings)
    username = _text(_lookup(payload, "data.srcuser", "data.dstuser", "data.user", "username", "user.name", "data.win.eventdata.targetUserName", "data.win.eventdata.subjectUserName", "win.eventdata.targetUserName"), "username", warnings)
    if rule_id is None:
        warnings.append("rule_id: missing")
    if agent_id is None:
        warnings.append("agent_id: missing")
    synthetic = payload.get("synthetic") is True or payload.get("test_marker") in ("SYNTHETIC", "TEST")
    return Event(
        event_id=event_id,
        timestamp=_timestamp(_lookup(payload, "timestamp", "@timestamp", "data.win.system.systemTime"), warnings),
        source_ip=source_ip,
        destination_ip=destination_ip,
        agent_id=agent_id,
        rule_id=rule_id,
        rule_level=level,
        rule_description=description or "",
        category=category,
        full_log=full_log or "",
        username=username,
        outcome=outcome,
        source=source,
        synthetic=synthetic,
        raw=payload,
        normalization_warnings=warnings,
    )


def ingest_jsonl(path: str | Path, repository: Any, source: str = "file") -> dict[str, Any]:
    """Stream alerts into batches, reporting invalid lines without losing good ones."""
    result: dict[str, Any] = {"inserted": 0, "duplicates": 0, "rejected": 0, "errors": []}
    pending: list[Event] = []

    def flush() -> None:
        if pending:
            counts = repository.insert_events(pending)
            result["inserted"] += counts["inserted"]
            result["duplicates"] += counts["duplicates"]
            pending.clear()

    with Path(path).open("r", encoding="utf-8-sig") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                raw = json.loads(line, parse_constant=lambda value: (_ for _ in ()).throw(ValueError("non-finite JSON number")))
                pending.append(normalize_event(raw, source=source))
            except (ValueError, TypeError, RecursionError):
                result["rejected"] += 1
                # Never reflect the log line: it can contain credentials or control sequences.
                if len(result["errors"]) < 100:
                    result["errors"].append({"line": line_number, "error": "Invalid JSON object or unsupported alert structure"})
            if len(pending) >= 500:
                flush()
    flush()
    return result
