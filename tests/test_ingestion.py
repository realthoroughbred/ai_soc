import json
from datetime import datetime, timezone

import pytest

from ai_soc.ingestion import ingest_jsonl, normalize_event
from ai_soc.sample import generate_samples
from ai_soc.storage import Repository


def alert():
    return {
        "timestamp": "2026-10-15T12:00:00+09:00",
        "agent": {"id": "001", "ip": "192.0.2.200"},
        "rule": {"id": 5710, "level": "5", "description": "SSH failed login", "groups": ["sshd", "authentication_failed"]},
        "data": {"srcip": "198.51.100.23", "dstip": "192.0.2.200", "srcuser": "root"},
        "full_log": "SYNTHETIC TEST failure",
    }


def test_linux_normalization_and_utc():
    event = normalize_event(alert())
    assert event.timestamp == datetime(2026, 10, 15, 3, tzinfo=timezone.utc)
    assert event.source_ip == "198.51.100.23"
    assert event.destination_ip == "192.0.2.200"
    assert event.agent_id == "001"
    assert event.rule_id == "5710"
    assert event.rule_level == 5
    assert event.category == "ssh"
    assert event.username == "root"
    assert event.outcome == "failure"
    assert not event.normalization_warnings


def test_windows_nested_fields():
    event = normalize_event({
        "agent": {"id": "002", "ip": "192.0.2.201"},
        "rule": {"id": "60106", "level": 3},
        "data": {"win": {"system": {"eventID": "4624", "systemTime": "2026-10-15T03:00:00.000Z", "message": "SYNTHETIC Windows logon"}, "eventdata": {"ipAddress": "2001:db8::5", "targetUserName": "Student"}}},
    })
    assert event.source_ip == "2001:db8::5"
    assert event.destination_ip is None  # The reporting agent is not assumed to be the destination.
    assert event.username == "Student"
    assert event.outcome == "success"
    assert event.category == "authentication"
    assert event.timestamp.tzinfo == timezone.utc


def test_exact_payload_identity_survives_wrapper_and_key_order():
    raw = alert()
    normal = normalize_event(raw)
    wrapped = normalize_event({"_index": "wazuh-alerts", "_id": "upstream", "_source": dict(reversed(list(raw.items())))}, source="indexer")
    assert normal.event_id == wrapped.event_id
    assert normal.raw == wrapped.raw
    changed = dict(raw, full_log="A distinct event")
    assert normalize_event(changed).event_id != normal.event_id


@pytest.mark.parametrize("invalid", ["not-an-ip", ["1.2.3.4"], {}, 123, "0.0.0.0", "::"])
def test_invalid_ips_stay_missing(invalid):
    event = normalize_event({"data": {"srcip": invalid}})
    assert event.source_ip is None
    assert any(item.startswith("source_ip:") for item in event.normalization_warnings)


@pytest.mark.parametrize("timestamp", [None, "not-a-date", "2026-10-15T12:00:00", [], True])
def test_missing_invalid_naive_timestamps_not_fabricated(timestamp):
    event = normalize_event({"timestamp": timestamp})
    assert event.timestamp is None
    assert any(item.startswith("timestamp:") for item in event.normalization_warnings)


@pytest.mark.parametrize("level", [-1, 17, "high", 5.5, True, {}, []])
def test_invalid_rule_levels_not_inferred_from_description(level):
    event = normalize_event({"rule": {"level": level, "description": "CRITICAL attack"}})
    assert event.rule_level is None
    assert any(item.startswith("rule_level:") for item in event.normalization_warnings)


def test_malformed_optional_fields_do_not_crash():
    event = normalize_event({"category": [], "rule": {"groups": {}}, "test_marker": {}, "full_log": {}, "timestamp": {}})
    assert event.category == "unknown"
    assert event.synthetic is False
    assert event.full_log == ""


def test_non_authentication_success_is_not_login_success():
    event = normalize_event({"category": "file_integrity", "outcome": "success"})
    assert event.outcome == "unknown"


def test_jsonl_errors_line_numbers_and_dedup(tmp_path):
    path = tmp_path / "alerts.jsonl"
    raw = json.dumps(alert())
    path.write_text("\ufeff" + raw + "\n" + raw + '\n\n{bad-json\n[]\n{"timestamp": NaN}\n', encoding="utf-8")
    with Repository(":memory:") as repository:
        counts = ingest_jsonl(path, repository)
        assert {key: counts[key] for key in ("inserted", "duplicates", "rejected")} == {"inserted": 1, "duplicates": 1, "rejected": 3}
        assert [error["line"] for error in counts["errors"]] == [4, 5, 6]
        assert repository.event_count() == 1
        assert ingest_jsonl(path, repository)["duplicates"] == 2


def test_samples_have_required_scenarios_and_do_not_overwrite(tmp_path):
    path = tmp_path / "samples.jsonl"
    now = datetime(2026, 10, 15, 3, tzinfo=timezone.utc)
    assert generate_samples(path, now) == path
    original = path.read_bytes()
    generate_samples(path, datetime(2027, 1, 1, tzinfo=timezone.utc))
    assert path.read_bytes() == original
    rows = [json.loads(line) for line in original.decode("utf-8").splitlines()]
    assert len(rows) == 73
    assert {row["scenario"] for row in rows} == {"normal_ssh", "ssh_brute_force", "off_hours_login", "event_burst", "approved_monitoring", "mixed_alerts", "insufficient_evidence"}
    assert all(row["synthetic"] and row["test_marker"] == "SYNTHETIC" for row in rows)
    assert all(normalize_event(row).timestamp <= now for row in rows)
    with Repository(":memory:") as repository:
        assert ingest_jsonl(path, repository, source="sample")["inserted"] == 73
        assert len(repository.list_events(source_ip="198.51.100.23")) == 24
        assert all(event.source == "sample" for event in repository.list_events())


def test_samples_deterministic_when_anchor_supplied(tmp_path):
    now = datetime(2026, 10, 15, tzinfo=timezone.utc)
    first = generate_samples(tmp_path / "a.jsonl", now)
    second = generate_samples(tmp_path / "b.jsonl", now)
    assert first.read_bytes() == second.read_bytes()
