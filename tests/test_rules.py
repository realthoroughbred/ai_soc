from datetime import datetime, timedelta, timezone
from xml.etree import ElementTree as ET

import pytest

from ai_soc.models import Event
from ai_soc.rules import propose_detection_rule


def inputs():
    event = Event(event_id="e", timestamp=datetime(2026, 10, 15, tzinfo=timezone.utc), source_ip="198.51.100.23", rule_id="5710", rule_level=5, outcome="failure", source="sample", synthetic=True, raw={"data": {"srcip": "198.51.100.23"}})
    stats = {"as_of": event.timestamp.isoformat(), "source_ip": event.source_ip,
             "windows": {"1h": {"login_failures": 25, "max_events_5m": 25}}, "rule_counts": {"5710": 25}}
    return event, stats


def test_preview_uses_observed_parent_and_is_never_applied(tmp_path):
    event, stats = inputs()
    proposal = propose_detection_rule(event, stats)
    assert proposal["status"] == "ready"
    root = ET.fromstring(proposal["rule_xml"])
    rule = root.find("rule")
    assert rule.findtext("if_matched_sid") == "5710"
    assert rule.find("same_srcip") is not None
    assert 100000 <= int(rule.attrib["id"]) <= 120000
    assert proposal["applied"] is False
    assert proposal["synthetic"] is True
    assert proposal["validation_status"] == "xml_structure_only"
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("change", [
    {"source_ip": None}, {"timestamp": None}, {"rule_id": "5710</if_matched_sid>"},
    {"rule_id": "0"}, {"rule_level": 0}, {"rule_level": None},
    {"raw": {"data": {"win": {"eventdata": {"ipAddress": "198.51.100.23"}}}}},
])
def test_unknown_or_unsafe_inputs_never_produce_xml(change):
    event, stats = inputs()
    proposal = propose_detection_rule(event.model_copy(update=change), stats)
    assert proposal["status"] == "insufficient_evidence"
    assert proposal["rule_xml"] is None


def test_normal_and_insufficient_patterns_are_not_rule_candidates():
    event, stats = inputs()
    assert propose_detection_rule(event.model_copy(update={"outcome": "success"}), stats)["status"] == "not_applicable"
    stats["windows"]["1h"]["login_failures"] = 4
    assert propose_detection_rule(event, stats)["rule_xml"] is None


def test_wrong_scope_and_time_rejected_known_id_collision_avoided():
    event, stats = inputs()
    assert propose_detection_rule(event, {**stats, "source_ip": "192.0.2.1"})["rule_xml"] is None
    assert propose_detection_rule(event, {**stats, "as_of": (event.timestamp + timedelta(seconds=1)).isoformat()})["rule_xml"] is None
    stats["rule_counts"]["100100"] = 1
    assert propose_detection_rule(event, stats)["candidate_rule_id"] == 100101
