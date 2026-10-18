from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import sqlite3

import pytest

from ai_soc.alerts import RiskStore
from ai_soc.models import AnalysisResult, Event
from ai_soc.storage import Repository


def event(identifier="event-one", level=10):
    return Event(event_id=identifier, timestamp=datetime(2026, 10, 15, tzinfo=timezone.utc), source_ip="198.51.100.23", rule_id="5710", rule_level=level, category="ssh", source="sample", synthetic=True)


def analysis(observation=None, **changes):
    observation = observation or event()
    values = dict(event_id=observation.event_id, source_ip=observation.source_ip, classification="attack", confidence=0.8, severity="high", summary="Repeated authentication failures require review", evidence=["statistics.login_failures=24"], recommended_actions=["Review authentication evidence"], related_rule_ids=["5710"])
    values.update(changes)
    return AnalysisResult(**values)


def proposal(**changes):
    return {"status": "ready", "rule_xml": '<group name="local,sshd,"><rule id="100101" level="10"><if_matched_sid>5710</if_matched_sid><same_source_ip /><description>Test proposal</description></rule></group>', "rationale": "Observed repeated authentication failures", **changes}


def prepared(tmp_path, result_changes=None):
    path = tmp_path / "soc.db"
    observed = event()
    result = analysis(observed, **(result_changes or {}))
    with Repository(path) as repository:
        repository.insert_events([observed])
        repository.save_analysis(result)
    return RiskStore(path), observed, result


def test_rule_and_analysis_alerts_persist_dedup_and_keep_separate_kinds(tmp_path):
    store = RiskStore(tmp_path / "soc.db")
    observed = event()
    result = analysis(observed)
    assert store.record_events([observed, observed]) == 1
    assert store.record_events([observed]) == 0
    alert_id = store.record_analysis(observed, result)
    assert alert_id is not None
    assert store.record_analysis(observed, analysis(observed, confidence=0.9)) == alert_id
    restored = RiskStore(tmp_path / "soc.db").list_alerts()
    assert len(restored) == 2
    assert {row["kind"] for row in restored} == {"wazuh_high_level", "analysis_attack"}
    attack = next(row for row in restored if row["kind"] == "analysis_attack")
    assert attack["analysis_id"] == result.analysis_id
    assert attack["confidence"] == 0.8
    assert all(row["source"] == "sample" and row["synthetic"] is True for row in restored)
    assert all(row["status"] == "open" and row["acknowledged_at"] is None for row in restored)
    assert all(datetime.fromisoformat(row["created_at"]).tzinfo == timezone.utc for row in restored)


@pytest.mark.parametrize("level,expected", [(None, 0), (0, 0), (9, 0), (10, 1), (13, 1), (14, 1), (16, 1)])
def test_rule_level_threshold_and_severity(level, expected, tmp_path):
    store = RiskStore(tmp_path / "soc.db")
    assert store.record_events([event(level=level)]) == expected
    if expected:
        assert store.list_alerts()[0]["severity"] == ("critical" if level >= 14 else "high")


@pytest.mark.parametrize("invalid", [True, 10.0, "10", -1, 17])
def test_invalid_bypassed_model_rule_levels_rejected(invalid, tmp_path):
    store = RiskStore(tmp_path / "soc.db")
    bad = event().model_copy(update={"rule_level": invalid})
    with pytest.raises(ValueError, match="rule_level"):
        store.record_events([event("valid"), bad])
    assert store.list_alerts() == []  # A bad batch cannot leave partial alerts.


@pytest.mark.parametrize("confidence,expected", [(0.0, False), (0.699999, False), (0.7, True), (1.0, True)])
def test_attack_confidence_threshold(confidence, expected, tmp_path):
    store = RiskStore(tmp_path / "soc.db")
    assert (store.record_analysis(event(), analysis(confidence=confidence)) is not None) is expected


@pytest.mark.parametrize("changes", [
    {"classification": "normal"}, {"classification": "false_positive"},
    {"classification": "deferred"}, {"status": "timeout"},
    {"status": "unsupported_evidence"}, {"evidence": []}, {"evidence": [" "]},
    {"status": "agent_unsupported_fallback", "tool_trace": []},
    {"status": "agent_unsupported_fallback", "tool_trace": [{"tool": "plain_ollama_fallback", "status": "timeout"}]},
])
def test_error_deferred_incomplete_and_unverified_fallback_never_attack_alert(changes, tmp_path):
    store = RiskStore(tmp_path / "soc.db")
    assert store.record_analysis(event(), analysis(**changes)) is None
    assert store.list_alerts() == []


@pytest.mark.parametrize("confidence", [float("nan"), float("inf"), True, "0.9", -1, 2])
def test_invalid_bypassed_model_confidences_do_not_alert(confidence, tmp_path):
    store = RiskStore(tmp_path / "soc.db")
    invalid = analysis().model_copy(update={"confidence": confidence})
    assert store.record_analysis(event(), invalid) is None


def test_valid_plain_model_fallback_can_generate_attack_alert(tmp_path):
    store = RiskStore(tmp_path / "soc.db")
    result = analysis(mode="ollama", status="agent_unsupported_fallback", tool_trace=[{"tool": "plain_ollama_fallback", "status": "completed"}])
    assert store.record_analysis(event(), result) is not None


@pytest.mark.parametrize("change", [{"event_id": "different"}, {"source_ip": "192.0.2.1"}])
def test_mismatched_analysis_identity_rejected(change, tmp_path):
    store = RiskStore(tmp_path / "soc.db")
    with pytest.raises(ValueError, match="does not match"):
        store.record_analysis(event(), analysis(**change))
    assert store.list_alerts() == []


def test_acknowledge_persists_once_and_keeps_audit(tmp_path):
    store = RiskStore(tmp_path / "soc.db")
    store.record_events([event()])
    alert_id = store.list_alerts()[0]["alert_id"]
    assert store.acknowledge(alert_id) is True
    assert store.acknowledge(alert_id) is False
    assert store.acknowledge("missing") is False
    restored = RiskStore(tmp_path / "soc.db").list_alerts()[0]
    assert restored["status"] == "acknowledged"
    assert restored["history"] == [{"action": "acknowledged", "timestamp": restored["acknowledged_at"]}]
    store.record_events([event()])
    assert store.list_alerts()[0]["status"] == "acknowledged"


def test_proposals_persist_dedup_and_preserve_first_analysis(tmp_path):
    store, observed, result = prepared(tmp_path)
    preview = proposal(source="model-invented", synthetic=False)
    proposal_id = store.save_proposal(observed.event_id, result.analysis_id, preview)
    preview["rule_xml"] = "caller mutation"
    stored = RiskStore(tmp_path / "soc.db").get_proposal(proposal_id)
    assert stored["event_id"] == observed.event_id
    assert stored["analysis_id"] == result.analysis_id
    assert stored["approval_status"] == "pending"
    assert stored["applied"] is False
    assert stored["reviewer"] is None
    assert stored["proposal"]["source"] == "sample"
    assert stored["proposal"]["synthetic"] is True
    assert stored["proposal"]["rule_xml"] == proposal()["rule_xml"]
    second = analysis(observed)
    with Repository(tmp_path / "soc.db") as repository:
        repository.save_analysis(second)
    assert store.save_proposal(observed.event_id, second.analysis_id, proposal(rationale="new wording")) == proposal_id
    assert len(store.list_proposals()) == 1
    assert store.get_proposal(proposal_id)["analysis_id"] == result.analysis_id
    assert store.get_proposal("missing") is None


@pytest.mark.parametrize("status", ["approved", "rejected"])
def test_local_review_is_final_audited_and_never_applied(status, tmp_path):
    store, observed, result = prepared(tmp_path)
    proposal_id = store.save_proposal(observed.event_id, result.analysis_id, proposal())
    assert store.list_review_history(proposal_id) == []
    reviewed = store.review_proposal(proposal_id, status, "  Student reviewer  ", " Inspect collision and test offline. ")
    assert reviewed["approval_status"] == status
    assert reviewed["reviewer"] == "Student reviewer"
    assert reviewed["review_note"] == "Inspect collision and test offline."
    assert reviewed["applied"] is False
    assert reviewed["proposal"]["applied"] is False
    assert reviewed["reviewer_identity"] == "self_declared_not_authenticated"
    restored = RiskStore(tmp_path / "soc.db")
    assert restored.get_proposal(proposal_id) == reviewed
    history = restored.list_review_history(proposal_id)
    assert len(history) == 1
    assert history[0]["from_status"] == "pending"
    assert history[0]["to_status"] == status
    assert history[0]["reviewer"] == reviewed["reviewer"]
    assert history[0]["reviewed_at"] == reviewed["reviewed_at"]
    with pytest.raises(ValueError, match="already been reviewed"):
        restored.review_proposal(proposal_id, "approved", "Other reviewer", "Overwrite")
    assert restored.list_review_history(proposal_id) == history
    assert store.save_proposal(observed.event_id, result.analysis_id, proposal()) == proposal_id
    assert store.get_proposal(proposal_id) == reviewed


def test_concurrent_review_allows_exactly_one_final_transition(tmp_path):
    store, observed, result = prepared(tmp_path)
    proposal_id = store.save_proposal(observed.event_id, result.analysis_id, proposal())

    def review(status):
        try:
            return store.review_proposal(proposal_id, status, status + " reviewer", "")["approval_status"]
        except ValueError:
            return "already_reviewed"

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(review, ["approved", "rejected"]))
    assert outcomes.count("already_reviewed") == 1
    assert len(store.list_review_history(proposal_id)) == 1
    assert store.get_proposal(proposal_id)["applied"] is False


@pytest.mark.parametrize("changes", [
    {"status": "draft"}, {"rule_xml": ""}, {"rule_xml": "<rule>"},
    {"rule_xml": "<unrelated />"}, {"rule_xml": '<!DOCTYPE rule [<!ENTITY unsafe "value">]><rule>&unsafe;</rule>'},
    {"rule_xml": "x" * 65537}, {"applied": True}, {"approval_status": "approved"},
    {"reviewer": "the model"}, {"event_id": "different"}, {"analysis_id": "different"},
])
def test_invalid_or_self_approved_rule_preview_rejected(changes, tmp_path):
    store, observed, result = prepared(tmp_path)
    with pytest.raises(ValueError):
        store.save_proposal(observed.event_id, result.analysis_id, proposal(**changes))
    assert store.list_proposals() == []


@pytest.mark.parametrize("changes", [{"status": "timeout"}, {"classification": "deferred"}, {"evidence": []}])
def test_failed_or_deferred_analysis_cannot_create_proposals(changes, tmp_path):
    store, observed, result = prepared(tmp_path, changes)
    with pytest.raises(ValueError, match="completed analysis"):
        store.save_proposal(observed.event_id, result.analysis_id, proposal())


def test_proposal_requires_persisted_matching_event_and_analysis(tmp_path):
    store, observed, result = prepared(tmp_path)
    with pytest.raises(ValueError, match="Persist"):
        store.save_proposal("missing", result.analysis_id, proposal())
    other = event("other")
    with Repository(tmp_path / "soc.db") as repository:
        repository.insert_events([other])
    with pytest.raises(ValueError, match="does not match"):
        store.save_proposal(other.event_id, result.analysis_id, proposal())
    standalone = RiskStore(tmp_path / "standalone.db")
    with pytest.raises(ValueError, match="Persist"):
        standalone.save_proposal(observed.event_id, result.analysis_id, proposal())


@pytest.mark.parametrize("status,reviewer,note", [
    ("pending", "student", ""), ("approved", "", ""), ("approved", "   ", ""),
    ("approved", "name\nspoof", ""), ("approved", "x" * 101, ""),
    ("approved", "student", "x" * 2001), ("approved", "student", None),
])
def test_invalid_reviews_do_not_change_pending_state(status, reviewer, note, tmp_path):
    store, observed, result = prepared(tmp_path)
    proposal_id = store.save_proposal(observed.event_id, result.analysis_id, proposal())
    with pytest.raises(ValueError):
        store.review_proposal(proposal_id, status, reviewer, note)
    assert store.get_proposal(proposal_id)["approval_status"] == "pending"
    assert store.list_review_history(proposal_id) == []


def test_database_constraint_prevents_applied_true(tmp_path):
    store, observed, result = prepared(tmp_path)
    proposal_id = store.save_proposal(observed.event_id, result.analysis_id, proposal())
    with sqlite3.connect(tmp_path / "soc.db") as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE risk_proposals SET applied=1 WHERE proposal_id=?", (proposal_id,))
    assert store.get_proposal(proposal_id)["applied"] is False
