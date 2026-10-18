from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import sqlite3
from types import SimpleNamespace
from xml.etree import ElementTree

import pytest

from ai_soc.models import AnalysisResult, Event
from ai_soc.policy_review import review_policy
from ai_soc.policy_store import PolicyStore
from ai_soc.storage import Repository
from ai_soc.task_store import TaskStore


def prepared(tmp_path, classification="attack", result_changes=None, stats_changes=None):
    path = tmp_path / "soc.db"
    event = Event(event_id="event-policy", timestamp=datetime.now(timezone.utc) - timedelta(minutes=1), source_ip="198.51.100.23", rule_id="5710", rule_level=5, outcome="failure", category="ssh", raw={"data": {"srcip": "198.51.100.23"}}, synthetic=True, source="sample")
    stats = {"source_ip": event.source_ip, "as_of": event.timestamp.isoformat(), "rule_counts": {"5710": 12}, "windows": {"1h": {"login_failures": 12, "max_events_5m": 12}}}
    stats.update(stats_changes or {})
    values = dict(event_id=event.event_id, source_ip=event.source_ip, classification=classification, confidence=0.8, severity="high", summary="Review observed repeated rule detections", evidence=["statistics.rule_counts.5710=12"], recommended_actions=["Review observed evidence"], related_rule_ids=["5710"], statistics=stats)
    values.update(result_changes or {})
    result = AnalysisResult(**values)
    with Repository(path) as repository:
        repository.insert_events([event])
        repository.save_analysis(result)
    tasks = TaskStore(path)
    tasks.enqueue([event.event_id])
    job = tasks.claim("policy-worker")
    service = SimpleNamespace(policies=PolicyStore(path), tasks=tasks)
    return service, event, result, job


def generic_proposal(**extra):
    return {"kind": "alert_noise_review", "rationale": ["Review repeated observations"], "expected_impact": {"estimated": True, "summary": "Qualitative estimate, not measured"}, "applied": False, **extra}


def test_attack_generates_scoped_xml_preview_without_old_risk_proposal_or_apply(tmp_path):
    service, event, result, job = prepared(tmp_path)
    output = review_policy(service, event, result, job["job_id"])
    assert output["status"] == "awaiting_approval"
    assert output["observed_rule_counts"] == {"5710": 12}
    assert output["applied"] is False
    assert output["tool_trace"] == []
    assert output["expected_impact"]["estimated"] is True
    assert "추정" in output["expected_impact"]["summary"]
    assert any("전체 규칙" in text for text in output["limitations"])
    stored = service.policies.get_proposal(output["proposal_id"])
    assert stored["approval_status"] == "pending"
    assert stored["proposal"]["kind"] == "detection_review"
    assert stored["proposal"]["scope"]["source_ip"] == event.source_ip
    assert ElementTree.fromstring(stored["proposal"]["rule_xml"]).tag == "group"
    assert stored["proposal"]["xml_preview"]["applied"] is False
    with sqlite3.connect(tmp_path / "soc.db") as connection:
        assert connection.execute("SELECT name FROM sqlite_master WHERE name='risk_proposals'").fetchone() is None


@pytest.mark.parametrize("classification", ["normal", "false_positive"])
def test_normal_or_false_positive_recommends_scoped_review_without_global_disable(classification, tmp_path):
    service, event, result, job = prepared(tmp_path, classification)
    output = review_policy(service, event, result, job["job_id"])
    assert output["status"] == "awaiting_approval"
    proposal = service.policies.get_proposal(output["proposal_id"])["proposal"]
    assert proposal["kind"] == "alert_noise_review"
    assert proposal["rule_xml"] is None
    assert any("승인 자료" in text for text in proposal["recommendations"])
    assert any("전역 경보 억제는 제안하지 않습니다" in text for text in proposal["recommendations"])
    assert proposal["expected_impact"]["estimated"] is True
    assert "측정하지 않았습니다" in proposal["expected_impact"]["summary"]


@pytest.mark.parametrize("changes", [{"classification": "deferred"}, {"status": "timeout"}, {"status": "unsupported_evidence"}, {"evidence": []}, {"event_id": "other"}, {"source_ip": "192.0.2.5"}])
def test_ineligible_analysis_only_recommends_evidence_collection(changes, tmp_path):
    service, event, result, job = prepared(tmp_path, result_changes=changes)
    output = review_policy(service, event, result, job["job_id"])
    assert output["status"] == "completed"
    assert output["reason"] == "analysis_not_eligible"
    assert output["proposal_id"] is None
    assert service.policies.list_proposals() == []
    assert output["recommendations"]


@pytest.mark.parametrize("changes,reason", [
    ({"source_ip": "192.0.2.10"}, "statistics_scope_mismatch"),
    ({"as_of": "2020-01-01T00:00:00Z"}, "statistics_scope_mismatch"),
    ({"rule_counts": {"5710": 4}}, "insufficient_repetition"),
    ({"rule_counts": {"5710": True}}, "invalid_rule_counts"),
    ({"rule_counts": {"5710": -1}}, "invalid_rule_counts"),
    ({"rule_counts": {"5710": "12"}}, "invalid_rule_counts"),
    ({"rule_counts": None}, "invalid_rule_counts"),
])
def test_scope_and_repetition_are_observed_not_invented(changes, reason, tmp_path):
    service, event, result, job = prepared(tmp_path, stats_changes=changes)
    output = review_policy(service, event, result, job["job_id"])
    assert output["status"] == "completed"
    assert output["reason"] == reason
    assert output["proposal_id"] is None


def test_attack_without_static_decoder_mapping_generates_review_without_xml(tmp_path):
    service, event, result, job = prepared(tmp_path)
    event.raw = {}
    output = review_policy(service, event, result, job["job_id"])
    assert output["status"] == "awaiting_approval"
    assert service.policies.get_proposal(output["proposal_id"])["proposal"]["rule_xml"] is None


def test_save_is_persistent_content_idempotent_and_provenance_is_application_owned(tmp_path):
    service, event, result, job = prepared(tmp_path)
    payload = generic_proposal(source="invented", synthetic=False)
    proposal_id = service.policies.save(job["job_id"], event, result, payload)
    payload["rationale"].append("caller mutation")
    again = service.policies.save(job["job_id"], event, result, generic_proposal(source="elsewhere", synthetic=False))
    assert again == proposal_id
    restored = PolicyStore(tmp_path / "soc.db")
    assert len(restored.list_proposals(job_id=job["job_id"], limit=None)) == 1
    row = restored.get_proposal(proposal_id)
    assert row["proposal"]["rationale"] == ["Review repeated observations"]
    assert row["proposal"]["source"] == "sample"
    assert row["proposal"]["synthetic"] is True
    assert row["applied"] is False
    assert row["reviewer"] is None
    assert restored.get_proposal("missing") is None


def test_all_reviews_resolve_waiting_job_atomically_but_preserve_attempt_audit(tmp_path):
    service, event, result, job = prepared(tmp_path)
    first = service.policies.save(job["job_id"], event, result, generic_proposal())
    second = service.policies.save(job["job_id"], event, result, generic_proposal(kind="detection_review"))
    assert service.tasks.finish(job["job_id"], "policy-worker", "awaiting_approval", result.analysis_id)
    assert service.policies.review(first, "approved", " Student A ", " reviewed scope ")
    assert service.tasks.get_job(job["job_id"])["status"] == "awaiting_approval"
    assert service.policies.review(second, "rejected", "Student B", "Needs more data")
    assert service.tasks.get_job(job["job_id"])["status"] == "completed"
    assert service.policies.get_proposal(first)["applied"] is False
    assert service.policies.get_proposal(second)["applied"] is False
    history = service.policies.list_review_history(first)
    assert len(history) == 1 and history[0]["to_status"] == "approved"
    assert history[0]["reviewer"] == "Student A"
    assert not service.policies.review(first, "rejected", "Other", "Overwrite")
    assert service.policies.list_review_history(first) == history
    metrics = service.tasks.metrics()
    assert metrics["jobs_completed"] == 1
    assert metrics["attempts_awaiting_approval"] == 1
    assert metrics["attempts_completed"] == 0
    assert service.policies.save(job["job_id"], event, result, generic_proposal()) == first
    assert service.policies.get_proposal(first)["approval_status"] == "approved"


def test_early_review_can_be_resolved_after_pipeline_sets_awaiting_state(tmp_path):
    service, event, result, job = prepared(tmp_path)
    proposal_id = service.policies.save(job["job_id"], event, result, generic_proposal())
    assert service.policies.review(proposal_id, "approved", "Student", "")
    assert service.tasks.get_job(job["job_id"])["status"] == "running"
    assert not service.tasks.resolve_approval(job["job_id"])
    assert service.tasks.finish(job["job_id"], "policy-worker", "awaiting_approval", result.analysis_id)
    assert service.tasks.resolve_approval(job["job_id"])
    assert service.tasks.get_job(job["job_id"])["status"] == "completed"
    assert not service.tasks.resolve_approval(job["job_id"])


def test_concurrent_reviews_allow_only_one_final_decision(tmp_path):
    service, event, result, job = prepared(tmp_path)
    proposal_id = service.policies.save(job["job_id"], event, result, generic_proposal())
    with ThreadPoolExecutor(max_workers=2) as executor:
        decisions = list(executor.map(lambda choice: service.policies.review(proposal_id, choice, "Student", ""), ["approved", "rejected"]))
    assert decisions.count(True) == decisions.count(False) == 1
    assert len(service.policies.list_review_history(proposal_id)) == 1
    assert service.policies.get_proposal(proposal_id)["reviewer_identity"] == "self_declared_not_authenticated"


@pytest.mark.parametrize("changes", [{"applied": True}, {"approval_status": "approved"}, {"reviewer": "model"}, {"score": float("nan")}])
def test_self_approval_and_invalid_payloads_rejected(changes, tmp_path):
    service, event, result, job = prepared(tmp_path)
    with pytest.raises(ValueError):
        service.policies.save(job["job_id"], event, result, generic_proposal(**changes))
    assert service.policies.list_proposals() == []


def test_save_requires_real_matching_persisted_records(tmp_path):
    service, event, result, job = prepared(tmp_path)
    with pytest.raises(ValueError, match="matching"):
        service.policies.save("missing", event, result, generic_proposal())
    changed = result.model_copy(update={"classification": "normal"})
    with pytest.raises(ValueError, match="saved analysis"):
        service.policies.save(job["job_id"], event, changed, generic_proposal())


@pytest.mark.parametrize("decision,reviewer,note", [("pending", "Student", ""), ("approved", " ", ""), ("rejected", "x" * 101, ""), ("approved", "Name\nspoof", ""), ("approved", "Student", "x" * 2001)])
def test_invalid_review_never_changes_pending_proposal(decision, reviewer, note, tmp_path):
    service, event, result, job = prepared(tmp_path)
    proposal_id = service.policies.save(job["job_id"], event, result, generic_proposal())
    with pytest.raises(ValueError):
        service.policies.review(proposal_id, decision, reviewer, note)
    assert service.policies.get_proposal(proposal_id)["approval_status"] == "pending"
    assert service.policies.list_review_history(proposal_id) == []


def test_applied_true_rejected_by_database_constraint(tmp_path):
    service, event, result, job = prepared(tmp_path)
    proposal_id = service.policies.save(job["job_id"], event, result, generic_proposal())
    with sqlite3.connect(tmp_path / "soc.db") as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE policy_proposals SET applied=1 WHERE proposal_id=?", (proposal_id,))
    assert service.policies.get_proposal(proposal_id)["applied"] is False
