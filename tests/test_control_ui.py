from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from ai_soc.config import Settings
from ai_soc.control_ui import ROLES, worker_health
from ai_soc.models import AnalysisResult, Event, utc_now
from ai_soc.storage import Repository
from ai_soc.task_store import TaskStore


NOW = datetime(2026, 10, 18, 1, tzinfo=timezone.utc)
APP = Path(__file__).resolve().parents[1] / "app.py"


@pytest.fixture
def control(tmp_path, monkeypatch):
    settings = Settings(db_path=tmp_path / "control.db", report_dir=tmp_path / "reports",
                        sample_path=tmp_path / "samples.jsonl", ollama_model="configured-model:latest")
    events = [Event(event_id=f"ui-event-{index}", timestamp=utc_now() - timedelta(seconds=index),
                    source_ip=f"192.0.2.{index + 1}", category="ssh", rule_level=3,
                    rule_description=f"SYNTHETIC control event {index}", source="sample", synthetic=True)
              for index in range(3)]
    with Repository(settings.db_path) as repo:
        repo.insert_events(events)
    store = TaskStore(settings.db_path)
    for name, value in {"DATA_SOURCE": "sample", "DB_PATH": str(settings.db_path),
                        "REPORT_DIR": str(settings.report_dir), "SAMPLE_PATH": str(settings.sample_path),
                        "ANALYSIS_MODE": "demo_rules", "OLLAMA_MODEL": settings.ollama_model,
                        "MULTI_AGENT_ENABLED": "true", "POLL_SECONDS": "30"}.items():
        monkeypatch.setenv(name, value)

    def forbidden_network(*args, **kwargs):
        pytest.fail("Control-room rendering and local queue actions must not request a network")

    monkeypatch.setattr(httpx.Client, "send", forbidden_network)
    return settings, store, events


def open_control():
    app = AppTest.from_file(str(APP), default_timeout=30).run()
    assert not app.exception
    app.sidebar.radio(key="page").set_value("AI 에이전트 관제").run()
    assert not app.exception
    return app


def metric(app, label):
    return next(item.value for item in app.metric if item.label == label)


@pytest.mark.parametrize("state, online, reason", [
    ({}, False, "실행 기록 없음"),
    ({"status": "idle", "heartbeat_at": NOW.isoformat()}, True, "작업 대기"),
    ({"status": "running", "heartbeat_at": (NOW - timedelta(seconds=90)).isoformat()}, True, "처리 중"),
    ({"status": "running", "heartbeat_at": (NOW - timedelta(seconds=91)).isoformat()}, False, "만료"),
    ({"status": "stopped", "heartbeat_at": NOW.isoformat()}, False, "중지"),
    ({"status": "running", "heartbeat_at": NOW.replace(tzinfo=None).isoformat()}, False, "유효한"),
    ({"status": "running", "heartbeat_at": (NOW + timedelta(seconds=6)).isoformat()}, False, "시각 확인"),
])
def test_worker_health_distinguishes_actual_freshness_and_unknown(state, online, reason):
    result = worker_health(state, now=NOW, stale_after=90)
    assert result["online"] is online
    assert reason in result["reason"]


def test_empty_control_does_not_fabricate_activity_or_start_work(control):
    _, store, _ = control
    app = open_control()
    assert metric(app, "완료") == "0"
    assert metric(app, "완료 작업 (24h)") == "0"
    assert metric(app, "도구 호출 (24h)") == "0"
    assert metric(app, "평균 시도 시간") == "미집계"
    assert sum(item.value == "실행 기록 없음" for item in app.text) == len(ROLES)
    assert any("오프라인" in item.value for item in app.warning)
    before = store.counts()
    app.toggle(key="control_auto_refresh").set_value(True).run()
    app.button(key="control_refresh").click().run()
    assert not app.exception
    assert store.counts() == before
    assert store.list_runs() == []
    assert store.get_state("worker") is None


def test_actual_history_metrics_role_selection_tools_and_handoffs(control):
    _, store, events = control
    store.enqueue([events[0].event_id], mode="agent", model="recorded-model:7b")
    job = store.claim("test-worker")
    run_one = store.start_run(job["job_id"], "test-worker", "log_investigation", {"observed_event": events[0].event_id})
    store.finish_run(run_one, "completed", {"history_count": 2})
    run_two = store.start_run(job["job_id"], "test-worker", "threat_analysis", {"previous_run": run_one}, model="recorded-model:7b")
    store.add_handoff(job["job_id"], run_one, run_two, {"observed_history": 2})
    store.finish_run(run_two, "completed", {"summary": "<script>untrusted log text</script>", "classification": "deferred"},
                     tool_trace=[{"tool": "get_ip_history", "call_id": "observed-1", "status": "ok"},
                                 {"tool": "calculate_ip_statistics", "call_id": "observed-2", "status": "ok"},
                                 {"tool": "capabilities", "status": "ok"},
                                 {"tool": "get_ip_history", "call_id": "rejected-args", "status": "rejected", "error": "invalid_arguments"},
                                 {"tool": "unknown_tool", "call_id": "rejected-tool", "status": "rejected", "error": "unknown_tool"}])
    store.finish(job["job_id"], "test-worker", "completed")
    store.set_state("worker", {"worker_id": "test-worker", "heartbeat_at": utc_now().isoformat(), "status": "idle", "mode": "agent"})
    store.set_state("collection", {"last_attempt_at": utc_now().isoformat(), "last_success_at": utc_now().isoformat(),
                                   "status": "completed", "inserted": 3, "enqueued": 1})
    app = open_control()
    assert metric(app, "완료 작업 (24h)") == "1"
    assert metric(app, "도구 호출 (24h)") == "2"
    assert metric(app, "완료 역할 실행 (24h)") == "2"
    assert any("최근 기록: 완료" in item.value for item in app.text)
    assert any("recorded-model:7b" in item.value for item in app.text)
    app.button(key="control_role_threat_analysis").click().run()
    assert not app.exception
    assert app.selectbox(key="control_role_filter").value == "threat_analysis"
    assert app.selectbox(key="control_role_run").value == run_two
    assert any("저장된 도구 호출: 2건" in item.value for item in app.caption)
    assert any("Python (LLM 사용 안 함)" in item.value for item in app.text)
    assert any("자동 처리 설정: 활성" in item.value for item in app.info)
    assert any("<script>untrusted log text</script>" in item.value for item in app.json)
    assert any("observed_history" in item.value for item in app.json)
    assert not any(item.proto.allow_html for item in app.markdown)


def test_stale_worker_never_turns_persisted_running_record_into_live_status(control):
    _, store, events = control
    store.enqueue([events[0].event_id])
    job = store.claim("stale-worker", lease_seconds=300)
    store.start_run(job["job_id"], "stale-worker", "statistical_analysis", {})
    store.set_state("worker", {"worker_id": "stale-worker", "heartbeat_at": (utc_now() - timedelta(minutes=10)).isoformat(),
                               "status": "running", "current_job_id": job["job_id"], "mode": "demo_rules"})
    app = open_control()
    assert any("heartbeat 만료" in item.value for item in app.warning)
    assert any("현재 실행 확인 안 됨" in item.value for item in app.text)
    assert not any(item.value == "현재 실행 중" for item in app.text)
    assert store.get_job(job["job_id"])["status"] == "running"


def test_retry_preserves_mode_model_and_prior_history(control):
    _, store, events = control
    store.enqueue([events[0].event_id], mode="agent", model="original-model:7b", max_attempts=1)
    job = store.claim("failed-worker")
    run = store.start_run(job["job_id"], "failed-worker", "threat_analysis", {}, model="original-model:7b")
    store.finish_run(run, "failed", {"error": "timeout"}, error_code="timeout")
    store.finish(job["job_id"], "failed-worker", "failed", error_code="timeout")
    app = open_control()
    app.button(key="control_retry").click().run()
    assert not app.exception
    saved = store.get_job(job["job_id"])
    assert saved["status"] == "pending"
    assert saved["mode"] == "agent"
    assert saved["model"] == "original-model:7b"
    assert saved["attempt"] == 0
    assert saved["total_attempt"] == 1
    assert len(store.list_runs(job_id=job["job_id"])) == 1


def test_manual_enqueue_is_explicit_local_and_existing_event_is_not_reconfigured(control):
    _, store, events = control
    app = open_control()
    app.selectbox(key="control_enqueue_event").set_value(events[0].event_id).run()
    app.selectbox(key="control_enqueue_mode").set_value("agent").run()
    app.text_input(key="control_enqueue_model").set_value("selected-model:8b").run()
    assert store.counts()["total"] == 0
    app.button(key="control_enqueue").click().run()
    assert not app.exception
    saved = store.list_jobs()[0]
    assert saved["status"] == "pending"
    assert saved["mode"] == "agent"
    assert saved["model"] == "selected-model:8b"
    assert store.list_runs() == []
    app.selectbox(key="control_enqueue_mode").set_value("demo_rules").run()
    app.button(key="control_enqueue").click().run()
    assert not app.exception
    assert store.counts()["total"] == 1
    assert store.get_job(saved["job_id"])["model"] == "selected-model:8b"
    assert any("기존 방식과 모델" in item.value for item in app.success)


def test_disabled_mode_preserves_history_and_disables_local_mutations(control, monkeypatch):
    _, store, events = control
    store.enqueue([events[0].event_id])
    monkeypatch.setenv("MULTI_AGENT_ENABLED", "false")
    app = open_control()
    assert metric(app, "대기") == "1"
    assert app.button(key="control_enqueue").disabled
    assert any("비활성화" in item.value for item in app.warning)
    assert store.counts()["total"] == 1


def seed_policy(control):
    from ai_soc.policy_store import PolicyStore
    settings, tasks, events = control
    event = events[0]
    result = AnalysisResult(event_id=event.event_id, source_ip=event.source_ip,
                            classification="normal", confidence=0.8, severity="low", summary="SYNTHETIC review example",
                            evidence=["rule_level=3"], recommended_actions=["Review only"], related_rule_ids=[])
    with Repository(settings.db_path) as repo:
        repo.save_analysis(result)
    tasks.enqueue([event.event_id])
    job = tasks.claim("policy-ui-worker")
    run_id = tasks.start_run(job["job_id"], "policy-ui-worker", "policy_review", {"analysis_id": result.analysis_id})
    tasks.finish_run(run_id, "awaiting_approval", {"policy_requested": True, "mode": "python"})
    tasks.finish(job["job_id"], "policy-ui-worker", "awaiting_approval", result_analysis_id=result.analysis_id)
    policies = PolicyStore(settings.db_path)
    proposal = {
        "kind": "alert_noise_review", "observed_rule_counts": {"5715": 8}, "repeated_rules": {"5715": 8},
        "scope": {"source_ip": event.source_ip, "as_of": event.timestamp.isoformat()},
        "rationale": ["SYNTHETIC repeated rule observation"], "recommendations": ["Review the permitted monitoring task"],
        "expected_impact": {"estimated": True, "summary": "Potential reduction; not measured", "metrics_to_validate": ["alert volume"]},
        "limitations": ["No production approval is established"],
        "rule_xml": '<group name="review,"><rule id="100101" level="5"><description>Preview</description></rule></group>',
        "applied": False,
    }
    proposal_id = policies.save(job["job_id"], event, result, proposal)
    return job, event, result, policies, proposal_id


@pytest.mark.parametrize("decision", ["approved", "rejected"])
def test_policy_review_is_audited_and_does_not_apply_server_changes(control, decision):
    job, _, _, policies, proposal_id = seed_policy(control)
    _, tasks, _ = control
    app = open_control()
    assert any("추정" in item.value and "측정한 값이 아닙니다" in item.value for item in app.warning)
    assert any("실제 적용: False" in item.value for item in app.text)
    assert any("SYNTHETIC repeated rule observation" in item.value for item in app.text)
    assert any("<group" in item.value for item in app.code)
    app.text_input(key="control_policy_reviewer").set_value("Local Reviewer")
    app.text_area(key="control_policy_note_" + proposal_id).set_value("Review record only; no application.")
    app.radio(key="control_policy_decision_" + proposal_id).set_value(decision)
    next(button for button in app.button if button.label == "정책 검토 결과 저장").click().run()
    assert not app.exception
    saved = policies.get_proposal(proposal_id)
    assert saved["approval_status"] == decision
    assert saved["applied"] is False
    assert saved["reviewer_identity"] == "self_declared_not_authenticated"
    assert len(policies.list_review_history(proposal_id)) == 1
    assert tasks.get_job(job["job_id"])["status"] == "completed"
    assert any("실제 서버에는 적용하지 않았습니다" in item.value for item in app.success)


def test_history_filters_do_not_confuse_jobs_or_previous_attempts(control):
    _, store, events = control
    store.enqueue([events[0].event_id])
    first = store.claim("history-ui")
    first_run = store.start_run(first["job_id"], "history-ui", "threat_analysis", {})
    store.finish_run(first_run, "completed", {"mode": "demo_rules"})
    store.finish(first["job_id"], "history-ui", "completed")
    store.enqueue([events[1].event_id])
    second = store.claim("history-ui")
    second_run = store.start_run(second["job_id"], "history-ui", "threat_analysis", {})
    store.finish_run(second_run, "failed", {"error": "timeout"}, error_code="timeout")
    store.finish(second["job_id"], "history-ui", "failed", error_code="timeout")
    app = open_control()
    app.button(key="control_role_threat_analysis").click().run()
    app.selectbox(key="control_run_status").set_value("completed").run()
    assert not app.exception
    assert app.selectbox(key="control_role_run").value == first_run
    assert any("Python 데모" in item.value for item in app.text)
    app.selectbox(key="control_run_status").set_value("all").run()
    app.selectbox(key="control_run_job").set_value(second["job_id"]).run()
    assert app.selectbox(key="control_role_run").value == second_run
    assert any(item.label == "필터된 역할 실행 JSON" for item in app.get("download_button"))
    app.button(key="control_role_policy_review").click().run()
    assert not app.exception
    assert app.selectbox(key="control_run_job").value == "all"
    assert any("실행 기록 없음" in item.value for item in app.info)


def test_saved_report_download_uses_actual_matching_files_and_rejects_other_paths(control, tmp_path):
    from ai_soc.multi_reports import save_multi_report
    from ai_soc.service import SOCService
    job, event, result, _, _ = seed_policy(control)
    settings, tasks, _ = control
    with SOCService(settings) as service:
        paths = save_multi_report(service, event, result, job["job_id"])
    state = {"status": "completed", "analysis_id": result.analysis_id, "paths": paths}
    tasks.set_state("report_export:" + job["job_id"], state)
    app = open_control()
    labels = [item.label for item in app.get("download_button")]
    assert "통합 보고서 JSON" in labels
    assert "통합 보고서 MARKDOWN" in labels
    unrelated = tmp_path / "private-file.json"
    unrelated.write_text('{"not_a_report": true}', encoding="utf-8")
    tasks.set_state("report_export:" + job["job_id"], {**state, "paths": {"json": str(unrelated)}})
    app.button(key="control_refresh").click().run()
    assert not app.exception
    assert not any(item.label.startswith("통합 보고서 ") for item in app.get("download_button"))
    assert any("검증된 경로" in item.value for item in app.info)
