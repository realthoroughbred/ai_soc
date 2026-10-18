from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import sqlite3

import pytest

from ai_soc.models import AnalysisResult, Event
from ai_soc.storage import Repository
from ai_soc.task_store import TaskStore


@pytest.fixture
def clock(monkeypatch):
    value = {"now": datetime(2026, 10, 18, 2, tzinfo=timezone.utc)}
    monkeypatch.setattr("ai_soc.task_store._now", lambda: value["now"])
    return value


def prepared(tmp_path, count=3):
    path = tmp_path / "soc.db"
    with Repository(path) as repository:
        repository.insert_events([Event(event_id=f"event-{index}", source="sample", synthetic=True) for index in range(count)])
    return TaskStore(path)


def test_enqueue_persists_deduplicates_and_preserves_existing_mode(tmp_path):
    store = prepared(tmp_path)
    assert store.enqueue(["event-0", "event-0", "event-1"]) == 2
    assert store.enqueue(["event-0"], mode="agent", model="chosen") == 0
    restored = TaskStore(tmp_path / "soc.db")
    assert restored.counts() == {"pending": 2, "running": 0, "completed": 0, "failed": 0, "deferred": 0, "awaiting_approval": 0, "total": 2}
    assert all(job["mode"] == "demo_rules" for job in restored.list_jobs(limit=None))
    assert all(job["attempt"] == 0 for job in restored.list_jobs())
    with Repository(tmp_path / "soc.db") as repository:
        assert repository.event_count() == 3


def test_enqueue_missing_event_rolls_back_the_batch(tmp_path):
    store = prepared(tmp_path)
    with pytest.raises(ValueError, match="not stored"):
        store.enqueue(["event-0", "absent"])
    assert store.list_jobs() == []
    with pytest.raises(ValueError, match="Persist"):
        TaskStore(tmp_path / "empty.db").enqueue(["event-0"])


def test_concurrent_enqueue_and_claim_never_duplicate_event_or_ownership(tmp_path):
    store = prepared(tmp_path, 12)
    ids = [f"event-{index}" for index in range(12)]
    with ThreadPoolExecutor(max_workers=4) as executor:
        inserted = list(executor.map(lambda _: store.enqueue(ids), range(4)))
    assert sum(inserted) == 12
    with ThreadPoolExecutor(max_workers=4) as executor:
        claimed = list(executor.map(lambda index: store.claim(f"worker-{index}"), range(20)))
    jobs = [job for job in claimed if job]
    assert len(jobs) == 12
    assert len({job["job_id"] for job in jobs}) == 12
    assert store.counts()["running"] == 12
    assert all(job["attempt"] == job["total_attempt"] == 1 for job in jobs)


def test_claim_mode_filter_keeps_demo_worker_offline(tmp_path):
    store = prepared(tmp_path)
    store.enqueue(["event-0"], mode="agent", model="external-model")
    store.enqueue(["event-1"], mode="demo_rules")
    demo = store.claim("demo-worker", mode="demo_rules")
    assert demo["event_id"] == "event-1"
    assert store.claim("demo-worker", mode="demo_rules") is None
    assert store.claim("agent-worker", mode="agent")["event_id"] == "event-0"


def test_heartbeat_and_finish_require_current_unexpired_owner(tmp_path, clock):
    store = prepared(tmp_path)
    store.enqueue(["event-0"])
    job = store.claim("owner", lease_seconds=10)
    assert not store.heartbeat(job["job_id"], "other")
    assert not store.finish(job["job_id"], "other", "completed")
    clock["now"] += timedelta(seconds=8)
    assert store.heartbeat(job["job_id"], "owner", lease_seconds=10)
    assert datetime.fromisoformat(store.get_job(job["job_id"])["lease_until"]) == clock["now"] + timedelta(seconds=10)
    clock["now"] += timedelta(seconds=11)
    assert not store.heartbeat(job["job_id"], "owner")
    assert not store.finish(job["job_id"], "owner", "completed")
    assert not store.fail(job["job_id"], "owner", "timeout")


def test_expired_claim_recovers_unfinished_run_and_preserves_attempt_history(tmp_path, clock):
    store = prepared(tmp_path)
    store.enqueue(["event-0"], max_attempts=2)
    first = store.claim("crashed", lease_seconds=5)
    run_id = store.start_run(first["job_id"], "crashed", "analyst", {"event_id": "event-0"})
    clock["now"] += timedelta(seconds=6)
    second = store.claim("replacement", lease_seconds=5)
    assert second["job_id"] == first["job_id"]
    assert second["attempt"] == second["total_attempt"] == 2
    old_run = store.list_runs(first["job_id"])[0]
    assert old_run["status"] == "failed"
    assert old_run["error_code"] == "lease_expired"
    assert old_run["elapsed_ms"] == 6000
    assert not store.finish_run(run_id, "completed", {"late": True})
    assert not store.finish(first["job_id"], "crashed", "completed")
    clock["now"] += timedelta(seconds=6)
    assert store.claim("third") is None
    final = store.get_job(first["job_id"])
    assert final["status"] == "failed"
    assert final["error_code"] == "lease_expired"
    metrics = store.metrics()
    assert metrics["attempts_failed"] == 2
    assert metrics["jobs_failed"] == 1
    assert metrics["retry_attempts"] == 1


def test_bounded_backoff_and_manual_retry_retains_lifetime_attempts(tmp_path, clock):
    store = prepared(tmp_path)
    store.enqueue(["event-0"], max_attempts=2)
    job = store.claim("worker")
    first_run = store.start_run(job["job_id"], "worker", "analyst", {})
    clock["now"] += timedelta(seconds=2)
    assert store.fail(job["job_id"], "worker", "timeout")
    assert store.get_job(job["job_id"])["status"] == "pending"
    assert store.claim("worker") is None
    assert not store.retry(job["job_id"])
    clock["now"] += timedelta(seconds=1)
    second = store.claim("worker")
    assert second["attempt"] == 2
    assert store.fail(job["job_id"], "worker", "timeout")
    assert store.get_job(job["job_id"])["status"] == "failed"
    assert store.claim("worker") is None
    assert store.retry(job["job_id"])
    third = store.claim("worker")
    assert third["attempt"] == 1
    assert third["total_attempt"] == 3
    assert store.list_runs(job["job_id"])[0]["run_id"] == first_run
    assert store.list_runs(job["job_id"])[0]["status"] == "failed"
    assert store.finish(job["job_id"], "worker", "completed")
    assert not store.retry(job["job_id"])
    metrics = store.metrics()
    assert metrics["attempts_started"] == metrics["attempts_finished"] == 3
    assert metrics["attempts_failed"] == 2
    assert metrics["jobs_failed"] == 0
    assert metrics["jobs_completed"] == 1
    assert metrics["completion_rate"] == pytest.approx(1 / 3)


@pytest.mark.parametrize("status", ["completed", "failed", "deferred", "awaiting_approval"])
def test_finish_terminal_states_and_repeat_owner_guard(status, tmp_path):
    store = prepared(tmp_path)
    store.enqueue(["event-0"])
    job = store.claim("worker")
    assert store.finish(job["job_id"], "worker", status)
    restored = TaskStore(tmp_path / "soc.db").get_job(job["job_id"])
    assert restored["status"] == status
    assert restored["lease_until"] is None
    assert restored["finished_at"] is not None
    assert not store.finish(job["job_id"], "worker", "failed")
    assert store.retry(job["job_id"]) is (status in {"failed", "deferred"})


def test_nonretryable_error_finishes_immediately(tmp_path):
    store = prepared(tmp_path)
    store.enqueue(["event-0"], max_attempts=3)
    job = store.claim("worker")
    assert store.fail(job["job_id"], "worker", "invalid_model_output", retryable=False)
    assert store.get_job(job["job_id"])["status"] == "failed"
    assert store.claim("worker") is None


def test_result_analysis_must_match_job_event(tmp_path):
    store = prepared(tmp_path)
    store.enqueue(["event-0"])
    job = store.claim("worker")
    result = AnalysisResult(event_id="event-1", classification="deferred", confidence=0, severity="unknown", summary="Insufficient evidence", evidence=[], recommended_actions=[], related_rule_ids=[], source_ip=None)
    with Repository(tmp_path / "soc.db") as repository:
        repository.save_analysis(result)
    with pytest.raises(ValueError, match="belong"):
        store.finish(job["job_id"], "worker", "completed", result.analysis_id)
    result.event_id = "event-0"
    with Repository(tmp_path / "soc.db") as repository:
        repository.save_analysis(result)
    assert store.finish(job["job_id"], "worker", "deferred", result.analysis_id)
    assert store.get_job(job["job_id"])["result_analysis_id"] == result.analysis_id


def test_fail_retains_saved_report_reference_on_job_and_attempt(tmp_path, clock):
    store = prepared(tmp_path)
    store.enqueue(["event-0"], max_attempts=2)
    job = store.claim("worker")
    result = AnalysisResult(event_id="event-0", classification="deferred", confidence=0, severity="unknown", summary="Model timeout", evidence=[], recommended_actions=[], related_rule_ids=[], source_ip=None, status="timeout")
    with Repository(tmp_path / "soc.db") as repository:
        repository.save_analysis(result)
    assert store.fail(job["job_id"], "worker", "timeout", result_analysis_id=result.analysis_id)
    assert store.get_job(job["job_id"])["result_analysis_id"] == result.analysis_id
    with sqlite3.connect(tmp_path / "soc.db") as connection:
        assert connection.execute("SELECT result_analysis_id FROM task_attempts WHERE job_id=?", (job["job_id"],)).fetchone()[0] == result.analysis_id
    clock["now"] += timedelta(seconds=2)
    again = store.claim("worker")
    assert again["result_analysis_id"] is None
    with pytest.raises(ValueError, match="belong"):
        store.fail(job["job_id"], "worker", "timeout", result_analysis_id="missing")
    assert store.get_job(job["job_id"])["status"] == "running"
    assert store.fail(job["job_id"], "worker", "timeout", result_analysis_id=result.analysis_id)
    assert store.get_job(job["job_id"])["status"] == "failed"
    assert store.get_job(job["job_id"])["result_analysis_id"] == result.analysis_id


def test_run_handoff_json_and_metrics_distinguish_actual_jobs_from_tool_calls(tmp_path, clock):
    store = prepared(tmp_path)
    store.enqueue(["event-0"])
    job = store.claim("worker")
    first = store.start_run(job["job_id"], "worker", "classifier", {"observed": [1, 2]}, model="test-model")
    clock["now"] += timedelta(seconds=2)
    trace = [
        {"tool": "capabilities", "status": "ok"},
        {"tool": "get_ip_history", "call_id": "call_1", "status": "ok"},
        {"tool": "check_ip_reputation", "call_id": "call_2", "status": "error"},
        {"tool": "get_ip_history", "call_id": "call_3", "status": "rejected", "error": "tool_scope_violation"},
        {"tool": "get_ip_history", "status": "rejected", "error": "invalid_tool_arguments"},
    ]
    assert store.finish_run(first, "completed", {"classification": "attack"}, tool_trace=trace)
    assert not store.finish_run(first, "failed")
    second = store.start_run(job["job_id"], "worker", "reporter", {"from_run": first})
    transfer = {"classification": "attack", "evidence": ["fact"]}
    handoff = store.add_handoff(job["job_id"], first, second, transfer)
    assert store.add_handoff(job["job_id"], first, second, {"changed": True}) == handoff
    clock["now"] += timedelta(seconds=3)
    assert store.finish_run(second, "skipped", {"reason": "not_needed"})
    assert store.finish(job["job_id"], "worker", "completed")
    assert store.list_handoffs(job["job_id"])[0]["payload"] == transfer
    assert store.list_handoffs(job["job_id"])[0]["from_agent"] == "classifier"
    assert store.list_handoffs(job["job_id"])[0]["to_agent"] == "reporter"
    runs = store.list_runs(job["job_id"], agent_name="classifier", limit=None)
    assert len(runs) == 1 and runs[0]["input_data"] == {"observed": [1, 2]}
    assert runs[0]["output_data"] == {"classification": "attack"}
    assert runs[0]["tool_trace"] == trace
    assert runs[0]["elapsed_ms"] == 2000
    metrics = store.metrics()
    assert metrics["jobs_completed"] == 1
    assert metrics["runs_completed"] == 1
    assert metrics["tool_calls"] == 2
    assert metrics["tool_calls_failed"] == 1
    assert metrics["mean_attempt_duration_ms"] == 5000
    assert metrics["mean_run_duration_ms"] == 2500
    assert metrics["agents"]["reporter"]["skipped"] == 1
    assert metrics["completion_rate"] == 1


def test_cross_job_handoff_and_unowned_run_start_rejected(tmp_path):
    store = prepared(tmp_path)
    store.enqueue(["event-0", "event-1"])
    first_job = store.claim("first-worker")
    second_job = store.claim("second-worker")
    with pytest.raises(ValueError, match="active job lease"):
        store.start_run(first_job["job_id"], "imposter", "analyst", {})
    first = store.start_run(first_job["job_id"], "first-worker", "analyst", {})
    second = store.start_run(second_job["job_id"], "second-worker", "reporter", {})
    with pytest.raises(ValueError, match="same job"):
        store.add_handoff(first_job["job_id"], first, second, {})


def test_empty_metrics_and_window_do_not_invent_measurements(tmp_path, clock):
    store = prepared(tmp_path)
    metrics = store.metrics()
    assert metrics["completion_rate"] is None
    assert metrics["mean_attempt_duration_ms"] is None
    assert metrics["mean_run_duration_ms"] is None
    assert metrics["tool_calls"] == metrics["jobs_completed"] == 0
    store.enqueue(["event-0"])
    job = store.claim("worker")
    store.finish(job["job_id"], "worker", "completed")
    clock["now"] += timedelta(days=2)
    assert store.metrics()["jobs_completed"] == 0
    assert store.metrics(since=clock["now"] - timedelta(days=3))["jobs_completed"] == 1


def test_json_state_and_context_manager_reopen_without_live_connection(tmp_path):
    store = prepared(tmp_path)
    assert store.get_state("absent", {"default": True}) == {"default": True}
    value = {"worker": "alive", "count": 2, "nested": [1]}
    store.set_state("worker", value)
    value["nested"].append(2)
    with TaskStore(tmp_path / "soc.db") as restored:
        assert restored.get_state("worker") == {"worker": "alive", "count": 2, "nested": [1]}
        restored.set_state("worker", None)
    assert store.get_state("worker", "fallback") is None
    assert not hasattr(store, "_connection")


@pytest.mark.parametrize("kwargs", [{"mode": "ollama"}, {"max_attempts": 0}, {"max_attempts": True}, {"model": ""}])
def test_invalid_enqueue_parameters_rejected(kwargs, tmp_path):
    store = prepared(tmp_path)
    with pytest.raises(ValueError):
        store.enqueue(["event-0"], **kwargs)


def test_invalid_json_and_free_text_errors_rejected(tmp_path):
    store = prepared(tmp_path)
    with pytest.raises(ValueError, match="finite JSON"):
        store.set_state("bad", {"value": float("nan")})
    store.enqueue(["event-0"])
    job = store.claim("worker")
    with pytest.raises(ValueError, match="short code"):
        store.fail(job["job_id"], "worker", "secret=password with spaces")
    with pytest.raises(ValueError):
        store.list_jobs(limit=0)
    with pytest.raises(ValueError):
        store.list_runs(limit=True)
