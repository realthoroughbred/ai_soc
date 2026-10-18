import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from ai_soc import specialists
from ai_soc.config import Settings
from ai_soc.models import Event
from ai_soc.ollama_client import OllamaClient, deferred_result
from ai_soc.orchestrator import Orchestrator
from ai_soc.service import SOCService
from ai_soc.worker import Worker


@pytest.fixture
def service(tmp_path):
    settings = Settings(db_path=tmp_path / "soc.db", sample_path=tmp_path / "sample.jsonl",
                        report_dir=tmp_path / "reports", multi_agent_enabled=False)
    with SOCService(settings) as owner:
        owner.ingest()
        yield owner


def enqueue_selected(service, ip, mode="demo_rules", max_attempts=3):
    events = [event for event in service.repository.list_events(limit=None) if event.source_ip == ip]
    event = max(events, key=lambda item: item.timestamp or datetime.min.replace(tzinfo=timezone.utc))
    service.tasks.enqueue([event.event_id], mode=mode, model="qwen3:8b" if mode == "agent" else None,
                          max_attempts=max_attempts)
    return event


def test_ingestion_automatically_enqueues_existing_and_new_events_once(service):
    service.settings.multi_agent_enabled = True
    result = service.ingest()
    assert result["enqueued"] == service.repository.event_count() == 73
    assert result["inserted"] == 0
    assert service.ingest()["enqueued"] == 0
    assert service.tasks.counts()["pending"] == 73
    assert service.tasks.list_runs() == []
    assert service.tasks.get_state("collection")["last_success_at"]


def test_disabled_automation_does_not_enqueue_but_manual_enqueue_is_available(service):
    assert service.ingest()["enqueued"] == 0
    event = service.repository.list_events()[0]
    assert service.enqueue_events([event.event_id]) == 1
    assert service.enqueue_events([event.event_id]) == 0


@pytest.mark.parametrize("ip,classification,reviewed", [
    ("192.0.2.10", "normal", False),
    ("198.51.100.23", "attack", True),
    ("192.0.2.50", "false_positive", True),
    (None, "deferred", True),
])
def test_offline_dispatch_handoffs_and_saved_reports(service, ip, classification, reviewed):
    event = enqueue_selected(service, ip)
    outcome = Orchestrator(service, "unit-worker").run_next()
    assert outcome["status"] == ("deferred" if classification == "deferred" else "awaiting_approval")
    result = service.repository.get_analysis(outcome["result_analysis_id"])
    assert result.event_id == event.event_id
    assert result.classification == classification
    assert result.mode == "demo_rules"
    assert result.model is None
    assert len(result.statistics["conditions"]) == 36
    assert result.statistics["multi_agent"]["actual_tool_call_count"] == 0
    assert result.statistics["multi_agent"]["review_triggered"] is reviewed
    runs = service.tasks.list_runs(job_id=outcome["job_id"])
    by_role = {run["agent_name"]: run for run in runs}
    assert set(by_role) == {"orchestrator", "log_investigation", "statistical_analysis", "threat_analysis",
                            "false_positive_review", "reporting", "policy_review"}
    review_run = by_role["false_positive_review"]
    assert (review_run["status"] != "skipped") is reviewed
    assert all(run["finished_at"] and run["elapsed_ms"] >= 0 for run in runs)
    assert all(run["status"] != "running" for run in runs)
    assert by_role["statistical_analysis"]["input_data"]["investigation"] == by_role["log_investigation"]["output_data"]
    assert len(service.tasks.list_handoffs(outcome["job_id"])) == 6
    paths = by_role["reporting"]["output_data"]["reports"]
    from pathlib import Path
    doc = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
    assert doc["analysis"]["classification"] == classification
    assert Path(paths["markdown"]).is_file()
    export = service.tasks.get_state("report_export:" + outcome["job_id"])
    assert export["status"] == "completed"
    bundle = json.loads(Path(export["paths"]["json"]).read_text(encoding="utf-8"))
    assert bundle["job"]["status"] == outcome["status"]
    assert len(bundle["runs"]) == 7
    assert not bundle["snapshot"]["contains_running_records"]
    assert Orchestrator(service, "another-worker").run_next() is None
    assert len(service.repository.list_analyses()) == 1


def test_undated_event_cannot_borrow_other_events_statistics(service):
    event = Event(event_id="undated", source_ip="198.51.100.23", source="sample", synthetic=True)
    service.repository.insert_events([event])
    service.enqueue_events([event.event_id])
    outcome = Orchestrator(service, "worker").run_next()
    result = service.repository.get_analysis(outcome["result_analysis_id"])
    assert result.classification == "deferred"
    assert result.statistics["total_events"] == 0
    assert all(condition["matched"] is None for condition in result.statistics["conditions"])


@pytest.mark.parametrize("with_tool", [False, True])
def test_mock_ollama_tool_calling_and_independent_review_in_full_pipeline(service, monkeypatch, tmp_path, with_tool):
    enqueue_selected(service, "198.51.100.23", mode="agent")
    requests = []
    planned = False

    def handler(request):
        nonlocal planned
        payload = json.loads(request.content)
        requests.append(payload)
        if request.url.path == "/api/show":
            return httpx.Response(200, json={"capabilities": ["tools"]})
        if "format" in payload:
            value = {"classification": "attack", "confidence": 0.8, "severity": "high",
                     "summary": "Observed authentication failures require review.",
                     "evidence": ['event.outcome="failure"'], "recommended_actions": ["Review original logs."],
                     "related_rule_ids": []}
            return httpx.Response(200, json={"message": {"content": json.dumps(value)}})
        calls = []
        if with_tool and not planned:
            calls = [{"function": {"name": "calculate_ip_statistics", "arguments": {"ip": "198.51.100.23"}}}]
        planned = True
        return httpx.Response(200, json={"message": {"content": "", "tool_calls": calls}})

    transport = httpx.Client(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(specialists, "_client", lambda owner, model: OllamaClient(
        "http://mock.invalid", model=model, client=transport, gate_path=tmp_path / "gate.db"))
    outcome = Orchestrator(service, "worker").run_next()
    assert outcome["status"] == "awaiting_approval"
    result = service.repository.get_analysis(outcome["result_analysis_id"])
    assert result.classification == "attack"
    assert result.statistics["multi_agent"]["actual_tool_call_count"] == int(with_tool)
    assert service.repository.list_tool_traces(result.analysis_id) == result.tool_trace
    threat = next(run for run in service.tasks.list_runs() if run["agent_name"] == "threat_analysis")
    assert threat["output_data"]["analysis_completed"] is True
    assert threat["output_data"]["actual_tool_call_count"] == int(with_tool)
    assert any("UNTRUSTED_THREAT_PROPOSAL" in message["content"] for request in requests
               for message in request.get("messages", []))
    transport.close()


def test_timeout_retries_are_bounded_and_attempt_reports_are_preserved(service, monkeypatch):
    import ai_soc.task_store as store_module
    clock = [datetime.now(timezone.utc)]
    monkeypatch.setattr(store_module, "_now", lambda: clock[0])
    enqueue_selected(service, "192.0.2.10", mode="agent", max_attempts=3)
    monkeypatch.setattr(specialists, "threat_analyze", lambda owner, event, stats, mode, model:
                        deferred_result(event, stats, model, "timeout", mode="agent"))
    orchestrator = Orchestrator(service, "worker")
    outcomes = []
    for _ in range(3):
        outcomes.append(orchestrator.run_next())
        clock[0] += timedelta(seconds=4)
    assert [value["status"] for value in outcomes] == ["pending", "pending", "failed"]
    assert outcomes[-1]["attempt"] == 3
    assert orchestrator.run_next() is None
    assert len(service.repository.list_analyses()) == 3
    assert len(list(service.settings.report_dir.glob("ma_*.json"))) == 3
    assert all(result.classification == "deferred" for result in service.repository.list_analyses())
    runs = service.tasks.list_runs()
    assert all(run["status"] == "failed" for run in runs if run["agent_name"] == "threat_analysis")
    assert all(run["status"] == "skipped" for run in runs if run["agent_name"] == "false_positive_review")
    assert service.tasks.metrics()["attempts_failed"] == 3


def test_review_failure_preserves_threat_audit_but_final_is_deferred(service, monkeypatch):
    enqueue_selected(service, "198.51.100.23")
    monkeypatch.setattr(specialists, "review_false_positive", lambda *args, **kwargs: {
        "status": "deferred", "reason": "unsupported_evidence", "proposed_result": None, "tool_trace": []})
    outcome = Orchestrator(service, "worker").run_next()
    assert outcome["status"] == "deferred"
    final = service.repository.get_analysis(outcome["result_analysis_id"])
    assert final.classification == "deferred"
    threat = next(run for run in service.tasks.list_runs() if run["agent_name"] == "threat_analysis")
    assert threat["output_data"]["classification"] == "attack"


def test_worker_mode_filter_cannot_execute_queued_real_model(service, monkeypatch):
    enqueue_selected(service, "198.51.100.23", mode="agent")
    enqueue_selected(service, "192.0.2.10", mode="demo_rules")
    monkeypatch.setattr(specialists, "_client", lambda *_: pytest.fail("No model request in offline worker"))
    worker = Worker(service, mode="demo_rules")
    assert worker.process_one()["status"] == "awaiting_approval"
    assert worker.process_one() is None
    assert service.tasks.counts()["pending"] == 1


def test_worker_collection_failure_does_not_lose_already_queued_work(service, monkeypatch):
    service.settings.multi_agent_enabled = True
    enqueue_selected(service, "192.0.2.10")
    def unavailable():
        raise OSError("Do not expose PRIVATE_SECRET")
    monkeypatch.setattr(service, "ingest", unavailable)
    result = Worker(service, mode="demo_rules").run(once=True)
    assert result["processed"] == 1
    assert result["counts"]["awaiting_approval"] == 1
    assert service.tasks.get_state("collection")["status"] == "failed"
    assert "PRIVATE_SECRET" not in json.dumps(service.tasks.get_state("collection"))
    assert service.tasks.get_state("worker")["status"] == "stopped"


def test_worker_disabled_and_offline_indexer_guards(service):
    with pytest.raises(ValueError, match="MULTI_AGENT_ENABLED"):
        Worker(service).run(once=True)
    service.settings.multi_agent_enabled = True
    service.settings.data_source = "indexer"
    with pytest.raises(ValueError, match="Offline worker"):
        Worker(service, mode="demo_rules").run(once=True)


def test_unexpected_stage_exception_is_sanitized_and_retriable(service, monkeypatch):
    enqueue_selected(service, "192.0.2.10")
    def broken(*args):
        raise RuntimeError("PRIVATE_SECRET")
    monkeypatch.setattr(specialists, "investigate", broken)
    result = Orchestrator(service, "worker").run_next()
    assert result["status"] == "pending"
    assert result["error_code"] == "pipeline_execution_error"
    assert "PRIVATE_SECRET" not in json.dumps(service.tasks.list_runs())
    assert all(run["status"] != "running" for run in service.tasks.list_runs())
