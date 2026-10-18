import json
import threading
from datetime import datetime, timezone

import httpx

from ai_soc.config import Settings
from ai_soc.indexer import WazuhIndexerClient
from ai_soc.orchestrator import Orchestrator
from ai_soc.polling import CollectionCheckpoint
from ai_soc.service import SOCService
from ai_soc.storage import Repository
from ai_soc.worker import Worker


def test_worker_heartbeat_preserves_current_job_and_cannot_touch_another_owner(tmp_path):
    from ai_soc.task_store import TaskStore
    store = TaskStore(tmp_path / "worker.db")
    assert store.touch_worker("owner") is False
    state = {"worker_id": "owner", "status": "running", "current_job_id": "current",
             "heartbeat_at": "2020-01-01T00:00:00+00:00"}
    store.set_state("worker", state)
    assert store.touch_worker("other") is False
    assert store.get_state("worker") == state
    assert store.touch_worker("owner") is True
    assert store.get_state("worker")["current_job_id"] == "current"
    assert store.get_state("worker")["heartbeat_at"] != state["heartbeat_at"]
    store.set_state("worker", {**state, "status": "stopped"})
    assert store.touch_worker("owner") is False


def hit():
    return {"_id": "live-1", "_source": {
        "id": "live-1", "timestamp": datetime.now(timezone.utc).isoformat(),
        "rule": {"id": "5715", "level": 3, "description": "Successful authentication", "groups": ["authentication_success"]},
        "data": {"srcip": "192.0.2.10", "dstuser": "operator"},
        "full_log": "Accepted password for operator", "agent": {"id": "001"},
    }}


def test_mock_indexer_collection_to_queue_pipeline_checkpoint_and_dedup(tmp_path, monkeypatch):
    record = hit()
    calls = []
    partial = [True]

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.method == "DELETE":
            return httpx.Response(200, json={"succeeded": True})
        if request.url.path.endswith("/_search"):
            return httpx.Response(200, json={"_scroll_id": "owned-cursor", "hits": {"hits": [record]}})
        if partial[0]:
            return httpx.Response(503, json={"message": "PRIVATE"})
        return httpx.Response(200, json={"_scroll_id": "owned-cursor", "hits": {"hits": []}})

    settings = Settings(data_source="indexer", analysis_mode="demo_rules", db_path=tmp_path / "live.db",
                        report_dir=tmp_path / "reports", wazuh_url="https://mock-indexer.invalid")
    with SOCService(settings) as service:
        transport = httpx.Client(transport=httpx.MockTransport(handler))
        monkeypatch.setattr(service, "indexer_client", lambda: WazuhIndexerClient(settings.wazuh_url, client=transport))
        first = service.ingest()
        assert first["status"] == "partial"
        assert first["inserted"] == first["enqueued"] == 1
        checkpoint = CollectionCheckpoint(settings.db_path, settings.wazuh_url, settings.wazuh_index)
        now = datetime.now(timezone.utc)
        assert checkpoint.since(now) < now.replace(day=1)
        partial[0] = False
        second = service.ingest()
        assert second["status"] == "completed"
        assert second["duplicates"] == 1
        assert second["enqueued"] == 0
        assert (datetime.now(timezone.utc) - checkpoint.since(datetime.now(timezone.utc))).total_seconds() < 301
        job = Orchestrator(service, "mock-live-worker").run_next()
        assert job["result_analysis_id"]
        assert service.repository.event_count() == 1
        assert service.tasks.counts()["total"] == 1
        assert len(service.tasks.list_runs()) == 7
        assert service.tasks.get_state("collection")["source"] == "indexer"
        assert "PRIVATE" not in json.dumps(service.tasks.get_state("collection"))
        assert all(method != "DELETE" or path == "/_search/scroll" for method, path in calls)
        transport.close()


def test_cancelled_indexer_stops_pagination_and_releases_only_its_cursor(tmp_path):
    stopped = threading.Event()
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.method == "DELETE":
            assert json.loads(request.content) == {"scroll_id": ["owned"]}
            return httpx.Response(200, json={"succeeded": True})
        stopped.set()
        return httpx.Response(200, json={"_scroll_id": "owned", "hits": {"hits": [hit()]}})

    with Repository(tmp_path / "indexer.db") as repository:
        transport = httpx.Client(transport=httpx.MockTransport(handler))
        client = WazuhIndexerClient("https://mock.invalid", client=transport)
        result = client.collect(repository, cancelled=stopped.is_set)
        assert result["status"] == "partial"
        assert result["error"] == "cancelled"
        assert result["inserted"] == 1
        assert result["cleanup_status"] == "released"
        assert len(calls) == 2
        result = client.collect(repository, cancelled=stopped.is_set)
        assert result["status"] == "cancelled"
        assert len(calls) == 2
        transport.close()


def test_collection_continues_while_analysis_is_busy(tmp_path, monkeypatch):
    from ai_soc import specialists
    settings = Settings(db_path=tmp_path / "soc.db", sample_path=tmp_path / "sample.jsonl",
                        report_dir=tmp_path / "reports", poll_seconds=5)
    entered_analysis = threading.Event()
    release_analysis = threading.Event()
    second_collection = threading.Event()
    original_ingest = SOCService.ingest
    original_threat = specialists.threat_analyze
    collection_count = [0]

    def tracked_ingest(self, *args, **kwargs):
        result = original_ingest(self, *args, **kwargs)
        collection_count[0] += 1
        if collection_count[0] >= 2:
            second_collection.set()
        return result

    def slow_analysis(*args, **kwargs):
        entered_analysis.set()
        assert release_analysis.wait(15)
        return original_threat(*args, **kwargs)

    monkeypatch.setattr(SOCService, "ingest", tracked_ingest)
    monkeypatch.setattr(specialists, "threat_analyze", slow_analysis)
    errors = []
    with SOCService(settings) as service:
        worker = Worker(service, mode="demo_rules")
        def run():
            try:
                worker.run(max_jobs=1, interval=5)
            except Exception as exc:
                errors.append(type(exc).__name__)
        thread = threading.Thread(target=run)
        thread.start()
        try:
            assert entered_analysis.wait(8)
            assert second_collection.wait(8)
            assert service.tasks.get_state("worker")["status"] == "running"
            assert service.tasks.counts()["running"] == 1
        finally:
            release_analysis.set()
            thread.join(timeout=15)
        assert not thread.is_alive()
        assert errors == []
        assert service.tasks.get_state("worker")["status"] == "stopped"
        assert service.tasks.counts()["total"] == 73
        assert service.tasks.get_state("collection")["enqueued"] == 0


def test_report_export_failure_does_not_repeat_analysis(tmp_path, monkeypatch):
    from ai_soc import report_exports
    settings = Settings(db_path=tmp_path / "soc.db", sample_path=tmp_path / "sample.jsonl",
                        report_dir=tmp_path / "reports", multi_agent_enabled=False)
    with SOCService(settings) as service:
        service.ingest()
        service.enqueue_events([service.repository.list_events()[0].event_id])
        real_export = report_exports.save_multi_report
        def failing_export(*args):
            raise OSError("PRIVATE")
        monkeypatch.setattr(report_exports, "save_multi_report", failing_export)
        job = Orchestrator(service, "worker").run_next()
        before = service.tasks.list_runs(job_id=job["job_id"])
        state = service.tasks.get_state("report_export:" + job["job_id"])
        assert state["status"] == "failed"
        assert "PRIVATE" not in json.dumps(state)
        assert job["status"] in {"deferred", "completed", "awaiting_approval"}
        monkeypatch.setattr(report_exports, "save_multi_report", real_export)
        assert report_exports.repair_report_exports(service) == 1
        assert service.tasks.list_runs(job_id=job["job_id"]) == before
        assert len(service.repository.list_analyses()) == 1
        assert service.tasks.get_state("report_export:" + job["job_id"])["status"] == "completed"
