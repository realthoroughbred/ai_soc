"""Complete stored audit exports; no model, network, or DB mutations."""
import copy
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from ai_soc import multi_reports
from ai_soc.analytics import baseline_analyze, calculate_statistics
from ai_soc.models import Event
from ai_soc.policy_store import PolicyStore
from ai_soc.reports import save_report
from ai_soc.storage import Repository
from ai_soc.task_store import TaskStore


@pytest.fixture
def stored_work(tmp_path):
    database = tmp_path / "soc.db"
    repository = Repository(database)
    tasks = TaskStore(database)
    event = Event(event_id="selected", timestamp=datetime(2026, 10, 1, 12, tzinfo=timezone.utc),
                  source_ip="192.0.2.10", rule_id="5715", rule_level=3,
                  category="authentication", outcome="success", synthetic=True, source="sample",
                  full_log="SYNTHETIC SSH success")
    repository.insert_events([event])
    statistics = calculate_statistics([event], source_ip=event.source_ip, now=event.timestamp)
    result = baseline_analyze(event, statistics).model_copy(update={"analysis_id": "final-analysis", "mode": "agent", "model": "model"})
    result.tool_trace = [{"tool": "capabilities", "status": "ok", "supports_tools": True},
                         {"tool": "get_recent_alerts", "call_id": "call_1", "status": "ok", "result": {"returned_count": 1}}]
    tasks.enqueue([event.event_id], mode="agent", model="model")
    first = tasks.claim("worker")
    first_run = tasks.start_run(first["job_id"], "worker", "threat_analysis", {"event_id": event.event_id}, model="model")
    failed = result.model_copy(update={"status": "timeout", "classification": "deferred", "tool_trace": []})
    tasks.finish_run(first_run, "failed", failed.model_dump(mode="json"), tool_trace=[])
    tasks.fail(first["job_id"], "worker", "timeout", retryable=False)
    tasks.retry(first["job_id"])
    job = tasks.claim("worker")
    stat_run = tasks.start_run(job["job_id"], "worker", "statistical_analysis", {"event_id": event.event_id})
    tasks.finish_run(stat_run, "completed", {"mode": "python", "summary": {"condition_count": 36},
                                              "operation_trace": [{"operation": "summarize", "mode": "python", "status": "completed"}]})
    zero_run = tasks.start_run(job["job_id"], "worker", "preliminary_analysis", {"event_id": event.event_id}, model="model")
    zero_output = result.model_copy(update={"tool_trace": []}).model_dump(mode="json")
    tasks.finish_run(zero_run, "completed", zero_output, tool_trace=[])
    threat_run = tasks.start_run(job["job_id"], "worker", "threat_analysis", {"statistics": statistics}, model="model")
    tasks.finish_run(threat_run, "completed", result.model_dump(mode="json"), tool_trace=result.tool_trace)
    tasks.add_handoff(job["job_id"], stat_run, zero_run, {"event_id": event.event_id})
    tasks.add_handoff(job["job_id"], zero_run, threat_run, {"event_id": event.event_id})
    repository.save_analysis(result)
    tasks.finish(job["job_id"], "worker", "completed", result.analysis_id)
    settings = SimpleNamespace(report_dir=tmp_path / "reports", password="DO_NOT_EXPORT_SETTINGS", db_path=database)
    service = SimpleNamespace(repository=repository, tasks=tasks, settings=settings)
    yield service, event, result, job["job_id"]
    repository.close()


def database_snapshot(path):
    with sqlite3.connect(path) as connection:
        return tuple(connection.iterdump())


def read_bundle(paths):
    return json.loads(Path(paths["json"]).read_text(encoding="utf-8"))


def test_full_bundle_keeps_all_attempts_and_distinguishes_completed_zero_tools(stored_work, monkeypatch):
    service, event, result, job_id = stored_work
    list_runs = service.tasks.list_runs
    def all_runs(*, job_id, limit):
        assert limit is None
        return list_runs(job_id=job_id, limit=limit)
    monkeypatch.setattr(service.tasks, "list_runs", all_runs)
    before = database_snapshot(service.settings.db_path)
    paths = multi_reports.save_multi_report(service, event, result, job_id)
    after = database_snapshot(service.settings.db_path)
    assert before == after
    assert set(paths) == {"json", "markdown"}
    assert all(isinstance(value, str) and Path(value).is_file() for value in paths.values())
    assert Path(paths["json"]).name == "multi_final-analysis.json"
    bundle = read_bundle(paths)
    assert bundle["report_kind"] == "multi_agent_audit"
    assert bundle["job"]["status"] == "completed"
    assert len(bundle["runs"]) == 4
    assert len(bundle["handoffs"]) == 2
    assert bundle["analysis"] == result.model_dump(mode="json")
    assert bundle["event"] == event.model_dump(mode="json")
    assert bundle["execution_summary"]["observed_total_attempts"] == [1, 2]
    summaries = {item["agent_name"]: item for item in bundle["execution_summary"]["stages"]}
    assert summaries["preliminary_analysis"]["analysis_completed"] is True
    assert summaries["preliminary_analysis"]["actual_tool_call_count"] == 0
    assert summaries["statistical_analysis"]["execution_kind"] == "python"
    assert summaries["statistical_analysis"]["python_operation_count"] == 1
    assert summaries["statistical_analysis"]["actual_tool_call_count"] == 0
    assert bundle["execution_summary"]["actual_tool_call_count_all_runs"] == 1
    assert bundle["condition_summary"]["summary"]["condition_count"] == 36
    assert "DO_NOT_EXPORT_SETTINGS" not in Path(paths["json"]).read_text(encoding="utf-8")
    assert datetime.fromisoformat(bundle["generated_at"]).tzinfo is not None
    assert bundle["snapshot"]["contains_running_records"] is False
    assert list(service.settings.report_dir.glob("*.tmp")) == []


def test_base_report_files_are_unchanged(stored_work):
    service, event, result, job_id = stored_work
    base = save_report(event, result, service.settings.report_dir)
    snapshots = {key: path.read_bytes() for key, path in base.items()}
    paths = multi_reports.save_multi_report(service, event, result, job_id)
    assert all(base[key].read_bytes() == content for key, content in snapshots.items())
    assert all(Path(paths[key]) != base[key] for key in paths)


def test_optional_policy_store_absence_is_explicit_and_does_not_create_tables(stored_work):
    service, event, result, job_id = stored_work
    bundle = read_bundle(multi_reports.save_multi_report(service, event, result, job_id))
    assert bundle["policy_proposals"] == {"status": "unavailable", "reason": "policy_store_not_configured", "records": []}
    with sqlite3.connect(service.settings.db_path) as connection:
        assert connection.execute("SELECT name FROM sqlite_master WHERE name='policy_proposals'").fetchone() is None


def test_existing_policy_proposals_and_human_reviews_are_read_only(stored_work):
    service, event, result, job_id = stored_work
    service.policies = PolicyStore(service.settings.db_path)
    proposal_id = service.policies.save(job_id, event, result, {"recommendations": ["Review observed rule frequency"], "applied": False})
    assert service.policies.review(proposal_id, "approved", "test reviewer", "manual review only")
    before = database_snapshot(service.settings.db_path)
    bundle = read_bundle(multi_reports.save_multi_report(service, event, result, job_id))
    assert database_snapshot(service.settings.db_path) == before
    records = bundle["policy_proposals"]["records"]
    assert len(records) == 1
    assert records[0]["approval_status"] == "approved"
    assert records[0]["applied"] is False
    assert records[0]["review_history"][0]["to_status"] == "approved"


def test_running_snapshot_is_labelled_without_finishing_records(stored_work):
    service, event, result, job_id = stored_work
    # The deliberately early snapshot is represented by real stored running state.
    with sqlite3.connect(service.settings.db_path) as connection:
        connection.execute("UPDATE task_jobs SET status='running' WHERE job_id=?", (job_id,))
        connection.execute("UPDATE task_runs SET status='running' WHERE job_id=? AND agent_name='statistical_analysis'", (job_id,))
    bundle = read_bundle(multi_reports.save_multi_report(service, event, result, job_id))
    assert bundle["snapshot"]["contains_running_records"] is True
    assert bundle["job"]["status"] == "running"
    assert service.tasks.get_job(job_id)["status"] == "running"
    assert "스냅샷" in Path(service.settings.report_dir / "multi_final-analysis.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("analysis_id", ["../escape", "..\\escape", "x/y", "x:y", "", "a" * 129])
def test_filename_traversal_is_rejected_before_writes(stored_work, analysis_id):
    service, event, result, job_id = stored_work
    with pytest.raises(ValueError, match="analysis ID"):
        multi_reports.save_multi_report(service, event, result.model_copy(update={"analysis_id": analysis_id}), job_id)
    assert not service.settings.report_dir.exists()


def test_unstored_modified_analysis_cannot_be_exported_as_validated(stored_work):
    service, event, result, job_id = stored_work
    with pytest.raises(ValueError, match="differs from stored"):
        multi_reports.save_multi_report(service, event, result.model_copy(update={"summary": "fabricated edit"}), job_id)
    assert not service.settings.report_dir.exists()


def test_mismatched_job_event_is_rejected(stored_work):
    service, event, result, job_id = stored_work
    with pytest.raises(ValueError, match="same event"):
        multi_reports.save_multi_report(service, event.model_copy(update={"event_id": "different"}), result, job_id)


def test_policy_read_error_does_not_claim_empty_successful_bundle(stored_work):
    service, event, result, job_id = stored_work
    class BrokenPolicy:
        def list_proposals(self, **_):
            raise sqlite3.OperationalError("read error")
    service.policies = BrokenPolicy()
    with pytest.raises(sqlite3.OperationalError):
        multi_reports.save_multi_report(service, event, result, job_id)
    assert not service.settings.report_dir.exists()


def test_atomic_staging_failure_preserves_previous_complete_files(stored_work, monkeypatch):
    service, event, result, job_id = stored_work
    paths = multi_reports.save_multi_report(service, event, result, job_id)
    before = {kind: Path(path).read_bytes() for kind, path in paths.items()}
    fsync = multi_reports.os.fsync
    calls = 0
    def fail_second(descriptor):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated disk failure")
        return fsync(descriptor)
    monkeypatch.setattr(multi_reports.os, "fsync", fail_second)
    with pytest.raises(OSError):
        multi_reports.save_multi_report(service, event, result, job_id)
    assert all(Path(paths[kind]).read_bytes() == data for kind, data in before.items())
    assert list(service.settings.report_dir.glob("*.tmp")) == []


def test_atomic_replace_uses_complete_temp_documents_in_report_directory(stored_work, monkeypatch):
    service, event, result, job_id = stored_work
    replace = multi_reports.os.replace
    observed = []
    def inspect(source, target):
        assert Path(source).parent == service.settings.report_dir
        assert Path(target).parent == service.settings.report_dir
        text = Path(source).read_text(encoding="utf-8")
        if Path(target).suffix == ".json":
            assert json.loads(text)["job"]["job_id"] == job_id
        else:
            assert "정책 제안 및 관리자 검토 기록" in text
        observed.append(Path(target).suffix)
        return replace(source, target)
    monkeypatch.setattr(multi_reports.os, "replace", inspect)
    multi_reports.save_multi_report(service, event, result, job_id)
    assert observed == [".json", ".md"]


def test_untrusted_markdown_uses_escaped_prose_and_uncloseable_json_fences(stored_work):
    service, event, result, job_id = stored_work
    result.summary = "<img src=x> [click](https://example.invalid)"
    service.repository.save_analysis(result)
    service.policies = PolicyStore(service.settings.db_path)
    malicious = "``````\n<script>alert(1)</script>\n![image](https://example.invalid)"
    service.policies.save(job_id, event, result, {"recommendations": [malicious]})
    paths = multi_reports.save_multi_report(service, event, result, job_id)
    markdown = Path(paths["markdown"]).read_text(encoding="utf-8")
    assert "\\<img src=x\\>" in markdown
    assert "\\[click\\]\\(https://example.invalid\\)" in markdown
    assert "```````json" in markdown
    assert markdown.rstrip().endswith("```````")
    bundle = read_bundle(paths)
    assert bundle["policy_proposals"]["records"][0]["proposal"]["recommendations"] == [malicious]


def test_completed_deferred_decision_differs_from_model_operational_failure():
    assert multi_reports._analysis_completed({"classification": "deferred", "status": "completed"}) is True
    assert multi_reports._analysis_completed({"classification": "deferred", "status": "timeout"}) is False
    assert multi_reports._analysis_completed({"mode": "python", "status": "completed"}) is None
