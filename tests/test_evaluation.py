from datetime import datetime, timezone

import pytest

from ai_soc.config import Settings
from ai_soc.evaluation import run_evaluation
from ai_soc.models import AnalysisResult
from ai_soc.sample import generate_samples
from ai_soc.service import SOCService


@pytest.fixture
def service(tmp_path):
    settings = Settings(db_path=tmp_path / "test.db", sample_path=tmp_path / "sample.jsonl",
                        report_dir=tmp_path / "reports")
    generate_samples(settings.sample_path, now=datetime(2026, 10, 15, 12, tzinfo=timezone.utc))
    app = SOCService(settings)
    app.ingest()
    yield app
    app.repository.close()


def test_baseline_evaluation_uses_latest_samples_and_persists_original_results(service):
    report = run_evaluation(service)
    assert report["accuracy"] == 1.0
    assert report["completed_count"] == report["passed_count"] == 4
    assert report["model_execution_status"] == "not_requested"
    assert len(service.repository.list_analyses()) == 4
    rows = {row["scenario"]: row for row in report["samples"]}
    assert service.repository.get_event(rows["ssh_brute_force"]["event_id"]).raw["id"] == "SYNTHETIC-ssh_brute_force-023"
    assert service.repository.get_event(rows["normal_ssh"]["event_id"]).raw["id"] == "SYNTHETIC-normal_ssh-000"
    for row in report["samples"]:
        saved = service.repository.get_analysis(row["analysis_id"])
        assert saved.classification == row["actual"]
        assert row["pass"] is True
        assert (service.settings.report_dir / f"{row['analysis_id']}.json").exists()


def test_model_disagreement_is_preserved_not_replaced(service, monkeypatch):
    calls = []

    def actual_model_reply(event_id, mode, model):
        calls.append((event_id, mode, model))
        return AnalysisResult(event_id=event_id, source_ip=None, mode="ollama", model=model,
                              classification="normal", confidence=0.4, severity="low", summary="mock output",
                              evidence=["observed"], recommended_actions=[], related_rule_ids=[])

    monkeypatch.setattr(service, "analyze", actual_model_reply)
    report = run_evaluation(service, mode="ollama", model="test-model")
    assert len(calls) == 4
    assert all(call[1:] == ("ollama", "test-model") for call in calls)
    assert report["accuracy"] == 0.25
    assert report["confusion_matrix"]["attack"]["normal"] == 1
    assert report["confusion_matrix"]["false_positive"]["normal"] == 1
    assert all(row["actual"] == "normal" for row in report["samples"])
    assert sum(row["pass"] for row in report["samples"]) == 1


def test_failed_model_deferred_does_not_pass_expected_deferred(service, monkeypatch):
    def unavailable(event_id, mode, model):
        return AnalysisResult(event_id=event_id, source_ip=None, mode="ollama", model=model,
                              classification="deferred", confidence=0, severity="unknown", summary="unavailable",
                              evidence=[], recommended_actions=[], related_rule_ids=[], status="connection_error")

    monkeypatch.setattr(service, "analyze", unavailable)
    report = run_evaluation(service, mode="ollama", model="absent")
    assert report["accuracy"] == 0
    assert report["completed_count"] == 0
    assert report["completed_label_accuracy"] is None
    assert report["model_execution_status"] == "unverified"
    assert report["confusion_matrix"]["deferred"]["deferred"] == 1
    assert not any(row["pass"] for row in report["samples"])


def test_missing_fixtures_are_visible_without_silent_ingestion(tmp_path):
    app = SOCService(Settings(db_path=tmp_path / "empty.db", sample_path=tmp_path / "none.jsonl"))
    try:
        report = run_evaluation(app)
        assert report["accuracy"] == 0
        assert report["returned_count"] == 0
        assert all(row["status"] == "missing_sample" for row in report["samples"])
        assert not app.settings.sample_path.exists()
    finally:
        app.repository.close()


def test_exception_does_not_leak_credentials_or_abort_other_cases(service, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("password=do-not-disclose")

    monkeypatch.setattr(service, "analyze", broken)
    report = run_evaluation(service, mode="ollama")
    assert len(report["samples"]) == 4
    assert all(row["status"] == "evaluation_error" for row in report["samples"])
    assert "do-not-disclose" not in str(report)


def test_real_data_cannot_be_scored_as_synthetic_expectations(tmp_path):
    app = SOCService(Settings(data_source="file", db_path=tmp_path / "live.db"))
    try:
        with pytest.raises(ValueError, match="sample"):
            run_evaluation(app)
    finally:
        app.repository.close()
