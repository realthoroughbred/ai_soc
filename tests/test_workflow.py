import json
from pathlib import Path

from ai_soc.config import Settings
from ai_soc.service import SOCService


def test_offline_end_to_end_persistence_and_report(tmp_path):
    settings = Settings(db_path=tmp_path / "soc.db", sample_path=tmp_path / "sample.jsonl", report_dir=tmp_path / "reports")
    service = SOCService(settings)
    first = service.ingest()
    assert first["inserted"] > 0
    assert service.ingest()["inserted"] == 0
    events = service.repository.list_events(limit=None)
    event = next(e for e in events if e.source_ip == "192.0.2.10")
    result = service.analyze(event.event_id)
    assert result.mode == "demo_rules"
    assert result.evidence
    doc = json.loads((settings.report_dir / f"{result.analysis_id}.json").read_text(encoding="utf-8"))
    assert doc["synthetic"] is True
    assert doc["analysis"]["event_id"] == event.event_id
    assert "SYNTHETIC" in (settings.report_dir / f"{result.analysis_id}.md").read_text(encoding="utf-8")
    reopened = SOCService(settings)
    assert reopened.repository.get_analysis(result.analysis_id) == result


def test_database_provenance_isolation(tmp_path):
    import pytest
    settings = Settings(db_path=tmp_path / "soc.db", sample_path=tmp_path / "sample.jsonl")
    service = SOCService(settings)
    service.ingest()
    with pytest.raises(ValueError, match="DB_PATH"):
        SOCService(settings.model_copy(update={"data_source": "file"}))


def test_agent_enrichment_and_trace_persist_without_overwrite(tmp_path, monkeypatch):
    from ai_soc.analytics import baseline_analyze
    class Agent:
        def __init__(self, *args, **kwargs):
            pass
        def analyze(self, event, statistics, model=None):
            result = baseline_analyze(event, statistics)
            result.mode = "agent"
            result.statistics = {**statistics, "agent_tools": {"call_1": {"observed_count": 3}}}
            result.tool_trace = [{"tool": "get_ip_history", "status": "ok", "result": {"observed_count": 3}}]
            return result
    monkeypatch.setattr("ai_soc.agent.SOCAnalystAgent", Agent)
    settings = Settings(db_path=tmp_path / "soc.db", sample_path=tmp_path / "sample.jsonl", report_dir=tmp_path / "reports")
    with SOCService(settings) as service:
        service.ingest()
        event = next(e for e in service.repository.list_events() if e.source_ip == "192.0.2.10")
        result = service.analyze(event.event_id, mode="agent")
        assert "agent_tools" in service.repository.get_analysis(result.analysis_id).statistics
        assert service.repository.list_tool_traces(result.analysis_id) == result.tool_trace


def test_streamlit_offline_interaction(tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest
    monkeypatch.setenv("DATA_SOURCE", "sample")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "ui.db"))
    monkeypatch.setenv("SAMPLE_PATH", str(tmp_path / "sample.jsonl"))
    monkeypatch.setenv("REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("ANALYSIS_MODE", "demo_rules")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=30).run()
    assert not app.exception
    assert int(app.metric[0].value) > 0
    app.button(key="ingest").click().run()
    assert not app.exception
    assert any("수집 완료" in item.value for item in app.success)
    app.session_state["installed_models"] = ["first:latest", "preferred:latest"]
    monkeypatch.setenv("OLLAMA_MODEL", "preferred:latest")
    app.sidebar.radio(key="page").set_value("AI 로그 분석").run()
    assert app.selectbox(key="selected_model").value == "preferred:latest"
    app.button(key="analyze").click().run()
    assert not app.exception
    assert app.success
    app.sidebar.radio(key="page").set_value("보고서").run()
    assert not app.exception
    assert len(app.get("download_button")) == 2
    for page in ("IP 분석", "설정 및 연결 상태"):
        app.sidebar.radio(key="page").set_value(page).run()
        assert not app.exception


def test_attack_to_rule_review_workflow(tmp_path, monkeypatch):
    from streamlit.testing.v1 import AppTest
    settings = Settings(db_path=tmp_path / "soc.db", sample_path=tmp_path / "sample.jsonl", report_dir=tmp_path / "reports")
    with SOCService(settings) as service:
        service.ingest()
        assert service.risks.list_alerts()
        event = max(service.repository.list_events(source_ip="198.51.100.23"), key=lambda e: e.timestamp)
        result = service.analyze(event.event_id, mode="demo_rules")
        assert result.classification == "attack"
        assert len(result.statistics["conditions"]) == 36
        proposal_id = service.risks.list_proposals()[0]["proposal_id"]
        service.analyze(event.event_id, mode="demo_rules")
        assert len(service.risks.list_proposals()) == 1
        assert len([a for a in service.risks.list_alerts() if a["kind"] == "analysis_attack"]) == 1
    for name, value in {"DATA_SOURCE": "sample", "ANALYSIS_MODE": "demo_rules", "DB_PATH": str(settings.db_path), "SAMPLE_PATH": str(settings.sample_path), "REPORT_DIR": str(settings.report_dir)}.items():
        monkeypatch.setenv(name, value)
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=30).run()
    app.sidebar.radio(key="page").set_value("경보 및 룰 검토").run()
    assert not app.exception
    assert len(app.get("download_button")) == 1
    app.button(key="ack_alert").click().run()
    app.text_input(key="reviewer").set_value("Demo Reviewer")
    app.text_area(key="review_note").set_value("Synthetic review only; no server application")
    next(button for button in app.button if button.label == "검토 결과 저장").click().run()
    assert not app.exception
    with SOCService(settings) as reopened:
        proposal = reopened.risks.get_proposal(proposal_id)
        assert proposal["approval_status"] == "approved"
        assert proposal["applied"] is False
        assert len(reopened.risks.list_review_history(proposal_id)) == 1
        assert any(alert["status"] == "acknowledged" for alert in reopened.risks.list_alerts())
