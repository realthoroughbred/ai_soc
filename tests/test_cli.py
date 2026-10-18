import sys

from ai_soc import __main__ as cli
from ai_soc.config import Settings
from ai_soc.models import AnalysisResult


def test_invalid_secret_url_has_sanitized_cli_error(monkeypatch, capsys):
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://admin:never-print-me@localhost")
    monkeypatch.setattr(sys, "argv", ["ai_soc", "demo"])
    assert cli.main() == 1
    assert "never-print-me" not in capsys.readouterr().err


def test_analysis_transport_failure_returns_nonzero_and_closes_service(monkeypatch, tmp_path, capsys):
    closed = []
    class Service:
        def __init__(self, settings):
            pass
        def analyze(self, *args):
            return AnalysisResult(event_id="event", classification="deferred", confidence=0, severity="unknown", summary="unavailable", evidence=[], recommended_actions=[], related_rule_ids=[], source_ip=None, status="timeout", mode="ollama")
        def close(self):
            closed.append(True)
    monkeypatch.setattr(cli, "get_settings", lambda: Settings(db_path=tmp_path / "soc.db"))
    monkeypatch.setattr(cli, "SOCService", Service)
    monkeypatch.setattr(sys, "argv", ["ai_soc", "analyze", "event", "--mode", "ollama"])
    assert cli.main() == 1
    assert closed == [True]
    assert '"status": "timeout"' in capsys.readouterr().out


def test_invalid_reputation_ip_returns_failure_without_network(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "get_settings", lambda: Settings(db_path=tmp_path / "soc.db"))
    monkeypatch.setattr(sys, "argv", ["ai_soc", "reputation", "invalid-ip"])
    assert cli.main() == 1
