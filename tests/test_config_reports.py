from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from ai_soc.config import Settings, get_settings
from ai_soc.models import AnalysisResult, Event
from ai_soc.reports import render_markdown, save_report


def test_settings_secrets_not_in_validation_errors_or_repr():
    with pytest.raises(ValidationError) as exc:
        Settings(ollama_base_url="http://admin:top-secret@localhost")
    assert "top-secret" not in str(exc.value)
    assert "password-secret" not in repr(Settings(wazuh_password="password-secret"))
    with pytest.raises(ValidationError):
        Settings(timezone="Missing/Timezone")


def test_default_db_separated_by_source(monkeypatch):
    monkeypatch.delenv("DB_PATH", raising=False)
    monkeypatch.setenv("DATA_SOURCE", "sample")
    first = get_settings().db_path
    monkeypatch.setenv("DATA_SOURCE", "file")
    second = get_settings().db_path
    assert first != second


def test_reports_reject_traversal_and_escape_untrusted_log(tmp_path):
    event = Event(event_id="e", full_log="```\n# forged heading\n![x](https://example.com)", rule_description="![tracker](https://example.com)")
    result = AnalysisResult(event_id="e", classification="deferred", confidence=0, severity="unknown", summary="No evidence", evidence=[], recommended_actions=[], related_rule_ids=[], source_ip=None)
    text = render_markdown(event, result)
    assert "````text" in text
    assert "\\!\\[tracker\\]" in text
    result.analysis_id = "../escape"
    with pytest.raises(ValueError):
        save_report(event, result, tmp_path)
