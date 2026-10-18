from datetime import datetime, timedelta, timezone

import pytest

from ai_soc.ingestion import normalize_event
from ai_soc.models import AnalysisResult, Event
from ai_soc.storage import Repository


def make_event(event_id="one", when=None, ip="192.0.2.10"):
    return Event(event_id=event_id, timestamp=when, source_ip=ip, full_log="SYNTHETIC " + event_id)


def test_persistence_dedup_and_parameterized_queries(tmp_path):
    path = tmp_path / "nested" / "events.db"
    event = normalize_event({"timestamp": "2026-10-15T03:00:00Z", "data": {"srcip": "192.0.2.10"}})
    with Repository(path) as repository:
        assert repository.insert_events([event, event]) == {"inserted": 1, "duplicates": 1}
        assert repository.insert_events([event.model_copy(update={"source": "indexer"})]) == {"inserted": 0, "duplicates": 1}
        assert repository.list_events(source_ip="' OR 1=1 --") == []
    with Repository(path) as repository:
        assert repository.event_count() == 1
        assert repository.get_event(event.event_id) == event
        assert repository.get_event("missing") is None


def test_time_filters_are_inclusive_utc_and_missing_times_sort_last():
    anchor = datetime(2026, 10, 15, 3, tzinfo=timezone.utc)
    events = [make_event("past", anchor - timedelta(hours=1)), make_event("present", anchor), make_event("future", anchor + timedelta(hours=1)), make_event("missing")]
    with Repository(":memory:") as repository:
        repository.insert_events(events)
        assert [event.event_id for event in repository.list_events()] == ["future", "present", "past", "missing"]
        assert [event.event_id for event in repository.list_events(before=anchor, since=anchor)] == ["present"]
        assert [event.event_id for event in repository.list_events(before="2026-10-15T12:00:00+09:00")] == ["present", "past"]
        assert len(repository.list_events(limit=None)) == 4
        with pytest.raises(ValueError, match="timezone"):
            repository.list_events(before=datetime(2026, 10, 15))


def test_duplicate_id_with_changed_payload_rolls_back_batch():
    first = make_event("same")
    changed = first.model_copy(update={"full_log": "different"})
    with Repository(":memory:") as repository:
        with pytest.raises(ValueError, match="different event content"):
            repository.insert_events([first, changed])
        assert repository.event_count() == 0


def test_analysis_and_tool_trace_roundtrip(tmp_path):
    result = AnalysisResult(event_id="one", classification="deferred", confidence=0.0, severity="unknown", summary="Insufficient evidence", evidence=[], recommended_actions=["Collect evidence"], related_rule_ids=[], source_ip=None, statistics={"coverage_days": 0})
    path = tmp_path / "history.db"
    with Repository(path) as repository:
        assert repository.save_analysis(result) == result.analysis_id
        repository.save_tool_trace(result.analysis_id, {"name": "get_ip_history", "status": "ok", "result": []})
        repository.save_tool_trace(result.analysis_id, {"name": "calculate_ip_statistics", "status": "ok", "result": {"total_events": 0}})
    with Repository(path) as repository:
        assert repository.get_analysis(result.analysis_id) == result
        assert repository.get_analysis("missing") is None
        assert repository.list_analyses(limit=1) == [result]
        assert [trace["name"] for trace in repository.list_tool_traces(result.analysis_id)] == ["get_ip_history", "calculate_ip_statistics"]
        assert repository.list_tool_traces("missing") == []
        updated = result.model_copy(update={"summary": "Updated evidence"})
        repository.save_analysis(updated)
        assert len(repository.list_analyses()) == 1
        assert repository.get_analysis(result.analysis_id).summary == "Updated evidence"


@pytest.mark.parametrize("limit", [0, -1, True, 1.1, "10"])
def test_invalid_limits_rejected(limit):
    with Repository(":memory:") as repository:
        with pytest.raises(ValueError):
            repository.list_events(limit=limit)
        with pytest.raises(ValueError):
            repository.list_analyses(limit=limit)
