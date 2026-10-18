from datetime import datetime, timedelta, timezone

from ai_soc.polling import CollectionCheckpoint, collect_periodically


def test_checkpoint_persists_monotonically_and_is_scoped(tmp_path):
    now = datetime(2026, 10, 15, tzinfo=timezone.utc)
    cursor = CollectionCheckpoint(tmp_path / "soc.db", "https://indexer", "wazuh-alerts-*")
    assert cursor.since(now) == datetime(2026, 4, 15, tzinfo=timezone.utc)
    cursor.advance(now)
    cursor.advance(now - timedelta(days=1))
    reopened = CollectionCheckpoint(tmp_path / "soc.db", "https://indexer", "wazuh-alerts-*")
    assert reopened.since(now + timedelta(seconds=30)) == now - timedelta(minutes=5)
    other = CollectionCheckpoint(tmp_path / "soc.db", "https://other-indexer", "wazuh-alerts-*")
    assert other.since(now) < now - timedelta(days=100)


def test_checkpoint_offsets_are_canonical_and_clock_rollback_is_bounded(tmp_path):
    import pytest
    current = datetime(2026, 10, 15, 8, tzinfo=timezone.utc)
    cursor = CollectionCheckpoint(tmp_path / "soc.db", "https://indexer", "alerts")
    cursor.advance(current.astimezone(timezone(timedelta(hours=9))))
    cursor.advance(current - timedelta(hours=1))
    assert cursor.since(current) == current - timedelta(minutes=5)
    assert cursor.since(current - timedelta(hours=2)) == current - timedelta(hours=2)
    with pytest.raises(ValueError):
        cursor.advance(datetime(2026, 10, 15))


def test_periodic_collector_recovers_and_has_bounded_test_mode():
    class Service:
        calls = 0
        def ingest(self):
            self.calls += 1
            if self.calls == 1:
                raise OSError("secret file error")
            return {"inserted": 2}
    outputs, delays = [], []
    collect_periodically(Service(), interval=5, iterations=2, emit=outputs.append, sleep=delays.append)
    assert outputs[0]["status"] == "collection_error"
    assert "secret" not in str(outputs)
    assert outputs[1]["inserted"] == 2
    assert delays == [5]


def test_service_only_advances_successful_indexer_checkpoint(tmp_path, monkeypatch):
    from ai_soc.config import Settings
    from ai_soc.service import SOCService
    from contextlib import nullcontext
    fixed = datetime(2026, 10, 15, tzinfo=timezone.utc)
    monkeypatch.setattr("ai_soc.service.utc_now", lambda: fixed)
    settings = Settings(data_source="indexer", db_path=tmp_path / "soc.db", wazuh_url="https://indexer")
    with SOCService(settings) as service:
        class Client:
            result = {"status": "partial", "truncated": False}
            def collect(self, *args, **kwargs):
                return self.result
        client = Client()
        monkeypatch.setattr(service, "indexer_client", lambda: nullcontext(client))
        cursor = CollectionCheckpoint(settings.db_path, settings.wazuh_url, settings.wazuh_index)
        service.ingest()
        assert cursor.since(fixed).month == 4
        client.result = {"status": "completed", "truncated": False}
        service.ingest()
        assert cursor.since(fixed) == fixed - timedelta(minutes=5)
        assert service.ingest(full=True)["query_since"].startswith("2026-04-15")
