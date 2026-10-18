import base64
import json
import ssl
from datetime import datetime, timezone

import httpx
import pytest

from ai_soc.indexer import WazuhIndexerClient
from ai_soc.storage import Repository


def hit(index):
    return {"_id": str(index), "_source": {"id": str(index), "timestamp": "2026-10-15T03:00:00Z", "rule": {"id": "5710", "level": 5}, "data": {"srcip": "198.51.100.23"}}}


def page(hits, scroll="cursor-one", **extra):
    return {"_scroll_id": scroll, "hits": {"hits": hits, "total": {"value": 10000, "relation": "gte"}}, "_shards": {"failed": 0}, "timed_out": False, **extra}


def make_client(handler, **kwargs):
    return WazuhIndexerClient("https://indexer.test:9200", client=httpx.Client(transport=httpx.MockTransport(handler)), **kwargs)


def test_scroll_same_timestamps_overlaps_auth_latest_cursor_and_cleanup():
    requests = []
    cursor = {"round": 0}

    def handler(request):
        requests.append(request)
        assert request.headers["Authorization"] == "Basic " + base64.b64encode(b"reader:secret").decode()
        body = json.loads(request.content)
        if request.method == "DELETE":
            assert request.url.path == "/_search/scroll"
            assert body == {"scroll_id": ["cursor-one", "cursor-two", "cursor-three"]}
            return httpx.Response(200, json={"succeeded": True, "num_freed": 1})
        if request.url.path.endswith("/_search"):
            assert request.url.params["scroll"] == "2m"
            assert request.url.params["allow_partial_search_results"] == "false"
            assert body["sort"] == ["_doc"]
            assert body["query"]["range"]["timestamp"] == {"gte": "2026-10-15T00:00:00+00:00", "lte": "2026-10-16T00:00:00+00:00"}
            return httpx.Response(200, json=page([hit(1), hit(2)]))
        if body["scroll_id"] == "cursor-one":
            return httpx.Response(200, json=page([hit(3)], "cursor-two"))
        assert body["scroll_id"] == "cursor-two"
        return httpx.Response(200, json=page([], "cursor-three"))

    client = make_client(handler, username="reader", password="secret")
    with Repository(":memory:") as repository:
        bounds = {"since": datetime(2026, 10, 15, tzinfo=timezone.utc), "until": datetime(2026, 10, 16, tzinfo=timezone.utc), "page_size": 2}
        first = client.collect(repository, **bounds)
        assert first["status"] == "completed"
        assert first["inserted"] == 3
        assert first["pages"] == 3
        assert first["cleanup_status"] == "released"
        assert all(event.source == "indexer" for event in repository.list_events())
        second = client.collect(repository, **bounds)
        assert second["inserted"] == 0
        assert second["duplicates"] == 3
        assert repository.event_count() == 3
    assert all(request.method in ("POST", "DELETE") for request in requests)


def test_more_than_10000_results_are_retrieved():
    counter = {"page": 0}

    def handler(request):
        if request.method == "DELETE":
            return httpx.Response(200, json={"succeeded": True})
        offset = counter["page"] * 500
        counter["page"] += 1
        hits = [hit(index) for index in range(offset, min(offset + 500, 10503))]
        return httpx.Response(200, json=page(hits))

    with Repository(":memory:") as repository:
        result = make_client(handler).collect(repository, page_size=500, max_pages=25)
        assert result["status"] == "completed"
        assert result["inserted"] == repository.event_count() == 10503
        assert result["pages"] == 23


def test_malformed_hits_rejected_valid_rows_continue_and_cleanup_on_limit():
    def handler(request):
        if request.method == "DELETE":
            return httpx.Response(200, json={"succeeded": True})
        return httpx.Response(200, json=page([hit(1), None, {"_source": []}, {"_id": "missing-source"}, hit(2)]))

    with Repository(":memory:") as repository:
        result = make_client(handler).collect(repository, max_pages=1)
        assert result["inserted"] == 2
        assert result["rejected"] == 3
        assert result["status"] == "truncated"
        assert result["truncated"] is True
        assert result["cleanup_status"] == "released"


def test_completed_with_rejections_is_not_checkpoint_eligible():
    def handler(request):
        if request.method == "DELETE":
            return httpx.Response(200, json={"succeeded": True})
        return httpx.Response(200, json=page([None] if request.url.path.endswith("/_search") else []))

    with Repository(":memory:") as repository:
        result = make_client(handler).collect(repository)
        assert result["status"] == "completed_with_rejections"
        assert result["rejected"] == 1
        assert result["truncated"] is False


@pytest.mark.parametrize("code", [401, 403, 302, 500])
def test_http_errors_are_sanitized_and_redirects_not_followed(code):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(code, text="secret password from upstream", headers={"location": "https://other.test/steal"})

    with Repository(":memory:") as repository:
        result = make_client(handler, username="reader", password="secret").collect(repository)
        assert result["status"] == f"http_{code}"
        assert "secret" not in json.dumps(result)
        assert len(calls) == 1


def test_timeout_after_first_page_is_partial_and_cursor_still_cleaned():
    cleaned = []

    def handler(request):
        if request.method == "DELETE":
            cleaned.append(True)
            return httpx.Response(200, json={"succeeded": True})
        if request.url.path.endswith("/_search"):
            return httpx.Response(200, json=page([hit(1)]))
        raise httpx.ReadTimeout("contains secret URL or token")

    with Repository(":memory:") as repository:
        result = make_client(handler).collect(repository)
        assert result["status"] == "partial"
        assert result["error"] == "timeout"
        assert result["inserted"] == 1
        assert cleaned == [True]
        assert "secret" not in json.dumps(result)


def test_cleanup_failure_reports_warning_without_discarding_complete_data():
    def handler(request):
        if request.method == "DELETE":
            return httpx.Response(403, text="secret")
        return httpx.Response(200, json=page([]))

    with Repository(":memory:") as repository:
        result = make_client(handler).collect(repository)
        assert result["status"] == "completed"
        assert result["cleanup_status"] == "failed"
        assert result["errors"] == [{"code": "http_403", "stage": "cleanup"}]


@pytest.mark.parametrize("partial", [{"timed_out": True}, {"_shards": {"failed": 1}}])
def test_partial_server_search_cannot_report_complete(partial):
    def handler(request):
        if request.method == "DELETE":
            return httpx.Response(200, json={"succeeded": True})
        return httpx.Response(200, json=page([hit(1)], **partial))

    with Repository(":memory:") as repository:
        result = make_client(handler).collect(repository)
        assert result["status"] == "partial"
        assert result["inserted"] == 1
        assert result["cleanup_status"] == "released"


def test_missing_configuration_never_requests_network():
    def handler(request):
        pytest.fail("No request allowed")

    client = WazuhIndexerClient("", client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert client.health()["status"] == "not_configured"
    with Repository(":memory:") as repository:
        assert client.collect(repository)["status"] == "not_configured"
    assert make_client(handler, username="only-user").health()["status"] == "incomplete_credentials"


@pytest.mark.parametrize("index", ["../_all", "wazuh*/_delete_by_query", "wazuh?x=1", "wazuh#fragment", "wazuh%2fother", "wazuh,other", "", "UPPERCASE"])
def test_index_pattern_path_injection_rejected(index):
    with pytest.raises(ValueError, match="index pattern"):
        WazuhIndexerClient("https://indexer.test", index=index)


@pytest.mark.parametrize("url", ["file:///secret", "https://reader:secret@indexer.test", "https://indexer.test/?secret=token", "https://indexer.test/#token"])
def test_unsafe_urls_rejected_without_reflecting_secrets(url):
    with pytest.raises(ValueError) as captured:
        WazuhIndexerClient(url)
    assert "secret" not in str(captured.value)
    assert "token" not in str(captured.value)


def test_health_safe_fields_and_tls_default():
    client = make_client(lambda request: httpx.Response(200, json={"status": "yellow", "cluster_name": "secret-cluster"}))
    assert client.verify_tls is True
    assert client.health() == {"connected": True, "status": "connected", "cluster_status": "yellow", "tls_verified": True}


def test_custom_ca_and_verified_client_construction(monkeypatch):
    captured = {}
    context = ssl.create_default_context()

    def create_context(*, cafile):
        captured["cafile"] = cafile
        return context

    real_client = httpx.Client

    def construct(**kwargs):
        captured.update(kwargs)
        return real_client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"status": "green"})))

    monkeypatch.setattr("ai_soc.indexer.ssl.create_default_context", create_context)
    monkeypatch.setattr("ai_soc.indexer.httpx.Client", construct)
    with WazuhIndexerClient("https://indexer.test", ca_bundle="custom-ca.pem") as client:
        assert client.health()["connected"] is True
        assert captured["cafile"] == "custom-ca.pem"
        assert captured["verify"] is context
        assert captured["follow_redirects"] is False
        assert captured["trust_env"] is False


def test_invalid_ca_bundle_is_safe_status(tmp_path):
    client = WazuhIndexerClient("https://indexer.test", ca_bundle=str(tmp_path / "missing-secret.pem"))
    assert client.health()["status"] == "invalid_ca_bundle"


def test_global_scroll_cleanup_token_is_never_used():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json=page([], "_all"))

    with Repository(":memory:") as repository:
        result = make_client(handler).collect(repository)
        assert result["status"] == "invalid_scroll_id"
        assert len(calls) == 1


@pytest.mark.parametrize("kwargs", [{"page_size": 0}, {"page_size": True}, {"page_size": 5001}, {"max_pages": 0}, {"since": datetime(2026, 1, 1)}])
def test_invalid_collection_bounds_rejected(kwargs):
    client = make_client(lambda request: pytest.fail("No request allowed"))
    with Repository(":memory:") as repository:
        with pytest.raises(ValueError):
            client.collect(repository, **kwargs)
