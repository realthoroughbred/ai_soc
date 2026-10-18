import json
from datetime import datetime, timezone

import httpx
import pytest

from ai_soc.reputation import ENDPOINT, ReputationClient


def valid(ip="8.8.8.8", score=12, reports=3):
    return {"data": {"ipAddress": ip, "abuseConfidenceScore": score, "totalReports": reports, "untrusted_unused": "never echoed"}}


def client(handler, key="test-secret-api-key", **kwargs):
    return ReputationClient(key, client=httpx.Client(transport=httpx.MockTransport(handler)), **kwargs)


def test_missing_key_disabled_without_network():
    api = client(lambda request: pytest.fail("No network request permitted"), key="")
    result = api.check("8.8.8.8")
    assert result["status"] == "disabled"
    assert result["source"] == "AbuseIPDB"
    assert result["abuse_confidence_score"] is None
    assert result["total_reports"] is None
    assert datetime.fromisoformat(result["checked_at"]).tzinfo == timezone.utc


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "192.0.2.1", "198.51.100.23", "203.0.113.77", "169.254.1.1", "224.0.0.1", "255.255.255.255", "0.0.0.0", "::1", "::", "2001:db8::1", "fc00::1", "fe80::1", "ff02::1"])
def test_non_global_documentation_reserved_addresses_never_sent(ip):
    api = client(lambda request: pytest.fail("Private/test address must not be sent"))
    result = api.check(ip)
    assert result["status"] == "not_applicable"
    assert result["abuse_confidence_score"] is None


@pytest.mark.parametrize("ip", ["bad-ip", "8.8.8.8/24", "8.8.8.8:53", "fe80::1%eth0", "", None, 123])
def test_invalid_addresses_are_safe_errors(ip):
    api = client(lambda request: pytest.fail("Invalid address must not be sent"))
    result = api.check(ip)
    assert result["status"] == "error"
    assert result["error"] == "invalid_ip"
    assert result["ip"] is None


def test_success_uses_fixed_read_only_endpoint_key_header_and_query():
    def handler(request):
        assert request.method == "GET"
        assert str(request.url).split("?")[0] == ENDPOINT
        assert request.headers["Key"] == "test-secret-api-key"
        assert request.headers["Accept"] == "application/json"
        assert dict(request.url.params) == {"ipAddress": "8.8.8.8", "maxAgeInDays": "90"}
        assert "test-secret" not in str(request.url)
        return httpx.Response(200, json=valid())

    result = client(handler).check(" 8.8.8.8 ")
    assert result["status"] == "ok"
    assert result["abuse_confidence_score"] == 12
    assert result["total_reports"] == 3
    assert result["cached"] is False
    assert "test-secret" not in json.dumps(result)
    assert "never echoed" not in json.dumps(result)


def test_public_ipv6_is_canonicalized_and_equivalent_response_matches():
    def handler(request):
        assert request.url.params["ipAddress"] == "2001:4860:4860::8888"
        return httpx.Response(200, json=valid("2001:4860:4860:0:0:0:0:8888"))

    result = client(handler).check("2001:4860:4860:0000:0000:0000:0000:8888")
    assert result["status"] == "ok"
    assert result["ip"] == "2001:4860:4860::8888"


def test_success_cache_expiry_and_mutation_isolation(monkeypatch):
    clock = {"now": 100.0, "calls": 0}
    monkeypatch.setattr("ai_soc.reputation.time.monotonic", lambda: clock["now"])

    def handler(request):
        clock["calls"] += 1
        return httpx.Response(200, json=valid(score=clock["calls"]))

    api = client(handler, ttl_seconds=30)
    first = api.check("8.8.8.8")
    checked_at = first["checked_at"]
    first["abuse_confidence_score"] = 99
    second = api.check("8.8.8.8")
    assert second["abuse_confidence_score"] == 1
    assert second["checked_at"] == checked_at
    assert second["cached"] is True
    second["status"] = "poisoned"
    assert api.check("8.8.8.8")["status"] == "ok"
    assert clock["calls"] == 1
    clock["now"] = 130
    assert api.check("8.8.8.8")["abuse_confidence_score"] == 2
    assert clock["calls"] == 2


def test_zero_ttl_disables_cache():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json=valid())

    api = client(handler, ttl_seconds=0)
    api.check("8.8.8.8")
    assert api.check("8.8.8.8")["cached"] is False
    assert len(calls) == 2


@pytest.mark.parametrize("status", [401, 403, 429, 500, 302])
def test_http_errors_not_cached_sanitized_redirect_not_followed(status):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(status, text="test-secret-api-key upstream credential", headers={"location": "https://other.test/steal"})

    api = client(handler)
    first = api.check("8.8.8.8")
    second = api.check("8.8.8.8")
    assert first["status"] == second["status"] == "error"
    assert first["error"] == f"http_{status}"
    assert first["abuse_confidence_score"] is None
    assert "secret" not in json.dumps(first)
    assert len(calls) == 2


@pytest.mark.parametrize("exception,code", [(httpx.ReadTimeout("test-secret-api-key"), "timeout"), (httpx.ConnectError("test-secret-api-key"), "connection_error")])
def test_network_failures_safe(exception, code):
    def handler(request):
        raise exception

    result = client(handler).check("8.8.8.8")
    assert result["status"] == "error"
    assert result["error"] == code
    assert "secret" not in json.dumps(result)


@pytest.mark.parametrize("score", [None, True, False, "10", 0.0, -1, 101, [], {}])
def test_scores_are_strict_integer_percentages(score):
    result = client(lambda request: httpx.Response(200, json=valid(score=score))).check("8.8.8.8")
    assert result["status"] == "error"
    assert result["error"] == "invalid_reputation_score"
    assert result["abuse_confidence_score"] is None


@pytest.mark.parametrize("reports", [None, True, "1", 1.0, -1, 2**63, [], {}])
def test_report_counts_are_bounded_nonnegative_integers(reports):
    result = client(lambda request: httpx.Response(200, json=valid(reports=reports))).check("8.8.8.8")
    assert result["status"] == "error"
    assert result["error"] == "invalid_report_count"


@pytest.mark.parametrize("payload,code", [([], "invalid_response"), ({"errors": [{"detail": "secret"}]}, "invalid_response"), ({"data": None}, "invalid_response"), (valid("1.1.1.1"), "response_ip_mismatch"), (valid("invalid"), "invalid_response_ip"), (valid(134744072), "invalid_response_ip")])
def test_malformed_or_mismatched_response_rejected(payload, code):
    result = client(lambda request: httpx.Response(200, json=payload)).check("8.8.8.8")
    assert result["status"] == "error"
    assert result["error"] == code
    assert "secret" not in json.dumps(result)


def test_non_json_response_is_safe_error():
    result = client(lambda request: httpx.Response(200, text="secret HTML page")).check("8.8.8.8")
    assert result["error"] == "invalid_response_json"
    assert "secret" not in json.dumps(result)


def test_response_size_limit(monkeypatch):
    monkeypatch.setattr("ai_soc.reputation.MAX_RESPONSE_BYTES", 20)
    result = client(lambda request: httpx.Response(200, content=b"x" * 21)).check("8.8.8.8")
    assert result["error"] == "response_too_large"


def test_context_manager_keeps_injected_client_open():
    transport_client = httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=valid())))
    with ReputationClient("key", client=transport_client) as api:
        assert api.check("8.8.8.8")["status"] == "ok"
    assert not transport_client.is_closed
    transport_client.close()


def test_created_client_has_tls_and_redirect_protection_and_is_closed(monkeypatch):
    captured = {}
    real_client = httpx.Client

    def construct(**kwargs):
        captured.update(kwargs)
        captured["client"] = real_client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=valid())))
        return captured["client"]

    monkeypatch.setattr("ai_soc.reputation.httpx.Client", construct)
    with ReputationClient("key") as api:
        assert api.check("8.8.8.8")["status"] == "ok"
        assert captured["verify"] is True
        assert captured["follow_redirects"] is False
        assert captured["trust_env"] is False
    assert captured["client"].is_closed


@pytest.mark.parametrize("kwargs", [{"api_key": "key\nsecret"}, {"api_key": None}, {"timeout": 0}, {"timeout": float("nan")}, {"ttl_seconds": -1}, {"ttl_seconds": True}])
def test_invalid_configuration_rejected_safely(kwargs):
    with pytest.raises(ValueError) as captured:
        ReputationClient(**kwargs)
    assert "secret" not in str(captured.value)
