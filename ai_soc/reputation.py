"""Optional read-only AbuseIPDB reputation checks with a small success cache.

API reference: https://docs.abuseipdb.com/#check-endpoint
Reputation is third-party context, not proof of compromise or benign behavior.
This module never reports addresses to AbuseIPDB and never blocks an address.
"""
from __future__ import annotations

import copy
import ipaddress
import json
import math
import time
from datetime import datetime, timezone
from typing import Any

import httpx

ENDPOINT = "https://api.abuseipdb.com/api/v2/check"
MAX_RESPONSE_BYTES = 1_000_000
MAX_CACHE_ENTRIES = 1024


class ReputationError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class ReputationClient:
    def __init__(
        self, api_key: str = "", client: httpx.Client | None = None,
        timeout: float = 10, ttl_seconds: float = 300,
    ):
        if not isinstance(api_key, str):
            raise ValueError("Reputation API key must be a string")
        key = api_key.strip()
        if any(ord(character) < 33 or ord(character) > 126 for character in key):
            raise ValueError("Reputation API key contains invalid header characters")
        if isinstance(timeout, bool) or not isinstance(timeout, (float, int)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Reputation timeout must be positive and finite")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (float, int)) or not math.isfinite(ttl_seconds) or ttl_seconds < 0:
            raise ValueError("Reputation TTL must be nonnegative and finite")
        self._key = key
        self._client = client
        self._owns_client = client is None
        self.timeout = timeout
        self.ttl_seconds = ttl_seconds
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}

    def close(self) -> None:
        if self._owns_client and self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> ReputationClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @staticmethod
    def _result(ip: str | None, status: str, **extra: Any) -> dict[str, Any]:
        return {
            "status": status, "source": "AbuseIPDB", "ip": ip,
            "abuse_confidence_score": None, "total_reports": None,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "max_age_days": 90, "cached": False, **extra,
        }

    def _fetch(self, canonical_ip: str) -> dict[str, Any]:
        if self._client is None:
            self._client = httpx.Client(timeout=self.timeout, verify=True, follow_redirects=False, trust_env=False)
        try:
            with self._client.stream(
                "GET", ENDPOINT,
                params={"ipAddress": canonical_ip, "maxAgeInDays": "90"},
                headers={"Key": self._key, "Accept": "application/json"},
                timeout=self.timeout, follow_redirects=False,
            ) as response:
                if not 200 <= response.status_code < 300:
                    raise ReputationError(f"http_{response.status_code}")
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise ReputationError("response_too_large")
            payload = json.loads(body)
        except httpx.TimeoutException:
            raise ReputationError("timeout") from None
        except httpx.HTTPError:
            raise ReputationError("connection_error") from None
        except (ValueError, UnicodeDecodeError):
            raise ReputationError("invalid_response_json") from None
        if not isinstance(payload, dict) or "errors" in payload or not isinstance(payload.get("data"), dict):
            raise ReputationError("invalid_response")
        data = payload["data"]
        reported_ip = data.get("ipAddress")
        try:
            if not isinstance(reported_ip, str):
                raise ValueError("invalid IP type")
            response_ip = str(ipaddress.ip_address(reported_ip))
        except ValueError:
            raise ReputationError("invalid_response_ip") from None
        if response_ip != canonical_ip:
            raise ReputationError("response_ip_mismatch")
        score = data.get("abuseConfidenceScore")
        reports = data.get("totalReports")
        if type(score) is not int or not 0 <= score <= 100:
            raise ReputationError("invalid_reputation_score")
        if type(reports) is not int or not 0 <= reports <= 2**63 - 1:
            raise ReputationError("invalid_report_count")
        return self._result(canonical_ip, "ok", abuse_confidence_score=score, total_reports=reports)

    def check(self, ip: str) -> dict[str, Any]:
        """Query only explicitly supplied global unicast addresses.

        Disabled/error/not-applicable responses have unknown scores (None),
        never a synthetic zero. checked_at is the UTC time of this check;
        cached successes retain their original observation time.
        """
        try:
            if not isinstance(ip, str) or "%" in ip:
                raise ValueError("invalid input")
            address = ipaddress.ip_address(ip.strip())
        except ValueError:
            return self._result(None, "error", error="invalid_ip")
        canonical_ip = str(address)
        if not self._key:
            return self._result(canonical_ip, "disabled", reason="api_key_not_configured")
        if not address.is_global or address.is_private or address.is_reserved or address.is_loopback or address.is_multicast or address.is_link_local or address.is_unspecified:
            return self._result(canonical_ip, "not_applicable", reason="non_global_ip")
        now = time.monotonic()
        cached = self._cache.get(canonical_ip)
        if cached is not None:
            expires, result = cached
            if now < expires:
                return {**copy.deepcopy(result), "cached": True}
            del self._cache[canonical_ip]
        try:
            result = self._fetch(canonical_ip)
        except ReputationError as exc:
            return self._result(canonical_ip, "error", error=exc.code)
        if self.ttl_seconds > 0:
            self._cache = {key: entry for key, entry in self._cache.items() if entry[0] > now}
            if len(self._cache) >= MAX_CACHE_ENTRIES:
                oldest = min(self._cache, key=lambda key: self._cache[key][0])
                del self._cache[oldest]
            self._cache[canonical_ip] = (time.monotonic() + self.ttl_seconds, copy.deepcopy(result))
        return copy.deepcopy(result)
