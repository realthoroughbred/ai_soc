"""Read-only Wazuh Indexer collection using an OpenSearch scroll snapshot.

References:
https://docs.opensearch.org/latest/api-reference/search-apis/scroll/
https://documentation.wazuh.com/current/user-manual/indexer-api/getting-started.html

The sole DELETE request releases this client's search cursor. It never deletes
documents, indexes, or another client's cursors. No requests occur on import or
construction. External response bodies and credentials are never error details.
"""
from __future__ import annotations

import json
import math
import re
import sqlite3
import ssl
from datetime import datetime, timezone
from typing import Any, Callable

import httpx

from ai_soc.ingestion import normalize_event
from ai_soc.storage import Repository

MAX_RESPONSE_BYTES = 32 * 1024 * 1024
SCROLL_KEEPALIVE = "2m"


class IndexerError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _time(value: datetime | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("Indexer time boundaries must be timezone-aware datetimes")
    return value.astimezone(timezone.utc).isoformat()


class WazuhIndexerClient:
    def __init__(
        self, base_url: str, username: str = "", password: str = "",
        index: str = "wazuh-alerts-*", verify_tls: bool = True,
        ca_bundle: str = "", timeout: float = 30,
        client: httpx.Client | None = None,
    ):
        if not isinstance(index, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._*\-]{0,254}", index):
            raise ValueError("Indexer index must be a single safe lowercase index pattern")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Indexer timeout must be positive and finite")
        if not isinstance(verify_tls, bool):
            raise ValueError("verify_tls must be a boolean")
        if ca_bundle and not verify_tls:
            raise ValueError("A CA bundle requires TLS verification to be enabled")
        if not isinstance(username, str) or not isinstance(password, str):
            raise ValueError("Indexer credentials must be strings")
        self.base_url = ""
        self._configuration_error: str | None = None
        if not base_url:
            self._configuration_error = "not_configured"
        else:
            try:
                url = httpx.URL(base_url)
                valid = url.scheme in {"http", "https"} and bool(url.host)
                valid = valid and not url.userinfo and not url.query and not url.fragment
            except (httpx.InvalidURL, TypeError):
                valid = False
            if not valid:
                raise ValueError("Indexer URL must use HTTP(S) without credentials, query, or fragment")
            self.base_url = str(url).rstrip("/")
        if bool(username) != bool(password):
            self._configuration_error = "incomplete_credentials"
        self.index = index
        self.verify_tls = verify_tls
        self.ca_bundle = ca_bundle
        self.timeout = timeout
        self._auth = httpx.BasicAuth(username, password) if username and password else None
        self._client = client
        self._owns_client = client is None

    def close(self) -> None:
        if self._owns_client and self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> WazuhIndexerClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _request(self, method: str, path: str, payload: dict | None = None, params: dict | None = None) -> dict:
        if self._configuration_error:
            raise IndexerError(self._configuration_error)
        if self._client is None:
            verification: bool | ssl.SSLContext = self.verify_tls
            if self.ca_bundle:
                try:
                    verification = ssl.create_default_context(cafile=self.ca_bundle)
                except (OSError, ssl.SSLError, TypeError):
                    raise IndexerError("invalid_ca_bundle") from None
            self._client = httpx.Client(verify=verification, timeout=self.timeout, follow_redirects=False, trust_env=False)
        try:
            with self._client.stream(
                method, self.base_url + path, json=payload, params=params,
                auth=self._auth, timeout=self.timeout, follow_redirects=False,
            ) as response:
                if not 200 <= response.status_code < 300:
                    raise IndexerError(f"http_{response.status_code}")
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise IndexerError("response_too_large")
            data = json.loads(body)
        except httpx.TimeoutException:
            raise IndexerError("timeout") from None
        except httpx.HTTPError:
            raise IndexerError("connection_error") from None
        except (ValueError, UnicodeDecodeError):
            raise IndexerError("invalid_response_json") from None
        if not isinstance(data, dict) or "error" in data:
            raise IndexerError("invalid_response")
        return data

    def health(self) -> dict[str, Any]:
        tls_verified = self.verify_tls and self.base_url.startswith("https://")
        try:
            response = self._request("GET", "/_cluster/health")
            if response.get("status") not in ("green", "yellow", "red"):
                raise IndexerError("invalid_health_response")
            return {"connected": True, "status": "connected", "cluster_status": response["status"], "tls_verified": tls_verified}
        except IndexerError as exc:
            return {"connected": False, "status": exc.code, "error": exc.code, "tls_verified": tls_verified}

    def collect(
        self, repository: Repository, since: datetime | None = None,
        until: datetime | None = None, page_size: int = 500,
        max_pages: int = 200, cancelled: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """Read a stable snapshot; overlapping time ranges safely deduplicate.

        A completed collection ends at an empty hits page. If the page cap is
        reached first, truncation is explicit, even when the final page happens
        to be full or the server's total-hits estimate suggests completion.
        Only ``status == 'completed'`` is suitable for advancing a checkpoint.
        Rows without a valid event timestamp remain observable if no timestamp
        filter was requested; time-filtered searches cannot return those rows.
        """
        if isinstance(page_size, bool) or not isinstance(page_size, int) or not 1 <= page_size <= 5000:
            raise ValueError("page_size must be an integer from 1 to 5000")
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= 10000:
            raise ValueError("max_pages must be an integer from 1 to 10000")
        start, end = _time(since), _time(until)
        if since is not None and until is not None and since > until:
            raise ValueError("since must not be after until")
        query: dict[str, Any] = {"match_all": {}}
        if start is not None or end is not None:
            boundaries = {}
            if start is not None:
                boundaries["gte"] = start
            if end is not None:
                boundaries["lte"] = end
            query = {"range": {"timestamp": boundaries}}
        result: dict[str, Any] = {
            "inserted": 0, "duplicates": 0, "rejected": 0,
            "errors": [], "status": "completed", "truncated": False,
            "pages": 0, "scanned": 0, "cleanup_status": "not_required",
        }
        scroll_id: str | None = None
        cursor_ids: list[str] = []

        def record_error(code: str, stage: str, **details: int) -> None:
            if len(result["errors"]) < 100:
                result["errors"].append({"code": code, "stage": stage, **details})

        try:
            if cancelled is not None and cancelled():
                raise IndexerError("cancelled")
            response = self._request(
                "POST", f"/{self.index}/_search",
                {"size": page_size, "sort": ["_doc"], "track_total_hits": True, "query": query},
                {"scroll": SCROLL_KEEPALIVE, "allow_partial_search_results": "false"},
            )
            for page in range(1, max_pages + 1):
                result["pages"] = page
                received_cursor = response.get("_scroll_id")
                if received_cursor is not None:
                    if not isinstance(received_cursor, str) or not received_cursor or received_cursor == "_all" or len(received_cursor) > 1_000_000:
                        raise IndexerError("invalid_scroll_id")
                    scroll_id = received_cursor
                    if scroll_id not in cursor_ids:
                        cursor_ids.append(scroll_id)
                hits_container = response.get("hits")
                if not isinstance(hits_container, dict) or not isinstance(hits_container.get("hits"), list):
                    raise IndexerError("invalid_search_response")
                hits = hits_container["hits"]
                result["scanned"] += len(hits)
                events = []
                for row, hit in enumerate(hits, start=1):
                    try:
                        if not isinstance(hit, dict) or not isinstance(hit.get("_source"), dict):
                            raise ValueError("invalid hit")
                        events.append(normalize_event(hit, source="indexer"))
                    except (ValueError, TypeError, RecursionError):
                        result["rejected"] += 1
                        record_error("invalid_alert", "normalize", page=page, row=row)
                if events:
                    try:
                        counts = repository.insert_events(events)
                    except (sqlite3.Error, ValueError):
                        raise IndexerError("storage_error") from None
                    result["inserted"] += counts["inserted"]
                    result["duplicates"] += counts["duplicates"]
                if response.get("timed_out") is True:
                    raise IndexerError("search_timed_out")
                shards = response.get("_shards", {})
                if not isinstance(shards, dict):
                    raise IndexerError("invalid_shard_status")
                failed = shards.get("failed", 0)
                if not isinstance(failed, int) or isinstance(failed, bool) or failed < 0:
                    raise IndexerError("invalid_shard_status")
                if failed:
                    raise IndexerError("shard_failure")
                if not hits:
                    result["status"] = "completed_with_rejections" if result["rejected"] else "completed"
                    break
                if scroll_id is None:
                    raise IndexerError("missing_scroll_id")
                if page == max_pages:
                    result["status"] = "truncated"
                    result["truncated"] = True
                    record_error("page_limit_reached", "pagination", page=page)
                    break
                if cancelled is not None and cancelled():
                    raise IndexerError("cancelled")
                response = self._request("POST", "/_search/scroll", {"scroll": SCROLL_KEEPALIVE, "scroll_id": scroll_id})
        except IndexerError as exc:
            result["status"] = "partial" if result["scanned"] else exc.code
            result["error"] = exc.code
            record_error(exc.code, "collection", page=result["pages"])
        finally:
            if cursor_ids:
                try:
                    cleanup = self._request("DELETE", "/_search/scroll", {"scroll_id": cursor_ids})
                    if cleanup.get("succeeded") is not True:
                        raise IndexerError("cleanup_not_confirmed")
                    result["cleanup_status"] = "released"
                except IndexerError as exc:
                    result["cleanup_status"] = "failed"
                    record_error(exc.code, "cleanup")
        return result
