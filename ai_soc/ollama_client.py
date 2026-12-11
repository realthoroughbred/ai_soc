"""Explicit, read-only Ollama requests and grounded structured analysis.

No request is made during construction. A failed model request is a deferred
Ollama result; offline demonstration is a separately selected application mode.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
import sqlite3
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ai_soc.models import AnalysisResult, Event

PROMPT_PATH = Path(__file__).resolve().parents[1] / "prompts" / "analysis_system.txt"
MAX_RESPONSE_BYTES = 2_000_000
MAX_LOG_CHARS = 12_000
MAX_EVIDENCE_FACTS = 2000
MAX_MAPPING_ITEMS = 200


class OllamaError(RuntimeError):
    """A safe error code, deliberately excluding URLs and response bodies."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class ModelJudgment(BaseModel):
    """Only model-owned fields; identifying and audit fields are bound locally."""

    model_config = ConfigDict(extra="forbid", strict=True)
    classification: Literal["normal", "false_positive", "attack", "deferred"]
    confidence: float = Field(ge=0.0, le=1.0, allow_inf_nan=False)
    severity: Literal["info", "low", "medium", "high", "critical", "unknown"]
    summary: str = Field(min_length=1, max_length=4000)
    evidence: list[str] = Field(max_length=50)
    recommended_actions: list[str] = Field(max_length=20)
    related_rule_ids: list[str] = Field(max_length=100)


def _json(value: Any) -> str:
    # Escape delimiter characters so log text cannot close its data envelope.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False).replace(
        "<", "\\u003c"
    ).replace(">", "\\u003e")


def evidence_facts(event: Event, statistics: dict) -> list[str]:
    """Canonical exact-match citations, excluding raw prose and absent fields."""
    facts: list[str] = []
    normalized = event.model_dump(mode="json", exclude={
        "raw", "full_log", "rule_description", "normalization_warnings"
    })

    def visit(prefix: str, value: Any, depth: int = 0) -> None:
        if len(facts) >= MAX_EVIDENCE_FACTS or depth > 8:
            return
        if isinstance(value, dict):
            for key, child in sorted(value.items(), key=lambda item: str(item[0]))[:MAX_MAPPING_ITEMS]:
                if len(str(key)) > 200:
                    continue
                visit(f"{prefix}.{key}", child, depth + 1)
        elif isinstance(value, list):
            for index, child in enumerate(value[:100]):
                visit(f"{prefix}[{index}]", child, depth + 1)
        elif value is not None and isinstance(value, (str, int, float, bool)):
            if isinstance(value, float) and not math.isfinite(value):
                return
            if isinstance(value, str) and (not value or len(value) > 1000):
                return
            facts.append(f"{prefix}={_json(value)}")

    visit("event", normalized)
    # Prioritize bounded core facts. Alphabetical traversal previously allowed a
    # large category histogram to consume the budget before recent-window data.
    for key, value in sorted(statistics.items()):
        if not isinstance(value, (dict, list)):
            visit(f"statistics.{key}", value)
    priority = ("windows", "missing_field_counts", "ip_reputation", "conditions")
    for key in priority:
        if key in statistics:
            visit(f"statistics.{key}", statistics[key])
    for key, value in sorted(statistics.items()):
        if key not in priority and isinstance(value, (dict, list)):
            visit(f"statistics.{key}", value)
    return facts


def build_analysis_messages(event: Event, statistics: dict) -> list[dict[str, str]]:
    prompt = PROMPT_PATH.read_text(encoding="utf-8")
    payload = {
        "allowed_evidence": evidence_facts(event, statistics),
        "context_note": "Evidence is bounded. Omitted entries are unknown, never zero. Raw text may be truncated.",
        "untrusted_log_text": {
            "rule_description": event.rule_description[:4000],
            "full_log": event.full_log[:MAX_LOG_CHARS],
        },
        "output_schema": ModelJudgment.model_json_schema(),
    }
    return [
        {"role": "system", "content": prompt},
        {"role": "user", "content": "<UNTRUSTED_EVENT_DATA>\n" + _json(payload)
         + "\n</UNTRUSTED_EVENT_DATA>\nAnalyze only the observations in this data."},
    ]


def deferred_result(
    event: Event, statistics: dict, model: str | None, status: str,
    *, mode: Literal["ollama", "agent"] = "ollama",
) -> AnalysisResult:
    return AnalysisResult(
        event_id=event.event_id, source_ip=event.source_ip,
        classification="deferred", confidence=0.0, severity="unknown",
        summary="분석 보류: 모델 응답 또는 관측 근거를 검증할 수 없습니다.",
        evidence=[], recommended_actions=["연결 상태와 입력 로그를 확인한 후 재분석하세요."],
        related_rule_ids=[event.rule_id] if event.rule_id else [],
        mode=mode, model=model or None, status=status,
        limitations=[f"Ollama 처리 상태: {status}", "데모 규칙 결과로 대체하지 않았습니다."],
        statistics=statistics,
    )


def validate_judgment(
    content: str, event: Event, statistics: dict, model: str,
    *, mode: Literal["ollama", "agent"] = "ollama",
) -> AnalysisResult:
    """Reject unverifiable citations and bind audit values to application data."""
    try:
        judgment = ModelJudgment.model_validate_json(content)
    except (ValidationError, ValueError):
        return deferred_result(event, statistics, model, "invalid_model_output", mode=mode)
    allowed = set(evidence_facts(event, statistics))
    if any(item not in allowed for item in judgment.evidence):
        return deferred_result(event, statistics, model, "unsupported_evidence", mode=mode)
    rule_counts = statistics.get("rule_counts", {})
    rules = set(str(rule) for rule in rule_counts) if isinstance(rule_counts, dict) else set()
    if event.rule_id:
        rules.add(event.rule_id)
    if any(rule not in rules for rule in judgment.related_rule_ids):
        return deferred_result(event, statistics, model, "unsupported_rule", mode=mode)
    # Direct Ollama results must not claim a confirmed false positive
    # without application-verified benign support.
    # This exception is strictly limited to the built-in synthetic demo.
    if judgment.classification == "false_positive":
        demo_benign_support = (
            event.source == "sample"
            and event.synthetic
            and event.source_ip == "192.0.2.50"
            and event.category == "monitoring"
        )
        if not demo_benign_support:
            return deferred_result(
                event, statistics, model,
                "review_missing_benign_support", mode=mode
            )

    if judgment.classification != "deferred" and (
        not judgment.evidence or event.source_ip is None or event.timestamp is None
    ):
        return deferred_result(event, statistics, model, "insufficient_evidence", mode=mode)

    # Catch fabricated concrete IPs in narrative fields as well as citations.
    # This is a guard, not a semantic proof of all free-text model claims.
    narrative = " ".join([judgment.summary, *judgment.recommended_actions])
    known_ips = set()
    for value in (event.source_ip, event.destination_ip):
        try:
            known_ips.add(str(ipaddress.ip_address(value)))
        except ValueError:
            pass
    candidates = re.findall(r"(?<![A-Za-z0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9.])", narrative)
    candidates += re.findall(r"(?<![A-Za-z0-9:])[A-Fa-f0-9]*:[A-Fa-f0-9:]+(?![A-Za-z0-9:])", narrative)
    for token in candidates:
        try:
            address = str(ipaddress.ip_address(token))
        except ValueError:
            continue
        if address not in known_ips:
            return deferred_result(event, statistics, model, "unsupported_address", mode=mode)
    return AnalysisResult(
        **judgment.model_dump(), event_id=event.event_id,
        source_ip=event.source_ip, mode=mode, model=model, statistics=statistics,
        limitations=[
            "모델의 해석이며 실제 침해 확정이 아닙니다. 관리자 검토가 필요합니다.",
            "근거 문자열과 규칙 ID를 검증했지만 자연어 해석의 모든 주장을 자동 증명하지는 않습니다.",
        ],
    )


class OllamaClient:
    def __init__(
        self, base_url: str, model: str = "", timeout: float = 60.0,
        client: httpx.Client | None = None,
        gate_path: str | Path | None = None,
    ):
        try:
            url = httpx.URL(base_url)
            valid = url.scheme in {"http", "https"} and bool(url.host)
            valid = valid and not url.userinfo and not url.query and not url.fragment
        except (httpx.InvalidURL, TypeError):
            valid = False
        if not valid:
            raise ValueError("Ollama URL must use HTTP(S), without credentials/query/fragment")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Ollama timeout must be positive and finite")
        self.base_url = str(url).rstrip("/")
        self.model = model
        self.timeout = timeout
        self._client = client
        self._owns_client = client is None
        self.gate_path = Path(gate_path) if gate_path is not None else Path(__file__).resolve().parents[1] / "var" / "llm_gate.db"

    def close(self) -> None:
        if self._owns_client and self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> OllamaClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        if self._client is None:
            self._client = httpx.Client(timeout=self.timeout, follow_redirects=False, trust_env=False)
        try:
            with self._client.stream(
                method, self.base_url + path, json=payload, timeout=self.timeout,
                follow_redirects=False,
            ) as response:
                if not 200 <= response.status_code < 300:
                    raise OllamaError(f"http_{response.status_code}")
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise OllamaError("response_too_large")
            data = json.loads(body)
        except httpx.TimeoutException:
            raise OllamaError("timeout") from None
        except httpx.HTTPError:
            raise OllamaError("connection_error") from None
        except (ValueError, UnicodeDecodeError):
            raise OllamaError("invalid_response_json") from None
        if not isinstance(data, dict) or "error" in data:
            raise OllamaError("invalid_response")
        return data

    def _model(self, model: str | None) -> str:
        selected = model or self.model
        if not selected or not selected.strip():
            raise OllamaError("model_not_configured")
        return selected.strip()

    def list_models(self) -> list[str]:
        data = self._request("GET", "/api/tags")
        models = data.get("models")
        if not isinstance(models, list):
            raise OllamaError("invalid_models_response")
        names = []
        for item in models:
            if not isinstance(item, dict):
                raise OllamaError("invalid_models_response")
            name = item.get("name", item.get("model"))
            if not isinstance(name, str) or not name.strip():
                raise OllamaError("invalid_models_response")
            if name not in names:
                names.append(name)
        return names

    def health(self) -> dict:
        try:
            models = self.list_models()
            return {"connected": True, "status": "connected", "models": models,
                    "model_available": self.model in models if self.model else None}
        except OllamaError as exc:
            return {"connected": False, "status": exc.code, "models": [], "error": exc.code}

    def supports_tools(self, model: str | None = None) -> bool:
        data = self._request("POST", "/api/show", {"model": self._model(model)})
        capabilities = data.get("capabilities", [])
        return isinstance(capabilities, list) and "tools" in capabilities

    def chat(
        self, messages: list[dict], model: str | None = None,
        tools: list[dict] | None = None, format: dict | str | None = None,
    ) -> dict:
        payload: dict[str, Any] = {"model": self._model(model), "messages": messages,
                                   "stream": False, "options": {"temperature": 0}}
        if tools is not None:
            payload["tools"] = tools
        if format is not None:
            payload["format"] = format
        # Separate UI/worker processes share one model-generation slot. Gate
        # acquisition and its heartbeat happen only for an explicit chat call.
        from ai_soc.llm_gate import GateBusy, LeaseGate
        try:
            with LeaseGate(self.gate_path).hold(timeout=self.timeout, lease_seconds=max(90.0, self.timeout + 30.0)):
                data = self._request("POST", "/api/chat", payload)
        except GateBusy:
            raise OllamaError("llm_busy") from None
        except (sqlite3.Error, OSError):
            raise OllamaError("llm_gate_unavailable") from None
        message = data.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content", ""), str):
            raise OllamaError("invalid_chat_response")
        if data.get("done") is False:
            raise OllamaError("incomplete_response")
        return data

    def analyze(self, event: Event, statistics: dict, model: str | None = None) -> AnalysisResult:
        selected = model or self.model
        try:
            selected = self._model(model)
            messages = build_analysis_messages(event, statistics)
            response = self.chat(messages, model=selected, format=ModelJudgment.model_json_schema())
            content = response["message"].get("content", "")
            return validate_judgment(content, event, statistics, selected)
        except OllamaError as exc:
            return deferred_result(event, statistics, selected, exc.code)
        except (OSError, TypeError, ValueError):
            return deferred_result(event, statistics, selected, "invalid_analysis_input")
