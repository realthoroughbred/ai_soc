"""Evaluate observed decisions against declared synthetic fixture expectations.

Expectations describe the fixture author's intent, not proven security ground
truth. The analyzer's returned labels are always preserved, including disagreement
and deferred errors. Importing this module does not contact a model server.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from ai_soc.models import utc_now

if TYPE_CHECKING:
    from ai_soc.service import SOCService


CLASSIFICATIONS = ("normal", "false_positive", "attack", "deferred")
SAMPLE_EXPECTATIONS = (
    {
        "scenario": "normal_ssh", "source_ip": "192.0.2.10", "expected": "normal",
        "rationale": "합성 정상 SSH 시나리오: 명시적 인증 성공과 낮은 탐지 레벨.",
    },
    {
        "scenario": "ssh_brute_force", "source_ip": "198.51.100.23", "expected": "attack",
        "rationale": "합성 반복 실패 시나리오: 동일 출발지의 5분 내 집중 인증 실패.",
    },
    {
        "scenario": "approved_monitoring", "source_ip": "192.0.2.50", "expected": "false_positive",
        "rationale": "샘플 제작 시 정의한 승인 모니터링 시나리오. 실제 운영 승인 근거는 아님.",
    },
    {
        "scenario": "insufficient_evidence", "source_ip": None, "expected": "deferred",
        "rationale": "출발지 IP가 없는 합성 시나리오: 관측 근거 부족으로 보류 기대.",
    },
)


def run_evaluation(service: SOCService, mode: str = "demo_rules", model: str | None = None) -> dict[str, Any]:
    """Analyze one latest event per declared scenario and return an audit report.

    An empty/missing fixture is reported rather than silently generated or scored
    as success. Use ``service.ingest()`` first. Each analysis uses the normal
    service path, so original results and reports remain persisted unchanged.
    """
    if mode not in {"demo_rules", "ollama", "agent"}:
        raise ValueError("평가 방식은 demo_rules, ollama 또는 agent여야 합니다.")
    if service.settings.data_source != "sample":
        raise ValueError("고정 기대값 평가는 DATA_SOURCE=sample 전용입니다.")
    events = [event for event in service.repository.list_events(limit=None)
              if event.source == "sample" and event.synthetic]
    minimum_time = datetime.min.replace(tzinfo=timezone.utc)
    samples = []
    confusion = {expected: {actual: 0 for actual in CLASSIFICATIONS} for expected in CLASSIFICATIONS}
    completed = returned = correct_completed = 0
    for expectation in SAMPLE_EXPECTATIONS:
        scenario = expectation["scenario"]
        candidates = [event for event in events
                      if event.source_ip == expectation["source_ip"]
                      and event.raw.get("scenario") == scenario]
        row: dict[str, Any] = {
            **expectation, "event_id": None, "actual": None, "pass": False,
            "analysis_id": None, "status": "missing_sample", "actual_mode": None,
        }
        if candidates:
            selected = max(candidates, key=lambda event: (event.timestamp or minimum_time, event.event_id))
            row["event_id"] = selected.event_id
            try:
                result = service.analyze(selected.event_id, mode=mode, model=model)
            except Exception as exc:
                # Exception text may contain endpoint URLs, paths, or credentials.
                row["status"] = "evaluation_error"
                row["error_type"] = type(exc).__name__
            else:
                row.update(actual=result.classification, analysis_id=result.analysis_id,
                           status=result.status, actual_mode=result.mode, confidence=result.confidence)
                row["pass"] = result.classification == expectation["expected"] and result.status == "completed"
                confusion[expectation["expected"]][result.classification] += 1
                returned += 1
                if result.status == "completed":
                    completed += 1
                    correct_completed += int(row["pass"])
        samples.append(row)
    passed = sum(row["pass"] for row in samples)
    if mode == "demo_rules":
        execution_status = "not_requested"
        disclaimer = "합성 시나리오의 데모 규칙 평가입니다. 실제 Ollama 모델은 실행·검증하지 않았습니다."
    else:
        execution_status = "completed" if completed == len(samples) else "partial" if completed else "unverified"
        disclaimer = ("합성 시나리오 기대값과 반환된 모델 결과를 비교했습니다. 실제 연결·실행 성공 여부는 각 status에서 확인하세요. "
                      "합성 데이터 점수는 운영 환경 정확도나 실제 침해 여부의 증명이 아닙니다.")
    return {
        "evaluated_at": utc_now().isoformat(), "mode": mode,
        "model": model or service.settings.ollama_model or None,
        "sample_count": len(samples), "returned_count": returned, "completed_count": completed,
        "passed_count": passed, "accuracy": passed / len(samples),
        "accuracy_definition": "기대 라벨과 일치하고 status=completed인 사례 / 전체 선언된 시나리오 (누락·오류는 통과하지 않음)",
        "completed_label_accuracy": correct_completed / completed if completed else None,
        "completion_rate": completed / len(samples),
        "confusion_matrix": confusion,
        "confusion_matrix_definition": "행=기대 라벨, 열=실제 반환 라벨; 오류 상태의 deferred도 반환 결과 그대로 포함",
        "samples": samples, "model_execution_status": execution_status,
        "disclaimer": disclaimer,
        "limitations": [
            "기대값은 사전에 정의한 합성 시나리오 의도이며 실제 보안 정답으로 확정한 값이 아닙니다.",
            "off_hours_login과 mixed_alerts는 의도만으로 분류를 확정하기 어려워 점수 대상에서 제외했습니다.",
            "분석기의 불일치 결과를 기대값으로 덮어쓰거나 데모 결과로 대체하지 않습니다.",
        ],
    }
