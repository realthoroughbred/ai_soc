"""Evidence-scoped Python policy recommendations, with local human review only."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from ai_soc.models import AnalysisResult, Event
from ai_soc.policy_store import eligible_analysis
from ai_soc.rules import propose_detection_rule


def review_policy(service: Any, event: Event, result: AnalysisResult, job_id: str) -> dict[str, Any]:
    limits = [
        "현재 Wazuh 서버 전체 규칙·디코더·업무 승인 정책은 조회하지 않았습니다.",
        "예상 효과는 정성적 추정이며 경보 감소율이나 탐지 성능을 측정한 결과가 아닙니다.",
        "검토자 이름은 로컬 자기 신고이며 인증된 관리자 신원이 아닙니다. 승인은 실제 적용을 실행하지 않습니다.",
    ]
    output: dict[str, Any] = {
        "status": "completed", "mode": "python", "job_id": job_id,
        "event_id": event.event_id, "analysis_id": result.analysis_id,
        "observed_rule_counts": {}, "rationale": [], "recommendations": [],
        "expected_impact": {"estimated": True, "summary": "근거가 확보되기 전에는 정책 효과를 추정할 수 없습니다.", "metrics_to_validate": []},
        "proposal_id": None, "applied": False, "tool_trace": [],
        "operation_trace": [{"operation": "review_observed_policy_patterns", "mode": "python", "status": "completed"}],
        "limitations": limits,
    }
    if not eligible_analysis(event, result):
        output.update(reason="analysis_not_eligible", rationale=["완료된 판단과 관측 근거가 충분하지 않아 정책 제안을 저장하지 않았습니다."], recommendations=["누락된 이벤트 필드와 분석 오류를 확인하고 추가 로그를 수집하세요."])
        return output
    stats = result.statistics
    try:
        as_of = datetime.fromisoformat(stats.get("as_of", "").replace("Z", "+00:00"))
        scope_valid = stats.get("source_ip") == event.source_ip and as_of == event.timestamp
    except (ValueError, TypeError, AttributeError):
        scope_valid = False
    if not scope_valid:
        output.update(reason="statistics_scope_mismatch", rationale=["선택 이벤트의 IP와 시각에 일치하는 통계를 확인하지 못했습니다."], recommendations=["동일 IP의 이벤트 시점까지 통계를 다시 계산하세요."])
        return output
    counts = stats.get("rule_counts")
    if not isinstance(counts, dict) or any(not isinstance(key, str) or not key or type(value) is not int or value < 0 for key, value in counts.items()):
        output.update(reason="invalid_rule_counts", rationale=["반복 탐지 건수를 유효한 관측값으로 확인하지 못했습니다."], recommendations=["규칙 ID와 이벤트 건수의 누락·형식을 확인하세요."])
        return output
    output["observed_rule_counts"] = dict(counts)
    repeated = {key: value for key, value in counts.items() if value >= 5}
    if not repeated:
        output.update(reason="insufficient_repetition", rationale=["같은 IP의 관측 범위에 5건 이상 반복된 규칙이 없습니다."], recommendations=["추가 표본과 실제 업무 승인 근거를 수집한 뒤 정책 변경 필요성을 검토하세요."])
        return output
    rationale = [f"동일 출발지 IP의 이벤트 시점까지 규칙 {rule_id}가 {count}회 관측되었습니다." for rule_id, count in sorted(repeated.items())]
    proposal: dict[str, Any] = {
        "kind": "detection_review" if result.classification == "attack" else "alert_noise_review",
        "classification": result.classification, "observed_rule_counts": dict(counts),
        "repeated_rules": repeated, "scope": {"source_ip": event.source_ip, "as_of": as_of.isoformat()},
        "rationale": rationale, "limitations": limits, "rule_xml": None, "applied": False,
    }
    if result.classification in {"normal", "false_positive"}:
        proposal["recommendations"] = [
            "반복 탐지 표본을 IP·계정·시간대별로 검토하고 실제 업무 승인 자료와 대조하세요.",
            "승인 근거가 확인된 좁은 범위만 예외 또는 allowlist 후보로 검토하고 만료일·재검토 조건을 정하세요.",
            "규칙 전체 비활성화나 전역 경보 억제는 제안하지 않습니다. 변경 전후 누락 탐지 여부를 별도로 시험하세요.",
        ]
        proposal["expected_impact"] = {
            "estimated": True, "summary": "승인된 반복 정상 행위의 경보가 줄어들 가능성이 있다는 정성적 추정입니다. 감소량과 오탐률은 아직 측정하지 않았습니다.",
            "metrics_to_validate": ["검토 표본의 실제 정상·공격 판정", "적용 전후 동일 조건 경보 건수", "예외 범위의 누락 탐지 여부"],
        }
    else:
        preview = propose_detection_rule(event, stats)
        proposal["recommendations"] = [
            "반복 탐지를 부모 규칙·에이전트·시간창별로 대조하고 기존 상관 규칙과 중복 여부를 검토하세요.",
            "검토한 임계값을 별도 Wazuh logtest에서 확인하고 관리자 승인 후 별도 절차로 적용 여부를 판단하세요.",
            "이 제안은 IP 차단, 규칙 배포 또는 서버 설정 변경을 실행하지 않습니다.",
        ]
        if preview.get("status") == "ready":
            proposal["rule_xml"] = preview["rule_xml"]
            proposal["xml_preview"] = preview
        else:
            rationale.append("XML 초안에 필요한 디코더 매핑 또는 최근 반복 실패 근거가 부족해 일반 검토안만 제시합니다.")
        proposal["expected_impact"] = {
            "estimated": True, "summary": "반복 공격 후보를 상관 탐지해 검토 우선순위를 높일 가능성이 있다는 정성적 추정입니다. 탐지율 개선이나 경보 감소를 입증하지 않았습니다.",
            "metrics_to_validate": ["같은 부모 규칙·에이전트의 실제 시간창별 반복량", "기존 규칙과 새 후보의 중복 경보", "정상 표본의 오탐과 공격 표본의 탐지 여부"],
        }
    proposal_id = service.policies.save(job_id, event, result, proposal)
    output.update(status="awaiting_approval", proposal_id=proposal_id, rationale=rationale,
                  recommendations=proposal["recommendations"], expected_impact=proposal["expected_impact"],
                  scope=proposal["scope"], repeated_rules=repeated, reason="local_human_review_required")
    output["operation_trace"].append({"operation": "save_local_policy_proposal", "mode": "python", "status": "completed", "proposal_id": proposal_id, "applied": False})
    return output
