"""JSON and Markdown reports, preserving observations and analysis provenance."""
from __future__ import annotations
import json
import re
from pathlib import Path

from ai_soc.models import AnalysisResult, Event, LABELS


def report_document(event: Event, result: AnalysisResult) -> dict:
    return {
        "schema_version": 1,
        "title": "AI SOC Analyst 보안 분석 보고서",
        "synthetic": event.synthetic,
        "data_source": event.source,
        "event": event.model_dump(mode="json"),
        "analysis": result.model_dump(mode="json"),
        "notice": "분류는 분석 가설입니다. 규칙 탐지는 침해 성공의 증명이 아닙니다. 실제 차단/설정 변경은 실행하지 않습니다.",
    }


def _inline(value: object) -> str:
    text = str(value).replace("\n", " ").replace("\r", " ")
    return re.sub(r"([\\`*_{}\[\]()<>#!|])", r"\\\1", text)


def render_markdown(event: Event, result: AnalysisResult) -> str:
    stats = result.statistics
    lines = [
        "# AI SOC Analyst 보안 분석 보고서", "",
        f"- 분석 일시 (UTC): {result.timestamp.isoformat()}",
        f"- 데이터: {'SYNTHETIC / TEST' if event.synthetic else '수집 로그'} ({_inline(event.source)})",
        f"- 분석 방식: {_inline(result.mode)} / 모델: {_inline(result.model or '없음')}",
        f"- 상태: {_inline(result.status)}", "",
        "## 1. 탐지 이벤트 요약", "", _inline(event.rule_description or "설명 없음"), "",
        f"- 이벤트 ID: {_inline(event.event_id)}",
        f"- 이벤트 일시: {event.timestamp.isoformat() if event.timestamp else '누락'}",
        f"- 출발지 IP (공격 확정 아님): {_inline(event.source_ip or '누락')}",
        f"- 목적지 IP: {_inline(event.destination_ip or '누락')}",
        f"- 탐지 유형: {_inline(event.category)}",
        f"- Wazuh 규칙: {_inline(event.rule_id or '누락')}, level={event.rule_level}", "",
        "## 2. IP 통계 분석", "",
        f"- 관측 이벤트 수: {stats.get('total_events', '알 수 없음')}",
        f"- 관측 시작: {_inline(stats.get('first_seen', '없음'))}",
        f"- 관측 종료: {_inline(stats.get('last_seen', '없음'))}",
        f"- 관측 기간(일): {stats.get('coverage_days', '없음')}",
        f"- 6개월 이력 부족: {stats.get('insufficient_history', True)}", "",
        f"- 로그인 성공/실패: {stats.get('login_successes', '없음')} / {stats.get('login_failures', '없음')}",
        f"- 5분 최대 관측량: {stats.get('max_events_5m', '없음')}",
        f"- 목적지/계정 다양성: {stats.get('unique_destinations', '없음')} / {stats.get('unique_users', '없음')}",
        f"- IP 평판 상태: {_inline(stats.get('ip_reputation', {}).get('status', 'not_checked'))}", "",
        "관측 간격은 연속 수집을 보증하지 않습니다. 전체 통계와 조건별 측정값은 JSON 보고서에 포함됩니다.", "",
        "## 3. 분석 판단", "",
        f"- 분류: {LABELS[result.classification]}",
        f"- 위험도: {result.severity}",
        f"- confidence: {result.confidence:.2f} (교정된 확률이 아님)", "",
        _inline(result.summary), "", "## 4. 판단 근거", "",
    ]
    lines += [f"- {_inline(item)}" for item in result.evidence] or ["- 증거 부족"]
    lines += ["", "## 5. 대응 권고", ""]
    lines += [f"- {_inline(item)}" for item in result.recommended_actions] or ["- 추가 검토"]
    lines += ["", "## 6. 한계", ""]
    lines += [f"- {_inline(item)}" for item in result.limitations]
    lines += ["- 분류는 분석 가설이며 실제 침해 성공을 확정하지 않습니다.",
              "- IP 차단 및 Wazuh 설정 변경을 실행하지 않았습니다.", "",
              "## 7. 관련 원본 로그", ""]
    # A fence longer than any run in the untrusted log cannot be closed by it.
    fence = "`" * max(3, max((len(x) + 1 for x in re.findall(r"`+", event.full_log)), default=3))
    lines += [fence + "text", event.full_log or "(없음)", fence, ""]
    return "\n".join(lines)


def save_report(event: Event, result: AnalysisResult, directory: Path | str) -> dict[str, Path]:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", result.analysis_id):
        raise ValueError("Invalid analysis ID for report filename")
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    paths = {"json": directory / f"{result.analysis_id}.json", "markdown": directory / f"{result.analysis_id}.md"}
    paths["json"].write_text(json.dumps(report_document(event, result), ensure_ascii=False, indent=2), encoding="utf-8")
    paths["markdown"].write_text(render_markdown(event, result), encoding="utf-8")
    return paths
