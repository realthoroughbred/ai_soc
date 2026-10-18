"""Streamlit control room backed only by persisted jobs, runs, and handoffs.

Rendering never starts a worker, calls a model, or collects external alerts.
Only explicit enqueue/retry buttons mutate the local task queue. TaskStore uses
short-lived connections, so the fragment remains usable after SOCService closes.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pandas as pd
import streamlit as st

from ai_soc.models import utc_now
from ai_soc.specialists import actual_tool_calls


ROLES = {
    "orchestrator": ("오케스트레이터", "작업 배정과 단계 간 인계"),
    "log_investigation": ("로그 조사", "원본 경보와 관련 이력 조사"),
    "statistical_analysis": ("통계 분석", "관측 통계와 조건별 근거 계산"),
    "threat_analysis": ("위협 분석", "공격 가능성과 관측 근거 검토"),
    "false_positive_review": ("오탐 검토", "정상 활동 가능성과 불확실성 검토"),
    "reporting": ("보고서 작성", "최종 판단과 보고서 저장"),
    "policy_review": ("정책 검토", "대응·규칙 제안과 승인 필요성 검토"),
}
STATUS_LABELS = {
    "pending": "대기", "running": "실행 중", "completed": "완료",
    "failed": "실패", "deferred": "분석 보류", "awaiting_approval": "승인 대기",
    "skipped": "건너뜀", "cancelled": "취소",
}
WORKER_COMMAND = ".\\.venv\\Scripts\\python.exe -m ai_soc worker --mode demo_rules"
AGENT_WORKER_COMMAND = ".\\.venv\\Scripts\\python.exe -m ai_soc worker --mode agent"
DEMO_COMMAND = ".\\.venv\\Scripts\\python.exe -m ai_soc multi-demo"
DEMO_VIEW_COMMAND = ('$env:DATA_SOURCE = "sample"\n'
                     '$env:ANALYSIS_MODE = "demo_rules"\n'
                     '$env:DB_PATH = "var/multi_demo/soc.db"\n'
                     '$env:REPORT_DIR = "var/multi_demo/reports"\n'
                     '.\\.venv\\Scripts\\python.exe -m streamlit run app.py')


def _timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, str):
        try:
            result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if result.tzinfo is None or result.utcoffset() is None:
        return None
    return result.astimezone(timezone.utc)


def worker_health(state: dict | None, now: datetime | None = None, stale_after: float = 90) -> dict:
    """Heartbeat evidence is a liveness indication, never a PID/process check."""
    reference = now or utc_now()
    state = state if isinstance(state, dict) else {}
    heartbeat = _timestamp(state.get("heartbeat_at"))
    age = (reference - heartbeat).total_seconds() if heartbeat is not None else None
    actual_status = state.get("status")
    if not state:
        reason = "워커 실행 기록 없음"
    elif actual_status == "stopped":
        reason = "워커 중지 기록"
    elif heartbeat is None:
        reason = "유효한 heartbeat 없음"
    elif age < -5:
        reason = "heartbeat 시각 확인 필요"
    elif age > stale_after:
        reason = "heartbeat 만료 · 오프라인으로 표시"
    elif actual_status not in {"idle", "running"}:
        reason = "워커 상태 확인 필요"
    else:
        return {"online": True, "status": actual_status, "reason": "작업 처리 중" if actual_status == "running" else "작업 대기 중",
                "heartbeat_age_seconds": max(0.0, age)}
    return {"online": False, "status": actual_status, "reason": reason, "heartbeat_age_seconds": age}


def _time_label(value: Any, zone: str) -> str:
    parsed = _timestamp(value)
    return parsed.astimezone(ZoneInfo(zone)).strftime("%Y-%m-%d %H:%M:%S") if parsed else "기록 없음"


def _status(value: Any) -> str:
    return STATUS_LABELS.get(value, str(value) if value else "기록 없음")


def _choose_role(role: str) -> None:
    st.session_state["control_role_filter"] = role


def _prepare_selection(key: str, values: list[str]) -> None:
    if values and st.session_state.get(key) not in values:
        st.session_state[key] = values[0]


def _duration(value: Any) -> str:
    return f"{value / 1000:.2f}초" if isinstance(value, (int, float)) and not isinstance(value, bool) else "미집계"


def _model_label(run: dict, job: dict | None = None) -> str:
    if run.get("model"):
        return "Ollama · " + run["model"]
    if run.get("agent_name") in {"orchestrator", "log_investigation", "statistical_analysis", "reporting", "policy_review"}:
        return "Python (LLM 사용 안 함)"
    output = run.get("output_data") if isinstance(run.get("output_data"), dict) else {}
    if output.get("mode") == "demo_rules" or (job or {}).get("mode") == "demo_rules":
        return "Python 데모 (LLM 사용 안 함)"
    if run.get("status") == "skipped":
        return "단계 건너뜀 (모델 호출 없음)"
    return "모델 미기록 · 호출 여부 확인 필요"


def _runs_table(runs: list[dict], zone: str, jobs: dict | None = None) -> pd.DataFrame:
    return pd.DataFrame([{
        "역할": ROLES.get(item.get("agent_name"), (item.get("agent_name"), ""))[0],
        "상태": _status(item.get("status")), "실행 방식 / 모델": _model_label(item, (jobs or {}).get(item.get("job_id"))),
        "시작": _time_label(item.get("started_at") or item.get("created_at"), zone),
        "종료": _time_label(item.get("finished_at"), zone),
        "소요 시간": _duration(item.get("elapsed_ms")), "시도": item.get("attempt"),
        "작업 ID": item.get("job_id"), "실행 ID": item.get("run_id"),
    } for item in runs])


def _show_run_details(runs: list[dict], key: str) -> None:
    if not runs:
        st.info("실행 기록 없음")
        return
    by_id = {item["run_id"]: item for item in runs}
    ids = list(by_id)
    _prepare_selection(key, ids)
    selected_id = st.selectbox("상세 실행 기록", ids, key=key,
                               format_func=lambda value: f"{ROLES.get(by_id[value].get('agent_name'), (by_id[value].get('agent_name'), ''))[0]} | {_status(by_id[value].get('status'))} | {value[:12]}")
    selected = by_id[selected_id]
    st.text(f"작업 ID: {selected.get('job_id')} · 실행 ID: {selected_id}")
    trace = selected.get("tool_trace") or []
    st.caption(f"이 실행의 저장된 도구 호출: {actual_tool_calls(trace) if isinstance(trace, list) else 0}건 · 작업 완료 수와 별도 집계")
    with st.expander("입력 데이터", expanded=False):
        st.json(selected.get("input_data") or {})
    with st.expander("출력 데이터", expanded=True):
        output = selected.get("output_data")
        if output is None:
            st.info("아직 저장된 출력이 없습니다.")
        else:
            st.json(output)
    with st.expander("도구 호출 이력", expanded=False):
        st.json(trace)
    left, right = st.columns(2)
    left.download_button("선택 실행 JSON", json.dumps(selected, ensure_ascii=False, indent=2),
                         file_name=f"run_{selected_id}.json", mime="application/json", key=key + "_json")
    right.download_button("도구 이력 JSON", json.dumps(trace, ensure_ascii=False, indent=2),
                          file_name=f"tools_{selected_id}.json", mime="application/json", key=key + "_tools")


def _show_worker(store, settings, now: datetime) -> dict:
    state = store.get_state("worker", default={}) or {}
    collection = store.get_state("collection", default={}) or {}
    stale_after = max(30, settings.poll_seconds * 3)
    health = worker_health(state, now=now, stale_after=stale_after)
    left, right = st.columns(2)
    with left:
        st.subheader("워커 연결")
        if health["online"]:
            st.success("온라인 · " + health["reason"])
        else:
            st.warning("오프라인 · " + health["reason"])
        st.text(f"워커 ID: {state.get('worker_id') or '기록 없음'}")
        st.text(f"최근 heartbeat: {_time_label(state.get('heartbeat_at'), settings.timezone)}")
        st.caption(f"heartbeat {stale_after}초 초과 시 오프라인으로 표시합니다. 현재 작업: {state.get('current_job_id') or '없음'}")
        st.caption("표시된 연결 상태는 마지막 heartbeat 기준입니다. 실행 중으로 남은 작업 기록을 임의로 완료 처리하지 않습니다.")
    with right:
        st.subheader("마지막 수집")
        if not collection:
            st.info("수집 실행 기록 없음")
        else:
            st.text(f"수집 상태: {collection.get('status') or '미기록'}")
            st.text(f"마지막 시도: {_time_label(collection.get('last_attempt_at'), settings.timezone)}")
            st.text(f"마지막 성공: {_time_label(collection.get('last_success_at'), settings.timezone)}")
            st.text(f"저장: {collection.get('inserted', '미집계')}건 · 작업 등록: {collection.get('enqueued', '미집계')}건")
            if collection.get("error_code"):
                st.text(f"오류 코드: {collection['error_code']}")
        st.caption(f"설정된 수집 주기: {settings.poll_seconds}초 · 소스: {settings.data_source}")
    return {"state": state, "health": health}


def _show_role_cards(store, worker: dict, zone: str) -> None:
    st.subheader("역할별 실제 실행 상태")
    st.caption("역할은 처리 단계입니다. 설정된 역할 수가 동시에 호출 중인 LLM 수를 뜻하지 않습니다.")
    columns = st.columns(3)
    for index, (name, (label, description)) in enumerate(ROLES.items()):
        records = store.list_runs(agent_name=name, limit=1)
        latest = records[0] if records else None
        with columns[index % 3]:
            with st.container(border=True):
                st.markdown(f"**{label}**")
                st.caption(description)
                if latest is None:
                    st.text("실행 기록 없음")
                    st.caption("모델: 실행 기록 없음")
                else:
                    current = (latest.get("status") == "running" and worker["health"]["online"]
                               and latest.get("job_id") == worker["state"].get("current_job_id"))
                    if current:
                        st.text("현재 실행 중")
                    elif latest.get("status") == "running":
                        st.text("최근 기록: 실행 중 · 현재 실행 확인 안 됨")
                    else:
                        st.text("최근 기록: " + _status(latest.get("status")))
                    job = store.get_job(latest["job_id"])
                    st.text("실행 방식: " + _model_label(latest, job))
                    st.caption("최근 시작: " + _time_label(latest.get("started_at") or latest.get("created_at"), zone))
                st.button("실행 기록 선택", key=f"control_role_{name}", on_click=_choose_role, args=(name,), width="stretch")


def _show_metrics(store, now: datetime, zone: str) -> None:
    counts = store.counts()
    st.subheader("작업 현황")
    columns = st.columns(6)
    for column, status in zip(columns, ("pending", "running", "completed", "failed", "deferred", "awaiting_approval")):
        column.metric(STATUS_LABELS[status], counts.get(status, 0))
    st.caption(f"현재 저장된 전체 작업: {counts.get('total', 0)}건 · 화면 조회: {_time_label(now, zone)} ({zone})")
    metrics = store.metrics()
    st.subheader("최근 24시간 실적")
    a, b, c, d = st.columns(4)
    a.metric("등록 작업 (24h)", metrics.get("jobs_created", "미집계"))
    b.metric("완료 작업 (24h)", metrics.get("jobs_completed", "미집계"))
    c.metric("실패한 시도 (24h)", metrics.get("attempts_failed", "미집계"))
    d.metric("도구 호출 (24h)", metrics.get("tool_calls", "미집계"))
    a, b, c, d = st.columns(4)
    a.metric("완료 역할 실행 (24h)", metrics.get("runs_completed", "미집계"))
    b.metric("재시도 (24h)", metrics.get("retry_attempts", "미집계"))
    c.metric("평균 시도 시간", _duration(metrics.get("mean_attempt_duration_ms")))
    d.metric("평균 역할 실행 시간", _duration(metrics.get("mean_run_duration_ms")))
    st.caption("작업은 이벤트 단위, 역할 실행은 단계 단위, 도구 호출은 실제 저장된 호출 기록 단위입니다. 빈 이력의 평균 시간은 미집계입니다.")
    with st.expander("실적 집계 원문"):
        st.json(metrics)


def _show_policies(policies, job: dict) -> None:
    st.subheader("정책 제안 및 로컬 검토")
    st.caption("승인·반려는 로컬 검토 기록입니다. 검토자 이름은 직접 입력하며 관리자 인증을 대신하지 않습니다. 실제 서버 적용 기능은 없습니다.")
    records = policies.list_proposals(job_id=job["job_id"])
    if not records:
        st.info("선택 작업에 저장된 정책 제안이 없습니다.")
        return
    by_id = {record["proposal_id"]: record for record in records}
    _prepare_selection("control_policy", list(by_id))
    selected_id = st.selectbox("검토할 정책 제안", list(by_id), key="control_policy",
                               format_func=lambda value: f"{by_id[value]['approval_status']} | {value[:12]}")
    record = policies.get_proposal(selected_id)
    if record is None:
        st.info("제안을 다시 조회할 수 없습니다. 새로고침하세요.")
        return
    draft = record["proposal"]
    st.text(f"검토 상태: {record['approval_status']} · 실제 적용: {record['applied']}")
    st.text("제안 종류: " + {"alert_noise_review": "반복 경보 조정 검토", "detection_review": "탐지 개선 검토"}.get(draft.get("kind"), str(draft.get("kind", "미기록"))))
    st.caption("관측 범위")
    st.json(draft.get("scope", {}))
    st.markdown("**관측 근거와 권고**")
    for line in draft.get("rationale", []):
        st.text(str(line))
    for line in draft.get("recommendations", []):
        st.text(str(line))
    repeated = draft.get("repeated_rules", {})
    st.markdown("**반복 탐지 규칙의 실제 관측 수**")
    if repeated:
        st.dataframe(pd.DataFrame([{"규칙 ID": rule_id, "관측 횟수": count} for rule_id, count in repeated.items()]),
                     hide_index=True, width="stretch")
    else:
        st.info("반복 규칙으로 기록된 항목이 없습니다.")
    with st.expander("전체 관측 규칙 수"):
        st.json(draft.get("observed_rule_counts", {}))
    st.warning("예상 효과는 검증 전 추정입니다. 실제 경보 감소량이나 탐지 개선율을 측정한 값이 아닙니다.")
    st.json(draft.get("expected_impact", {}))
    for line in draft.get("limitations", []):
        st.text(str(line))
    xml = draft.get("rule_xml")
    if isinstance(xml, str) and xml:
        st.code(xml, language="xml")
        st.download_button("정책 검토용 XML", xml, file_name=f"policy_{selected_id}.xml",
                           mime="application/xml", key="control_policy_xml")
    with st.expander("정책 제안 원문"):
        st.json(record)
    if record["approval_status"] == "pending":
        with st.form("control_policy_review_" + selected_id):
            reviewer = st.text_input("정책 검토자 이름", key="control_policy_reviewer")
            note = st.text_area("정책 검토 메모", key="control_policy_note_" + selected_id)
            decision = st.radio("정책 검토 결과", ["approved", "rejected"], horizontal=True,
                                format_func=lambda value: "승인 기록" if value == "approved" else "반려 기록",
                                key="control_policy_decision_" + selected_id)
            if st.form_submit_button("정책 검토 결과 저장"):
                try:
                    reviewed = policies.review(selected_id, decision, reviewer.strip(), note.strip())
                except ValueError:
                    st.error("검토자 이름과 메모 길이를 확인하세요. 제안이 이미 검토되었을 수도 있습니다.")
                else:
                    if reviewed:
                        st.session_state["control_notice"] = "정책 검토 기록을 저장했습니다. 실제 서버에는 적용하지 않았습니다."
                        st.rerun()
                    else:
                        st.warning("이미 검토된 제안이거나 현재 상태가 변경되었습니다. 새로고침하세요.")
    st.caption("정책 검토 변경 이력")
    st.json(policies.list_review_history(selected_id))


def _show_saved_report(store, settings, job: dict) -> None:
    st.subheader("저장된 통합 보고서")
    state = store.get_state("report_export:" + job["job_id"], default={}) or {}
    if not isinstance(state, dict) or not state:
        st.info("아직 저장된 통합 보고서 기록이 없습니다.")
        return
    st.text("저장 상태: " + str(state.get("status", "미기록")))
    analysis_id = job.get("result_analysis_id")
    paths = state.get("paths", {})
    if not analysis_id or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", analysis_id) or state.get("analysis_id") != analysis_id:
        st.info("현재 작업 결과와 일치하는 보고서 경로가 확인되지 않았습니다.")
        return
    st.caption("저장 시점의 실행·정책 이력을 담은 파일입니다. 이후 검토 변경은 화면의 최신 이력과 다를 수 있습니다.")
    displayed = False
    for label, extension, mime in (("json", ".json", "application/json"), ("markdown", ".md", "text/markdown")):
        raw_path = paths.get(label) if isinstance(paths, dict) else None
        if not isinstance(raw_path, str):
            continue
        try:
            root = Path(settings.report_dir).resolve()
            candidate = Path(raw_path).resolve()
            expected = root / f"multi_{analysis_id}{extension}"
            if candidate != expected or not candidate.is_file():
                continue
            payload = candidate.read_bytes()
        except (OSError, ValueError):
            continue
        st.download_button("통합 보고서 " + label.upper(), payload, file_name=candidate.name,
                           mime=mime, key=f"control_report_{label}_{job['job_id']}")
        displayed = True
    if not displayed:
        st.info("검증된 경로에서 보고서 파일을 찾지 못했습니다. 워커의 보고서 저장 상태를 확인하세요.")
    with st.expander("보고서 저장 이력"):
        st.json(state)


def _show_jobs(store, settings, policies) -> None:
    statuses = ["all", "pending", "running", "failed", "deferred", "awaiting_approval", "completed"]
    selected_status = st.selectbox("작업 상태 필터", statuses, key="control_job_status",
                                   format_func=lambda value: "전체" if value == "all" else STATUS_LABELS[value])
    jobs = store.list_jobs(limit=200, status=None if selected_status == "all" else selected_status)
    st.caption("현재 필터의 최근 작업 최대 200건을 표시합니다.")
    if not jobs:
        st.info("표시할 작업이 없습니다. 수동 작업 등록 또는 별도 워커로 작업을 등록하세요.")
        return
    st.dataframe(pd.DataFrame([{
        "상태": _status(job.get("status")), "방식": job.get("mode"), "모델": job.get("model") or "미기록",
        "시도": f"{job.get('attempt', 0)}/{job.get('max_attempts', 0)}",
        "등록": _time_label(job.get("created_at"), settings.timezone),
        "업데이트": _time_label(job.get("updated_at"), settings.timezone),
        "오류": job.get("error_code"), "작업 ID": job["job_id"], "이벤트 ID": job.get("event_id"),
    } for job in jobs]), hide_index=True, width="stretch")
    by_id = {job["job_id"]: job for job in jobs}
    job_ids = list(by_id)
    _prepare_selection("control_selected_job", job_ids)
    selected_id = st.selectbox("상세 작업", job_ids, key="control_selected_job",
                               format_func=lambda value: f"{_status(by_id[value].get('status'))} | {by_id[value].get('mode')} | {value[:12]}")
    selected = store.get_job(selected_id)
    if selected is None:
        st.info("작업을 다시 조회할 수 없습니다. 화면을 새로고침하세요.")
        return
    st.json(selected)
    if selected.get("status") in {"failed", "deferred"}:
        st.caption("수동 재시도는 기존 방식·모델을 유지하고 최대 시도 횟수를 새로 부여합니다. 이전 실행과 누적 시도 이력은 보존됩니다.")
        if st.button("선택 작업 재시도", key="control_retry", disabled=not settings.multi_agent_enabled):
            try:
                retried = store.retry(selected_id)
            except (ValueError, RuntimeError):
                st.error("작업을 재시도 대기열로 옮기지 못했습니다. 상태와 시도 횟수를 확인하세요.")
            else:
                if retried:
                    st.session_state["control_notice"] = "선택 작업을 기존 방식과 모델로 재시도 대기열에 등록했습니다."
                    st.rerun()
                else:
                    st.warning("작업이 이미 변경되었거나 재시도 가능한 상태가 아닙니다. 현재 상태를 확인하세요.")
    elif selected.get("status") == "awaiting_approval":
        st.info("승인 대기 기록입니다. 아래 정책 제안에서 검토 결과를 기록할 수 있습니다. 실제 서버 적용은 별도 작업입니다.")
    st.subheader("선택 작업의 역할 실행")
    runs = store.list_runs(job_id=selected_id, limit=200)
    if runs:
        st.dataframe(_runs_table(runs, settings.timezone, {selected_id: selected}), hide_index=True, width="stretch")
    _show_run_details(runs, "control_job_run")
    st.subheader("단계 간 인계 기록")
    handoffs = store.list_handoffs(selected_id)
    if handoffs:
        st.json(handoffs)
    else:
        st.info("저장된 인계 기록 없음")
    st.download_button("선택 작업 실행·인계 JSON", json.dumps({"job": selected, "runs": runs, "handoffs": handoffs}, ensure_ascii=False, indent=2),
                       file_name=f"job_{selected_id}.json", mime="application/json", key="control_job_bundle")
    st.download_button("인계 기록 JSON", json.dumps(handoffs, ensure_ascii=False, indent=2),
                       file_name=f"handoffs_{selected_id}.json", mime="application/json", key="control_job_handoffs")
    _show_policies(policies, selected)
    _show_saved_report(store, settings, selected)


def _show_role_history(store, settings) -> None:
    roles = list(ROLES)
    _prepare_selection("control_role_filter", roles)
    role = st.selectbox("역할별 실행 기록", roles, key="control_role_filter", format_func=lambda value: ROLES[value][0])
    runs = store.list_runs(agent_name=role, limit=200)
    statuses = ["all", "running", "completed", "failed", "deferred", "awaiting_approval", "skipped"]
    selected_status = st.selectbox("역할 실행 상태", statuses, key="control_run_status",
                                   format_func=lambda value: "모든 상태" if value == "all" else _status(value))
    job_ids = ["all", *dict.fromkeys(item["job_id"] for item in runs)]
    _prepare_selection("control_run_job", job_ids)
    selected_job = st.selectbox("역할 실행의 작업", job_ids, key="control_run_job",
                                format_func=lambda value: "모든 작업" if value == "all" else value)
    filtered = [item for item in runs if (selected_status == "all" or item.get("status") == selected_status)
                and (selected_job == "all" or item["job_id"] == selected_job)]
    st.caption("선택 역할의 최근 200건 안에서 상태·작업을 필터링합니다. 이전 기록은 해당 작업 상세에서 확인하세요. 시각: " + settings.timezone)
    if filtered:
        jobs = {job_id: store.get_job(job_id) for job_id in dict.fromkeys(item["job_id"] for item in filtered)}
        st.dataframe(_runs_table(filtered, settings.timezone, jobs), hide_index=True, width="stretch")
    _show_run_details(filtered, "control_role_run")
    st.download_button("필터된 역할 실행 JSON", json.dumps(filtered, ensure_ascii=False, indent=2),
                       file_name=f"runs_{role}_{selected_status}.json", mime="application/json", key="control_role_export")


def _show_enqueue(store, settings, events: list) -> None:
    st.caption("이 버튼은 로컬 대기열에만 등록합니다. 처리는 별도로 실행 중인 워커가 수행합니다.")
    if not events:
        st.info("등록할 수집 이벤트가 없습니다. 기존 수집 화면이나 CLI에서 먼저 로그를 수집하세요.")
        return
    by_id = {event.event_id: event for event in events}
    ids = list(by_id)
    _prepare_selection("control_enqueue_event", ids)
    event_id = st.selectbox("대기열에 등록할 이벤트", ids, key="control_enqueue_event",
                            format_func=lambda value: f"{by_id[value].source_ip or 'IP 누락'} | {by_id[value].rule_description[:60]} | {value[:10]}")
    st.caption("최근 이벤트 최대 200건을 표시합니다. 새 이벤트 목록은 화면 새로고침으로 가져옵니다.")
    mode = st.selectbox("작업 분석 방식", ["demo_rules", "agent"], key="control_enqueue_mode",
                        format_func=lambda value: "오프라인 데모 규칙" if value == "demo_rules" else "Ollama Agent · 실제 모델 호출")
    model = st.text_input("작업에 사용할 모델", value=settings.ollama_model, key="control_enqueue_model",
                          disabled=mode == "demo_rules", help="Agent 작업에 모델명을 저장합니다. 화면 표시만으로 모델에 연결하지 않습니다.")
    if mode == "agent" and not model.strip():
        st.info("Agent 작업에는 모델명이 필요합니다. 오프라인 시연은 데모 규칙을 선택하세요.")
    worker = store.get_state("worker", default={}) or {}
    if worker_health(worker, stale_after=max(30, settings.poll_seconds * 3))["online"] and worker.get("mode") != mode:
        st.warning("현재 워커의 처리 방식과 선택한 작업 방식이 다릅니다. 해당 방식의 워커를 실행해야 이 작업이 처리됩니다.")
    if st.button("선택 이벤트 작업 등록", key="control_enqueue", type="primary",
                 disabled=not settings.multi_agent_enabled or (mode == "agent" and not model.strip())):
        try:
            inserted = store.enqueue([event_id], mode=mode, model=model.strip() if mode == "agent" else None,
                                     max_attempts=settings.worker_max_attempts)
        except (ValueError, RuntimeError):
            st.error("작업을 등록하지 못했습니다. 이벤트와 대기열 상태를 확인하세요.")
        else:
            st.session_state["control_notice"] = f"작업 {inserted}건을 등록했습니다." if inserted else "동일 이벤트의 작업이 이미 있어 추가 등록하지 않았습니다. 기존 방식과 모델을 유지합니다."
            st.rerun()


def render_control(service) -> None:
    """Render an auditable control room without initiating external work."""
    settings = service.settings
    store = service.tasks
    policies = getattr(service, "policies", None)
    if policies is None:
        from ai_soc.policy_store import PolicyStore
        policies = PolicyStore(settings.db_path)
    # Capture event options while the parent-owned Repository is still open.
    # TaskStore has no persistent connection; it remains safe in later fragments.
    events = service.repository.list_events(limit=200)
    st.caption("SQLite에 저장된 작업·역할 실행·인계 이력을 표시합니다. 화면 새로고침은 워커나 외부 API를 실행하지 않습니다.")
    if not settings.multi_agent_enabled:
        st.warning("멀티 에이전트 처리가 설정에서 비활성화되어 있습니다. 기존 기록은 조회할 수 있습니다.")
    else:
        st.info("자동 처리 설정: 활성 · 실제 처리 여부는 아래 워커 heartbeat와 실행 기록에서 확인하세요.")
    st.caption(f"설정된 동시 LLM 요청 한도: {settings.max_concurrent_llm_requests} · 기본 최대 시도: {settings.worker_max_attempts}")
    auto_refresh = st.toggle("5초마다 관제 이력 새로고침", value=False, key="control_auto_refresh")
    if st.button("관제 화면 새로고침", key="control_refresh"):
        st.rerun()
    with st.expander("워커 및 오프라인 시연 실행 명령"):
        st.caption("별도 터미널에서 워커를 실행합니다. 데모 워커는 demo_rules 작업만 처리하며 기존 Agent 작업의 방식을 바꾸지 않습니다.")
        st.code(WORKER_COMMAND, language="powershell")
        st.caption("Ollama Agent 작업을 처리할 때:")
        st.code(AGENT_WORKER_COMMAND, language="powershell")
        st.caption("격리된 합성 데이터 시연:")
        st.code(DEMO_COMMAND, language="powershell")
        st.caption("격리된 시연 DB를 이 관제 화면에서 조회할 때:")
        st.code(DEMO_VIEW_COMMAND, language="powershell")

    @st.fragment(run_every=5 if auto_refresh else None)
    def refresh_snapshot():
        notice = st.session_state.pop("control_notice", None)
        if notice:
            st.success(notice)
        now = utc_now()
        _show_metrics(store, now, settings.timezone)
        worker = _show_worker(store, settings, now)
        _show_role_cards(store, worker, settings.timezone)
        queue_tab, runs_tab, enqueue_tab = st.tabs(["작업·인계 상세", "역할별 실행 이력", "수동 작업 등록"])
        with queue_tab:
            _show_jobs(store, settings, policies)
        with runs_tab:
            _show_role_history(store, settings)
        with enqueue_tab:
            _show_enqueue(store, settings, events)

    refresh_snapshot()
