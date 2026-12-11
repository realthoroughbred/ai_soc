"""Local Streamlit SOC console. Run .venv/Scripts/python -m streamlit run app.py."""
from __future__ import annotations
import json
from datetime import datetime
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

from ai_soc.config import get_settings
from ai_soc.analytics import with_reputation
from ai_soc.models import LABELS, utc_now
from ai_soc.ollama_client import OllamaClient
from ai_soc.reports import render_markdown, report_document
from ai_soc.service import SOCService

st.set_page_config(page_title="AI SOC Analyst", page_icon="🛡️", layout="wide")


def event_table(events):
    return pd.DataFrame([{
        "일시 (UTC)": e.timestamp.isoformat() if e.timestamp else None,
        "출발지 IP": e.source_ip, "목적지 IP": e.destination_ip,
        "규칙": e.rule_id, "레벨": e.rule_level, "유형": e.category,
        "설명": e.rule_description, "샘플": e.synthetic, "이벤트 ID": e.event_id,
    } for e in events])


def show_analysis(result):
    a, b, c = st.columns(3)
    a.metric("분류", LABELS[result.classification])
    b.metric("위험도", result.severity)
    c.metric("Confidence", f"{result.confidence:.0%}")
    st.caption(f"방식: {result.mode} · 모델: {result.model or '없음'} · 상태: {result.status} · Confidence는 교정된 확률이 아닙니다.")
    st.text(result.summary)
    st.subheader("판단 근거")
    for line in result.evidence:
        st.text(line)
    st.subheader("대응 권고")
    for line in result.recommended_actions:
        st.text(line)
    if result.limitations:
        st.warning("\n".join(result.limitations))
    with st.expander("분석 원문 · 통계 · 도구 이력"):
        st.json(result.model_dump(mode="json"))


def main():
    service = None
    try:
        settings = get_settings()
        service = SOCService(settings)
        if settings.data_source == "sample" and service.repository.event_count() == 0:
            service.ingest()
    except Exception:
        if service is not None:
            service.close()
        st.error("설정 또는 데이터 파일을 읽지 못했습니다. .env의 데이터 소스·경로와 README를 확인하세요.")
        st.stop()
    try:
        render_workspace(settings, service)
    finally:
        service.close()


def render_workspace(settings, service):
    repo = service.repository
    events = repo.list_events(limit=None)
    analyses = repo.list_analyses(limit=None)
    sample = settings.data_source == "sample"
    observed_times = [e.timestamp for e in events if e.timestamp]
    reference = max(observed_times) if sample and observed_times else utc_now()

    st.sidebar.title("🛡️ AI SOC Analyst")
    st.sidebar.caption("WAZUH × OLLAMA")
    st.sidebar.info("SYNTHETIC / TEST 샘플" if sample else f"연결된 데이터 소스 · {settings.data_source}")
    page = st.sidebar.radio("작업 공간", ["대시보드", "AI 에이전트 관제", "AI 로그 분석", "IP 분석", "보고서", "경보 및 룰 검토", "설정 및 연결 상태"], key="page")
    st.sidebar.caption("로컬 분석 도구 · 외부 차단/룰 적용 기능 없음")
    st.title(page)
    st.caption("이벤트 → 통계 근거 → 분석 판단 → 보안 보고서")
    if sample:
        st.info("합성 로그로 실행 중입니다. 데모 규칙 결과는 실제 LLM 판단이 아닙니다.")
    elif any(e.synthetic for e in events):
        st.warning(f"수집한 이벤트 중 {sum(e.synthetic for e in events)}건에 SYNTHETIC / TEST 표시가 있습니다.")
    collected = st.session_state.pop("last_ingest_result", None)
    if collected is not None:
        if collected.get("status", "completed") == "completed" and not collected.get("rejected", 0):
            st.success(f"수집 완료: 신규 {collected.get('inserted', 0)}건, 중복 {collected.get('duplicates', 0)}건")
        else:
            st.warning("수집이 완전히 완료되지 않았습니다. 아래 상태를 확인하세요.")
        st.json(collected)
    if page == "대시보드":
        latest = {}
        for result in analyses:
            if result.event_id not in latest or result.timestamp > latest[result.event_id].timestamp:
                latest[result.event_id] = result
        a, b, c, d = st.columns(4)
        a.metric("전체 이벤트", len(events))
        b.metric("높은 Wazuh 레벨 (10+)", sum((e.rule_level or 0) >= 10 for e in events))
        c.metric("분석한 이벤트", len(latest))
        d.metric("공격 판정", sum(r.classification == "attack" for r in latest.values()))
        st.caption("높은 규칙 레벨과 공격 판정은 별도 지표입니다. 공격 판정도 침해 성공의 확정은 아닙니다.")
        if latest:
            counts = pd.Series([LABELS[r.classification] for r in latest.values()]).value_counts()
            chart_data = counts.rename_axis("분류").reset_index(name="건수")
            chart = alt.Chart(chart_data).mark_bar(
                color="#40d9ae",
                size=70
            ).encode(
                x=alt.X(
                    "분류:N",
                    axis=alt.Axis(labelAngle=0, title=None),
                    sort=None
                ),
                y=alt.Y("건수:Q", axis=alt.Axis(title=None, format="d")),
                tooltip=["분류:N", "건수:Q"]
            ).properties(height=300)

            st.markdown("**건수**")
            st.altair_chart(chart, use_container_width=True)
        st.subheader("시간대별 탐지")
        if observed_times:
            times = pd.Series(pd.to_datetime(observed_times, utc=True)).dt.floor("h").dt.tz_convert(settings.timezone)
            grouped = times.value_counts().sort_index().rename("이벤트")
            st.line_chart(grouped, color="#40d9ae")
        st.subheader("최근 이벤트")
        st.dataframe(event_table(events[:200]), hide_index=True, width="stretch")
        stats = service.statistics(now=reference)
        st.caption(f"통계 기준: {reference.isoformat()} {'(샘플 마지막 이벤트)' if sample else '(현재 시각)'}")
        st.warning(f"관측 기간: {stats.get('first_seen')} ~ {stats.get('last_seen')}. 6개월 이력 부족: {stats.get('insufficient_history', True)}")
        if st.button("로그 다시 수집", key="ingest"):
            try:
                st.session_state["last_ingest_result"] = service.ingest()
                st.rerun()
            except Exception:
                st.error("수집 실패: 데이터 소스 설정과 연결 상태를 확인하세요.")
    elif page == "AI 에이전트 관제":
        from ai_soc.control_ui import render_control
        render_control(service)
    elif page == "AI 로그 분석":
        if not events:
            st.info("먼저 로그를 수집하세요.")
            return
        by_id = {e.event_id: e for e in events}
        event_id = st.selectbox("분석할 로그", list(by_id), format_func=lambda key: f"{by_id[key].source_ip or 'IP 누락'} | {by_id[key].rule_description[:80]} | {key[:8]}", key="selected_event")
        event = by_id[event_id]
        with st.expander("선택한 원본 이벤트", expanded=False):
            st.json(event.model_dump(mode="json"))
        modes = ["demo_rules", "ollama", "agent"]
        mode = st.selectbox("분석 방식", modes, index=modes.index(settings.analysis_mode) if settings.analysis_mode in modes else 0, format_func=lambda m: {"demo_rules": "데모 규칙 (네트워크 없이 실행)", "ollama": "Ollama 실제 모델", "agent": "Ollama Agent (도구 호출)"}[m], key="analysis_mode")
        available = st.session_state.get("installed_models", [])
        if available:
            default_model_index = available.index(settings.ollama_model) if settings.ollama_model in available else 0
            model = st.selectbox("Ollama 모델", available, index=default_model_index, key="selected_model")
        else:
            model = st.text_input("Ollama 모델명", settings.ollama_model, help="설정 화면에서 모델 목록을 조회할 수 있습니다.")
        if st.button("분석 실행", type="primary", key="analyze"):
            with st.spinner("관측 통계와 로그를 분석하고 보고서를 저장합니다..."):
                try:
                    result = service.analyze(event_id, mode=mode, model=model)
                    st.session_state["last_analysis"] = result.analysis_id
                except Exception:
                    st.error("분석을 완료하지 못했습니다. 연결 상태와 출력 폴더 권한을 확인하세요.")
        result = repo.get_analysis(st.session_state.get("last_analysis", ""))
        if result and result.event_id == event_id:
            show_analysis(result)
            st.success("분석 이력과 JSON / Markdown 보고서를 저장했습니다.")
    elif page == "IP 분석":
        ips = sorted({e.source_ip for e in events if e.source_ip})
        query = st.text_input("출발지 IP 검색", ips[0] if ips else "", key="ip_query").strip()
        if query:
            selected = [e for e in events if e.source_ip == query]
            if not selected:
                st.info("해당 IP의 수집 이벤트가 없습니다.")
            else:
                stats = service.statistics(query, reference)
                current_reputation = st.session_state.get("ip_reputation")
                if current_reputation and current_reputation.get("ip") == query:
                    stats = with_reputation(stats, current_reputation)
                a, b, c, d = st.columns(4)
                a.metric("관측 이벤트", stats.get("total_events", 0))
                b.metric("로그인 실패", stats.get("login_failures", 0))
                c.metric("목적지 다양성", stats.get("unique_destinations", 0))
                d.metric("계정 다양성", stats.get("unique_users", 0))
                st.subheader("조건별 근거")
                st.dataframe(pd.DataFrame(stats.get("conditions", [])).astype(str), hide_index=True, width="stretch")
                with st.expander("전체 통계"):
                    st.json(stats)
                st.dataframe(event_table(selected[:200]), hide_index=True, width="stretch")
        st.caption("AbuseIPDB 평판: 키가 없으면 비활성화, 사설·문서용 IP는 외부 요청 없이 제외합니다. 조회 시 공인 IP만 해당 서비스에 전송합니다.")
        if query and st.button("IP 평판 조회", key="check_reputation"):
            try:
                st.session_state["ip_reputation"] = service.check_reputation(query)
                st.rerun()
            except ValueError:
                st.error("IP 평판 설정을 확인하세요. API 키 형식이 유효해야 합니다.")
        reputation = st.session_state.get("ip_reputation")
        if reputation and reputation.get("ip") == query:
            st.json(reputation)
    elif page == "보고서":
        if not analyses:
            st.info("AI 로그 분석 화면에서 분석을 실행하면 보고서가 생성됩니다.")
            return
        result_id = st.selectbox("저장된 분석 보고서", [r.analysis_id for r in analyses], format_func=lambda aid: next(f"{r.timestamp:%Y-%m-%d %H:%M} UTC | {r.source_ip} | {LABELS[r.classification]} | {r.mode}" for r in analyses if r.analysis_id == aid))
        result = repo.get_analysis(result_id)
        event = repo.get_event(result.event_id)
        if event is None:
            st.error("보고서의 원본 이벤트를 찾을 수 없습니다.")
            return
        show_analysis(result)
        a, b = st.columns(2)
        a.download_button("JSON 다운로드", json.dumps(report_document(event, result), ensure_ascii=False, indent=2), file_name=f"{result_id}.json", mime="application/json")
        b.download_button("Markdown 다운로드", render_markdown(event, result), file_name=f"{result_id}.md", mime="text/markdown")
    elif page == "경보 및 룰 검토":
        render_risks(service)
    else:
        st.subheader("현재 설정")
        st.json({"data_source": settings.data_source, "analysis_mode": settings.analysis_mode, "database": str(settings.db_path), "reports": str(settings.report_dir), "model": settings.ollama_model or "미선택", "timezone": settings.timezone, "Wazuh": st.session_state.get("wazuh_status", "미검증" if settings.wazuh_url else "미설정"), "Ollama": st.session_state.get("ollama_status", "미검증")})
        if st.button("Wazuh Indexer 연결 확인", key="check_wazuh"):
            try:
                with service.indexer_client() as client:
                    status = client.health()
                st.session_state["wazuh_status"] = status
                st.json(status)
            except Exception:
                st.error("Indexer 설정을 확인하세요. URL·읽기 전용 계정·CA 인증서가 필요합니다.")
        if st.button("설정된 소스 수집", key="collect_source"):
            try:
                st.session_state["last_ingest_result"] = service.ingest()
                st.rerun()
            except Exception:
                st.error("수집 실패: 소스와 경로를 확인하세요.")
        if st.button("Ollama 연결 / 모델 목록 확인", key="check_ollama"):
            try:
                with OllamaClient(settings.ollama_base_url, settings.ollama_model, timeout=min(settings.request_timeout, 10)) as client:
                    status = client.health()
                st.session_state["ollama_status"] = status
                st.session_state["installed_models"] = status.get("models", [])
                st.json(status)
            except Exception:
                st.error("Ollama에 연결하지 못했습니다. 서버 주소·실행 상태·방화벽을 확인하세요.")
        st.caption("연결정보는 프로젝트 .env에서 설정하세요. 비밀번호/API 키는 화면에 표시하지 않습니다.")
        st.caption("AbuseIPDB: " + ("키 설정됨 · 실제 API 미검증" if settings.abuseipdb_api_key else "비활성화 · 키 없음"))
        st.code(".\\.venv\\Scripts\\python.exe -m ai_soc demo\n.\\.venv\\Scripts\\python.exe -m pytest -q", language="powershell")


def render_risks(service):
    st.subheader("위험 경보 이력")
    alerts = service.risks.list_alerts()
    if alerts:
        st.dataframe(pd.DataFrame(alerts).astype(str), hide_index=True, width="stretch")
        open_alerts = [item for item in alerts if item["status"] == "open"]
        if open_alerts:
            selected_alert = st.selectbox("확인할 경보", [item["alert_id"] for item in open_alerts], key="selected_alert")
            if st.button("경보 확인 처리", key="ack_alert"):
                service.risks.acknowledge(selected_alert)
                st.rerun()
    else:
        st.info("현재 저장된 위험 경보가 없습니다.")
    st.subheader("Wazuh 룰 제안 · 검토 기록")
    st.caption("승인/반려는 이 로컬 앱의 검토 기록입니다. 검토자 이름은 직접 입력하며 별도 관리자 인증은 제공하지 않습니다. 승인해도 실제 서버에 적용되지 않습니다.")
    proposals = service.risks.list_proposals()
    if not proposals:
        st.info("반복 인증 실패 이벤트가 공격으로 분석되면 검토 가능한 룰 초안을 자동 생성합니다.")
        return
    proposal_id = st.selectbox("저장된 룰 제안", [p["proposal_id"] for p in proposals], key="selected_proposal")
    proposal = service.risks.get_proposal(proposal_id)
    draft = proposal["proposal"]
    st.write(f"검토 상태: {proposal['approval_status']} · 실제 적용: {proposal['applied']}")
    if draft.get("synthetic"):
        st.info("SYNTHETIC / TEST 데이터에서 생성한 시연용 제안입니다.")
    st.code(draft["rule_xml"], language="xml")
    for line in draft.get("rationale", []):
        st.text(line)
    with st.expander("적용 전 별도 검토 사항"):
        for line in draft.get("required_review", []):
            st.text(line)
    st.download_button("검토용 XML 다운로드", draft["rule_xml"], file_name=f"proposal_{proposal_id}.xml", mime="application/xml")
    if proposal["approval_status"] == "pending":
        with st.form("review_form"):
            reviewer = st.text_input("검토자 이름", key="reviewer")
            note = st.text_area("검토 메모", key="review_note")
            decision = st.radio("검토 결과", ["approved", "rejected"], format_func=lambda value: "승인 기록" if value == "approved" else "반려 기록", horizontal=True, key="review_decision")
            if st.form_submit_button("검토 결과 저장"):
                try:
                    service.risks.review_proposal(proposal_id, decision, reviewer, note)
                    st.rerun()
                except ValueError:
                    st.error("검토자 이름과 메모 길이 또는 현재 제안 상태를 확인하세요.")
    st.json(service.risks.list_review_history(proposal_id))


main()
