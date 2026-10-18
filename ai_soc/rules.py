"""Produce review-only Wazuh rule XML. This module performs no I/O.

Syntax reference: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
Custom IDs: https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html
"""
from __future__ import annotations
import ipaddress
import re
from datetime import datetime
from xml.etree import ElementTree as ET

from ai_soc.models import Event


def propose_detection_rule(event: Event, statistics: dict) -> dict:
    base = {
        "title": "반복 인증 실패 상관 규칙 초안",
        "status": "insufficient_evidence", "rule_xml": None,
        "applied": False, "requires_admin_review": True,
        "synthetic": event.synthetic, "data_source": event.source,
        "event_id": event.event_id,
        "validation_status": "not_validated_on_wazuh",
        "required_review": [
            "현재 서버의 규칙 ID 충돌 여부와 부모 규칙 내용을 확인하세요.",
            "디코더가 srcip를 정적 필드로 제공하는지 확인하세요.",
            "Wazuh logtest에서 별도 검증하고 관측한 발생 빈도에 맞게 임계값을 조정하세요.",
            "승인된 관리자가 별도로 적용해야 합니다. 이 프로젝트는 서버 설정을 변경하지 않습니다.",
        ],
    }
    if not event.source_ip or event.timestamp is None or not event.rule_id:
        return {**base, "reason": "missing_event_identity"}
    if not re.fullmatch(r"[0-9]{1,6}", event.rule_id) or not 1 <= int(event.rule_id) <= 999999:
        return {**base, "reason": "unsupported_rule_id"}
    if event.rule_level is None or event.rule_level < 1:
        return {**base, "reason": "parent_rule_level_not_observed"}
    try:
        as_of = datetime.fromisoformat(statistics.get("as_of", "").replace("Z", "+00:00"))
        if as_of != event.timestamp or statistics.get("source_ip") != event.source_ip:
            return {**base, "reason": "statistics_scope_mismatch"}
    except (ValueError, TypeError, AttributeError):
        return {**base, "reason": "statistics_scope_mismatch"}
    # A normalized Windows IP is not automatically Wazuh's static srcip field.
    data = event.raw.get("data", {})
    decoded_ip = data.get("srcip") if isinstance(data, dict) else None
    decoded_ip = decoded_ip or event.raw.get("srcip")
    try:
        static_ip_known = isinstance(decoded_ip, str) and ipaddress.ip_address(decoded_ip) == ipaddress.ip_address(event.source_ip)
    except ValueError:
        static_ip_known = False
    if not static_ip_known:
        return {**base, "reason": "decoder_source_field_mapping_required"}
    recent = statistics.get("windows", {}).get("1h", {})
    failures = recent.get("login_failures")
    burst = recent.get("max_events_5m")
    if type(failures) is not int or type(burst) is not int:
        return {**base, "reason": "missing_recent_measurements"}
    if event.outcome != "failure" or failures < 5 or burst < 10:
        return {**base, "status": "not_applicable", "reason": "no_repeated_failure_pattern"}
    known_ids = {str(value) for value in statistics.get("rule_counts", {})} | {event.rule_id}
    candidate_id = next((number for number in range(100100, 100200) if str(number) not in known_ids), None)
    if candidate_id is None:
        return {**base, "reason": "candidate_id_requires_manual_selection"}
    group = ET.Element("group", {"name": "ai_soc_review,"})
    rule = ET.SubElement(group, "rule", {"id": str(candidate_id), "level": "10", "frequency": "8", "timeframe": "300"})
    ET.SubElement(rule, "if_matched_sid").text = event.rule_id
    ET.SubElement(rule, "same_srcip")
    ET.SubElement(rule, "description").text = "AI SOC review candidate: repeated source authentication failures"
    ET.SubElement(rule, "group").text = "authentication_failed,ai_soc_review,"
    ET.indent(group, space="  ")
    xml = ET.tostring(group, encoding="unicode")
    ET.fromstring(xml)  # Structural XML validation only, not Wazuh semantic validation.
    return {
        **base, "status": "ready", "rule_xml": xml, "candidate_rule_id": candidate_id,
        "parent_rule_id": event.rule_id, "validation_status": "xml_structure_only",
        "observed_evidence": {"source_ip": event.source_ip, "as_of": as_of.isoformat(),
                              "login_failures_1h": failures, "all_events_max_5m": burst},
        "proposed_parameters": {"frequency": 8, "timeframe_seconds": 300, "level": 10, "correlate": "same_srcip"},
        "rationale": [
            f"선택 IP의 최근 1시간 인증 실패 {failures}건과 5분 최대 전체 이벤트 {burst}건을 관측했습니다.",
            "8회/300초는 검토할 제안값이며 같은 부모 규칙·에이전트의 실제 5분 발생량을 측정한 값이 아닙니다.",
            "관측된 ID 충돌만 피했습니다. 서버 전체 규칙의 ID 중복과 기존 상관 규칙은 미확인입니다.",
            "기본 Wazuh 상관 범위는 에이전트별입니다. 여러 에이전트 통합 여부는 관리자 검토가 필요합니다.",
        ],
    }
