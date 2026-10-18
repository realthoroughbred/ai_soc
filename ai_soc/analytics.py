"""Evidence-only, bounded historical statistics and explicit offline demo rules.

No rule description or raw log content is interpreted as an instruction. Time
series contain observed buckets only; an absent bucket is not proof of no events.
"""
from __future__ import annotations

from calendar import monthrange
from collections import Counter, defaultdict, deque
from copy import deepcopy
from datetime import datetime, timedelta, timezone as dt_timezone
from statistics import mean, pstdev
from typing import Any
from zoneinfo import ZoneInfo

from ai_soc.models import AnalysisResult, Event, utc_now


# Reviewable Python configuration, not empirically calibrated risk scores.
PRIVILEGED_USERS = frozenset({"root", "administrator", "admin"})
AUTH_CATEGORIES = frozenset({"ssh", "authentication", "auth", "windows_logon"})


def _six_months_before(value: datetime) -> datetime:
    month_index = value.year * 12 + value.month - 1 - 6
    year, month = divmod(month_index, 12)
    month += 1
    return value.replace(year=year, month=month, day=min(value.day, monthrange(year, month)[1]))


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def _max_events(events: list[Event], seconds: int = 300) -> int:
    """An inclusive rolling window, unlike fixed wall-clock bucket aggregation."""
    left = maximum = 0
    for right, event in enumerate(events):
        while (event.timestamp - events[left].timestamp).total_seconds() > seconds:
            left += 1
        maximum = max(maximum, right - left + 1)
    return maximum


def _counts(events: list[Event]) -> dict[str, Any]:
    return {
        "total_events": len(events),
        "login_failures": sum(event.outcome == "failure" for event in events),
        "login_successes": sum(event.outcome == "success" for event in events),
        "high_severity_count": sum(event.rule_level is not None and event.rule_level >= 10 for event in events),
        "unique_destinations": len({event.destination_ip for event in events if event.destination_ip}),
        "unique_users": len({event.username for event in events if event.username}),
        "max_events_5m": _max_events(events),
    }


def _condition(
    condition_id: str, name: str, fields: list[str], criterion: str,
    measured: Any, matched: bool | None, weight: int, explanation: str,
) -> dict[str, Any]:
    return {
        "id": condition_id, "name": name, "required_fields": fields,
        "criterion": criterion, "measured_value": measured, "matched": matched,
        "risk_weight": weight,
        "explanation": explanation if matched is not None else "필요한 관측값이 없어 판단 보류. " + explanation,
    }


def _core_conditions(stats: dict[str, Any]) -> list[dict[str, Any]]:
    total = stats["total_events"]
    failures = stats["login_failures"]
    outcomes = failures + stats["login_successes"]
    severity_known = total - stats["missing_field_counts"]["rule_level"]
    destination_known = total - stats["missing_field_counts"]["destination_ip"]
    user_known = total - stats["missing_field_counts"]["username"]
    most_common_rule = max((v for k, v in stats["rule_counts"].items() if k != "unknown"), default=0)
    rule_known = total - stats["missing_field_counts"]["rule_id"]
    gap = stats["previous_event_gap_seconds"]
    return [
        _condition("repeated_login_failure", "로그인 실패 반복", ["outcome"], "실패 >= 5", failures,
                   failures >= 5 if outcomes else None, 3, "인증 실패 관측만 사용하며 공격 확정 근거는 아님."),
        _condition("burst_5m", "5분 이벤트 급증", ["timestamp"], "연속 5분 내 이벤트 >= 10", stats["max_events_5m"],
                   stats["max_events_5m"] >= 10 if total else None, 3, "고정 시간 버킷이 아닌 이동 창의 최대 관측 빈도."),
        _condition("high_rule_level", "높은 탐지 심각도", ["rule_level"], "level >= 10 이벤트 >= 1", stats["high_severity_count"],
                   stats["high_severity_count"] >= 1 if severity_known else None, 2, "Wazuh 규칙 심각도이며 실제 침해의 증명은 아님."),
        _condition("destination_diversity", "다수 목적지 접근", ["destination_ip"], "알려진 목적지 IP >= 5", stats["unique_destinations"],
                   stats["unique_destinations"] >= 5 if destination_known else None, 2, "누락된 목적지는 고유 개수에 포함하지 않음."),
        _condition("user_diversity", "다수 계정 접근", ["username"], "알려진 사용자 >= 5", stats["unique_users"],
                   stats["unique_users"] >= 5 if user_known else None, 2, "공유 계정과 관리 활동은 별도 검토가 필요함."),
        _condition("night_ratio", "야간 활동 집중", ["timestamp"], "관측 >= 5 및 야간 비율 >= 0.8", stats["night_ratio"],
                   total >= 5 and stats["night_ratio"] >= 0.8 if total else None, 1, "야간은 설정 시간대 18:00~다음날 08:00이며 근무 일정은 알 수 없음."),
        _condition("same_rule_repeat", "동일 규칙 반복", ["rule_id"], "동일 규칙 이벤트 >= 10", most_common_rule,
                   most_common_rule >= 10 if rule_known else None, 2, "규칙 ID가 있는 이벤트만 집계함."),
        _condition("repeated_source_access", "동일 출발지 반복 접근", ["source_ip"], "한 출발지 이벤트 >= 20", max(stats["source_ip_counts"].values(), default=0),
                   max(stats["source_ip_counts"].values(), default=0) >= 20 if stats["source_ip_counts"] else None, 1, "반복성은 징후이며 정상 서비스도 빈번한 접근을 생성할 수 있음."),
        _condition("login_failure_ratio", "로그인 실패 비율", ["outcome"], "확인된 인증 >= 5 및 실패 비율 >= 0.8", stats["login_failure_ratio"],
                   outcomes >= 5 and stats["login_failure_ratio"] >= 0.8 if outcomes else None, 3, "결과가 unknown인 이벤트를 분모에서 제외함."),
        _condition("rapid_repeat", "이전 이벤트와 짧은 간격", ["timestamp"], "최근 두 이벤트 간격 <= 5초", gap,
                   gap <= 5 if gap is not None else None, 1, "직전 두 관측 사이 간격이며 미수집 이벤트는 알 수 없음."),
    ]


def _groups(events: list[Event], fields: tuple[str, ...]) -> dict[tuple, list[Event]]:
    grouped: dict[tuple, list[Event]] = defaultdict(list)
    for event in events:
        key = tuple(getattr(event, field) for field in fields)
        if all(value is not None and value != "" for value in key):
            grouped[key].append(event)
    return grouped


def _known_match(value: int, threshold: int, known: int, incomplete: int = 0) -> bool | None:
    """Positive evidence can prove a threshold; missing evidence cannot disprove it."""
    if value >= threshold:
        return True
    return False if known and not incomplete else None


def _rolling_diversity(events: list[Event], group_fields: tuple[str, ...], value_field: str, seconds: int) -> tuple[int, int]:
    maximum = known = 0
    for grouped in _groups(events, (*group_fields,)).values():
        eligible = [event for event in grouped if getattr(event, value_field)]
        known += len(eligible)
        left = 0
        values: Counter = Counter()
        for right, event in enumerate(eligible):
            values[getattr(event, value_field)] += 1
            while (event.timestamp - eligible[left].timestamp).total_seconds() > seconds:
                previous = getattr(eligible[left], value_field)
                values[previous] -= 1
                if not values[previous]:
                    del values[previous]
                left += 1
            maximum = max(maximum, len(values))
    return maximum, known


def _volume_comparison(history: list[Event], reference: datetime, hours: int) -> dict[str, Any]:
    boundary = reference - timedelta(hours=hours)
    start = reference - timedelta(hours=hours * 2)
    previous = [event for event in history if start <= event.timestamp < boundary]
    current = [event for event in history if event.timestamp >= boundary]
    ready = bool(history) and history[0].timestamp <= start and len(previous) >= 5
    return {
        "previous_count": len(previous), "current_count": len(current),
        "ratio": _ratio(len(current), len(previous)) if ready else None,
        "baseline_ready": ready, "window_hours": hours,
    }


def _novel_values(history: list[Event], reference: datetime, field: str, scoped: bool) -> dict[str, Any]:
    boundary = reference - timedelta(days=1)
    baseline = [event for event in history if reference - timedelta(days=30) <= event.timestamp < boundary]
    recent = [event for event in history if event.timestamp >= boundary]
    known = [event for event in baseline if getattr(event, field)]
    ready = (scoped and len(known) >= 10 and len(known) == len(baseline)
             and bool(baseline) and baseline[0].timestamp <= reference - timedelta(days=8))
    new = sorted({getattr(event, field) for event in recent if getattr(event, field)}
                 - {getattr(event, field) for event in known}) if ready else None
    return {"new_values": new, "new_count": len(new) if new is not None else None,
            "baseline_events": len(baseline), "baseline_known_events": len(known),
            "baseline_ready": ready,
            "recent_missing": sum(not getattr(event, field) for event in recent)}


def _extended_conditions(stats: dict[str, Any], history: list[Event], reference: datetime, local_zone: ZoneInfo) -> list[dict[str, Any]]:
    """Twenty-four additional local conditions; two reputation conditions follow."""
    result = []

    def add(cid, name, fields, criterion, measured, matched, weight, reason):
        result.append(_condition(cid, name, fields, criterion, measured, matched, weight, reason))

    auth = [event for event in history if event.outcome in {"success", "failure"}]
    failures = [event for event in auth if event.outcome == "failure"]
    successes = [event for event in auth if event.outcome == "success"]
    failure_groups = _groups(failures, ("source_ip",))
    failure_peak = max((_max_events(group) for group in failure_groups.values()), default=0)
    known_failure_sources = sum(len(group) for group in failure_groups.values())
    add("auth_failure_burst", "동일 출발지 인증 실패 급증", ["timestamp", "source_ip", "outcome"],
        "동일 IP의 이동 5분 인증 실패 >= 10", failure_peak,
        _known_match(failure_peak, 10, len(auth), len(failures) - known_failure_sources), 4,
        "다른 IP와 일반 이벤트를 합치지 않은 실패 집중도이며 침해 성공을 뜻하지 않음.")

    # Compare strictly earlier timestamps. Equal-timestamp record IDs cannot prove order.
    sequence_fields = ("source_ip", "username", "destination_ip")
    sequence_groups = _groups(auth, sequence_fields)
    complete_auth = sum(len(group) for group in sequence_groups.values())
    max_preceding_failures = 0
    eligible_successes = 0
    for grouped in sequence_groups.values():
        failed_times: deque = deque()
        same_timestamp_failures = Counter()
        for item in grouped:
            while failed_times and (item.timestamp - failed_times[0]).total_seconds() > 600:
                stamp = failed_times.popleft()
                same_timestamp_failures[stamp] -= 1
                if not same_timestamp_failures[stamp]:
                    del same_timestamp_failures[stamp]
            if item.outcome == "failure":
                failed_times.append(item.timestamp)
                same_timestamp_failures[item.timestamp] += 1
            else:
                eligible_successes += 1
                max_preceding_failures = max(max_preceding_failures, len(failed_times) - same_timestamp_failures[item.timestamp])
    sequence_value = {"max_prior_failures": max_preceding_failures, "eligible_successes": eligible_successes,
                      "incomplete_auth_events": len(auth) - complete_auth}
    add("success_after_failures", "동일 계정·대상의 실패 후 성공", ["timestamp", *sequence_fields, "outcome"],
        "동일 출발지·계정·목적지의 성공보다 엄격히 이전 10분 실패 >= 5", sequence_value,
        _known_match(max_preceding_failures, 5, complete_auth, len(auth) - complete_auth), 4,
        "시각이 같은 실패는 선행 실패로 간주하지 않으며 사용자/목적지 누락을 다른 관측과 연결하지 않음.")

    for cid, name, groups, value_field, threshold, criterion in (
        ("password_spray", "동일 대상의 다수 계정 실패", ("source_ip", "destination_ip"), "username", 5, "동일 출발지·목적지의 10분 실패 사용자 >= 5"),
        ("multi_target_account", "동일 계정의 다수 대상 실패", ("source_ip", "username"), "destination_ip", 3, "동일 출발지·계정의 10분 실패 목적지 >= 3"),
        ("distributed_account_failure", "여러 출발지의 계정 실패", ("username", "destination_ip"), "source_ip", 3, "동일 계정·목적지의 10분 실패 출발지 >= 3"),
    ):
        maximum, known = _rolling_diversity(failures, groups, value_field, 600)
        add(cid, name, ["timestamp", "outcome", *groups, value_field], criterion,
            {"maximum_unique": maximum, "eligible_failures": known},
            _known_match(maximum, threshold, known, len(failures) - known), 3,
            "필드가 모두 확인된 인증 실패만 연결함. 단일 IP 조회에서는 다른 IP의 행위를 관측할 수 없음.")

    privileged_known = [event for event in auth if event.username]

    def privileged(username: str) -> bool:
        # Names are only a configurable convention, never proof of actual role.
        return username.rsplit("\\", 1)[-1].split("@", 1)[0].casefold() in PRIVILEGED_USERS

    for outcome, threshold, cid, name in (("failure", 3, "privileged_failure", "관리자 이름 계정의 인증 실패"),
                                          ("success", 1, "privileged_success", "관리자 이름 계정의 인증 성공")):
        count = sum(event.outcome == outcome and privileged(event.username) for event in privileged_known)
        add(cid, name, ["username", "outcome"], f"관리자 이름 목록 계정의 {outcome} >= {threshold}", count,
            _known_match(count, threshold, len(privileged_known), len(auth) - len(privileged_known)), 2,
            "기본 이름 목록 root/admin/administrator와 비교. 실제 권한이나 관리자 승인 여부를 확인한 결과가 아님.")
    night_successes = sum(not 8 <= event.timestamp.astimezone(local_zone).hour < 18 for event in successes)
    add("night_login_success", "야간 인증 성공", ["timestamp", "outcome"], "설정 시간대 18:00~08:00 인증 성공 >= 1",
        night_successes, night_successes >= 1 if auth else None, 1, "정상 야간 업무일 수 있으며 근무 일정은 수집하지 않음.")
    weekends = sum(event.timestamp.astimezone(local_zone).weekday() >= 5 for event in history)
    weekend_ratio = _ratio(weekends, len(history))
    add("weekend_ratio", "주말 활동 집중", ["timestamp"], "관측 >= 5 및 설정 시간대 토·일 비율 >= 0.8",
        weekend_ratio, len(history) >= 5 and weekend_ratio >= 0.8 if history else None, 1,
        "설정 시간대의 달력상 주말이며 공휴일·교대근무 일정은 반영하지 않음.")

    for hours, cid, name, threshold in ((1, "hourly_volume_change", "직전 시간 대비 발생량 증가", 3),
                                       (24, "daily_volume_change", "직전 하루 대비 발생량 증가", 3)):
        measured = _volume_comparison(history, reference, hours)
        add(cid, name, ["timestamp"], f"이전 {hours}시간 관측 >= 5, 비교 시작 이전 관측 존재, 현재 >= 10 및 발생량 비 >= {threshold}",
            measured, measured["current_count"] >= 10 and measured["ratio"] >= threshold if measured["baseline_ready"] else None, 2,
            "겹치지 않는 동일 길이 두 기간의 관측 수 비교. 수집 연속성을 보증하지 않으며 빈 기준 기간을 0으로 보충하지 않음.")
    previous_auth = [event for event in auth if reference - timedelta(hours=2) <= event.timestamp < reference - timedelta(hours=1)]
    current_auth = [event for event in auth if event.timestamp >= reference - timedelta(hours=1)]
    ratio_ready = (bool(history) and history[0].timestamp <= reference - timedelta(hours=2)
                   and len(previous_auth) >= 5 and len(current_auth) >= 5)
    previous_ratio = _ratio(sum(event.outcome == "failure" for event in previous_auth), len(previous_auth))
    current_ratio = _ratio(sum(event.outcome == "failure" for event in current_auth), len(current_auth))
    ratio_delta = round(current_ratio - previous_ratio, 6) if ratio_ready else None
    add("failure_ratio_change", "인증 실패 비율 증가", ["timestamp", "outcome"], "2시간 비교 이력 및 각 시간 인증 >= 5, 실패 비율 증가 >= 0.4",
        {"previous_ratio": previous_ratio, "current_ratio": current_ratio, "increase": ratio_delta},
        ratio_delta >= 0.4 if ratio_delta is not None else None, 3,
        "성공/실패가 확인된 인증만 비교하며 결과 unknown은 분모에서 제외함.")

    source_groups = _groups(history, ("source_ip",))
    severity_changes = []
    last_gaps = []
    for grouped in source_groups.values():
        by_time: dict[datetime, list[Event]] = defaultdict(list)
        for item in grouped:
            by_time[item.timestamp].append(item)
        stamps = sorted(by_time)
        if len(stamps) >= 2:
            last_gaps.append((stamps[-1] - stamps[-2]).total_seconds())
        for previous_time, current_time in zip(stamps, stamps[1:]):
            previous_items, current_items = by_time[previous_time], by_time[current_time]
            if len(previous_items) == len(current_items) == 1:
                old_level, new_level = previous_items[0].rule_level, current_items[0].rule_level
                if old_level is not None and new_level is not None:
                    severity_changes.append(new_level - old_level)
    maximum_change = max(severity_changes, default=None)
    add("severity_escalation", "동일 출발지 탐지 레벨 상승", ["timestamp", "source_ip", "rule_level"], "순서가 확인되는 연속 이벤트의 숫자 level 증가 >= 5",
        maximum_change, maximum_change >= 5 if maximum_change is not None else None, 2,
        "동일 시각에 여러 이벤트가 있거나 level이 누락된 쌍은 제외. 규칙 레벨 상승은 침해 진행의 증명이 아님.")
    for cid, field, name in (("new_destination", "destination_ip", "기존 관측에 없던 목적지"),
                              ("new_user", "username", "기존 관측에 없던 계정")):
        measured = _novel_values(history, reference, field, bool(stats["source_ip"]))
        matched = None
        if measured["baseline_ready"]:
            matched = True if measured["new_count"] else False if not measured["recent_missing"] else None
        add(cid, name, ["timestamp", "source_ip", field], "IP별 최근 24시간 값이 이전 29일 관측에 없음; 기준값 >= 10건, 기준 관측 시작 >= 7일 전, 기준 필드 누락 없음",
            measured, matched, 2, "확보한 과거 관측과의 차이이며 실제 최초 접속을 주장하지 않음. 전체 IP 집계에서는 비교 보류.")

    known_categories = [event for event in history if event.category and event.category != "unknown"]
    category_peak, known = _rolling_diversity(known_categories, ("source_ip",), "category", 1800)
    add("category_chain", "단시간 다중 경보 유형", ["timestamp", "source_ip", "category"], "동일 IP 이동 30분 내 알려진 유형 >= 3",
        category_peak, _known_match(category_peak, 3, known, len(history) - known), 2,
        "시간상 동시 발생의 관측이며 공격 단계의 인과관계로 단정하지 않음.")
    rule_peak, known = _rolling_diversity(history, ("source_ip", "destination_ip"), "rule_id", 600)
    add("target_rule_diversity", "동일 대상의 여러 탐지 규칙", ["timestamp", "source_ip", "destination_ip", "rule_id"], "동일 출발지·대상 이동 10분 규칙 ID >= 3",
        rule_peak, _known_match(rule_peak, 3, known, len(history) - known), 2,
        "대상과 규칙 ID가 확인된 경보만 연결하며 중복 규칙과 별도 공격을 구분하려면 원본 검토가 필요함.")
    malware_known = [event for event in history if event.category and event.category != "unknown" and event.rule_level is not None]
    malware_high = sum(event.category == "malware" and event.rule_level >= 10 for event in malware_known)
    add("malware_high_level", "악성코드 범주 높은 레벨", ["category", "rule_level"], "정규화 범주 malware 및 숫자 level >= 10 경보 >= 1",
        malware_high, _known_match(malware_high, 1, len(malware_known), len(history) - len(malware_known)), 3,
        "로그 설명에 적힌 문자열을 실행/검증한 결과가 아니며 탐지 범주와 숫자 레벨만 사용함.")

    integrity_events = [event for event in history if event.category == "file_integrity"]
    relation_candidates = [event for event in history if event.outcome == "success" or event.category == "file_integrity"]
    relation_groups = _groups(relation_candidates, ("source_ip", "destination_ip"))
    integrity_after = 0
    complete_integrity = 0
    for grouped in relation_groups.values():
        prior_successes: deque = deque()
        for item in grouped:
            while prior_successes and (item.timestamp - prior_successes[0]).total_seconds() > 1800:
                prior_successes.popleft()
            if item.category == "file_integrity":
                complete_integrity += 1
                integrity_after += int(bool(prior_successes) and prior_successes[0] < item.timestamp)
            if item.outcome == "success":
                prior_successes.append(item.timestamp)
    integrity_known = sum(len(group) for group in relation_groups.values())
    integrity_missing = len(relation_candidates) - integrity_known
    add("integrity_after_success", "인증 성공 후 파일 무결성 경보", ["timestamp", "source_ip", "destination_ip", "outcome", "category"], "동일 출발지·대상의 인증 성공 이후 30분 내 무결성 경보 >= 1",
        {"linked_events": integrity_after, "eligible_integrity_events": complete_integrity},
        _known_match(integrity_after, 1, integrity_known, integrity_missing), 3,
        "시간상 연관성만 표시하며 로그인 사용자가 파일을 변경했다는 인과관계를 추론하지 않음.")
    persistent = max((len({event.timestamp.astimezone(local_zone).date() for event in grouped})
                      for grouped in failure_groups.values()), default=0)
    add("persistent_failure_days", "여러 날짜의 반복 인증 실패", ["timestamp", "source_ip", "outcome"], "동일 출발지 실패 관측 날짜 >= 3",
        persistent, _known_match(persistent, 3, known_failure_sources, len(failures) - known_failure_sources), 2,
        "설정 시간대의 실제 실패 관측 날짜 수. 로그가 없는 날짜를 실패 0건으로 채우지 않음.")
    concentration = []
    for grouped in source_groups.values():
        destinations = [event.destination_ip for event in grouped if event.destination_ip]
        if len(destinations) >= 10:
            concentration.append(max(Counter(destinations).values()) / len(destinations))
    target_ratio = round(max(concentration), 6) if concentration else None
    add("target_concentration", "동일 목적지 접근 집중", ["source_ip", "destination_ip"], "같은 출발지의 목적지 확인 >= 10건 및 한 목적지 비중 >= 0.9",
        target_ratio, target_ratio >= 0.9 if target_ratio is not None else None, 1,
        "확인된 목적지만 분모에 사용한 집중도. 정상 단일 서버 작업도 조건을 충족할 수 있음.")
    periodic = []
    for grouped in source_groups.values():
        recent = [item for item in grouped if item.timestamp >= reference - timedelta(days=1)][-20:]
        if len(recent) >= 7:
            gaps = [(right.timestamp - left.timestamp).total_seconds() for left, right in zip(recent, recent[1:])]
            average = mean(gaps)
            if average > 0:
                periodic.append({"coefficient_variation": round(pstdev(gaps) / average, 6),
                                 "mean_gap_seconds": round(average, 6), "interval_count": len(gaps)})
    periodic_value = min(periodic, key=lambda entry: entry["coefficient_variation"]) if periodic else None
    periodic_matched = any(item["coefficient_variation"] <= 0.1 and 10 <= item["mean_gap_seconds"] <= 3600 for item in periodic) if periodic else None
    # Prefer an actual matching source's measurement when a different minimum-CV
    # source has a gap outside the configured 10..3600-second range.
    if periodic_matched:
        periodic_value = min((item for item in periodic if item["coefficient_variation"] <= 0.1 and 10 <= item["mean_gap_seconds"] <= 3600), key=lambda entry: entry["coefficient_variation"])
    add("periodic_activity", "일정 간격 반복 활동", ["timestamp", "source_ip"], "IP별 최근 24시간 최대 20건에서 간격 >= 6개, 평균 10~3600초, 변동계수 <= 0.1",
        periodic_value, periodic_matched, 1,
        "관측 간격의 규칙성만 측정. 정상 모니터링과 예약 작업도 동일 패턴을 보일 수 있음.")
    dormant_gap = max(last_gaps, default=None)
    add("dormant_source_return", "오랜 관측 공백 후 재등장", ["timestamp", "source_ip"], "IP별 마지막 두 서로 다른 시각 관측 간격 >= 7일",
        dormant_gap, dormant_gap >= 7 * 86400 if dormant_gap is not None else None, 1,
        "관측 공백이며 실제 무활동이나 수집 연속성을 의미하지 않음.")
    auth_category = [event for event in history if event.category in AUTH_CATEGORIES or event.outcome in {"success", "failure"}]
    invisible = sum(event.outcome == "unknown" for event in auth_category)
    invisible_ratio = _ratio(invisible, len(auth_category))
    add("auth_outcome_visibility", "인증 관련 로그의 결과 누락", ["category", "outcome"], "인증 관련 범주 >= 5건 및 outcome=unknown 비율 >= 0.5",
        {"unknown_ratio": invisible_ratio, "authentication_category_events": len(auth_category)},
        invisible_ratio >= 0.5 if len(auth_category) >= 5 else None, 0,
        "공격 징후가 아닌 데이터 품질 조건. 인증 성공/실패를 추정하지 않고 수집 필드 개선 필요성을 표시함.")
    return result


def _reputation_conditions(stats: dict[str, Any]) -> list[dict[str, Any]]:
    reputation = stats.get("ip_reputation", {})
    scoped_ip = stats.get("source_ip")
    score = reputation.get("abuse_confidence_score")
    reports = reputation.get("total_reports")
    relation = "unknown"
    try:
        observed_at = datetime.fromisoformat(reputation.get("checked_at", "").replace("Z", "+00:00"))
        as_of = datetime.fromisoformat(stats.get("as_of", ""))
        if observed_at.tzinfo is not None and as_of.tzinfo is not None:
            relation = "at_or_before_as_of" if observed_at <= as_of else "after_as_of"
    except (TypeError, ValueError, AttributeError):
        pass
    reputation["temporal_relation"] = relation
    ready = (reputation.get("status") == "ok" and bool(scoped_ip)
             and reputation.get("ip") == scoped_ip and relation == "at_or_before_as_of")
    valid_score = ready and type(score) is int and 0 <= score <= 100
    valid_reports = ready and type(reports) is int and reports >= 0
    reason = ("외부 제공자의 조회 시점 정보이며 침해 증명이 아님. 상태 ok, 동일 IP, 조회 시각 <= 기준 시각을 요구함. "
              "기준 시각 이후 조회한 현재 평판을 과거 평판으로 소급하지 않음. 점수 0도 안전 보증이 아님.")
    return [
        _condition("reputation_high_score", "외부 IP 악용 평판 점수", ["source_ip", "reputation.status", "reputation.ip", "reputation.checked_at", "reputation.abuse_confidence_score"],
                   "유효한 동일 IP 평판의 abuse_confidence_score >= 75", score if valid_score else None,
                   score >= 75 if valid_score else None, 3, reason),
        _condition("reputation_many_reports", "외부 IP 신고 누적", ["source_ip", "reputation.status", "reputation.ip", "reputation.checked_at", "reputation.total_reports"],
                   "유효한 동일 IP 평판의 total_reports >= 10", reports if valid_reports else None,
                   reports >= 10 if valid_reports else None, 2, reason + " 신고 횟수이며 고유 신고자 수나 검증된 공격 횟수는 아님."),
    ]


def with_reputation(statistics: dict[str, Any], reputation: dict[str, Any]) -> dict[str, Any]:
    """Return an independent copy with two updated reputation conditions.

    No network call. Newer lookups remain explicitly timestamped context, but
    cannot satisfy historical as-of conditions. Disabled/error scores stay None.
    """
    result = deepcopy(statistics)
    result["ip_reputation"] = deepcopy(reputation)
    retained = [condition for condition in result.get("conditions", [])
                if condition["id"] not in {"reputation_high_score", "reputation_many_reports"}]
    result["conditions"] = retained + _reputation_conditions(result)
    return result


def calculate_statistics(
    events: list[Event], source_ip: str | None = None,
    now: datetime | None = None, timezone: str = "Asia/Seoul",
    reputation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Summarize up to six calendar months of evidence at or before ``now``.

    Undated events are counted separately because they cannot be assigned to an
    as-of view. ``coverage_days`` is the observed event span, never a claim that
    all logs in that span were collected. Naive reference timestamps are rejected.
    """
    reference = now or utc_now()
    if reference.tzinfo is None:
        raise ValueError("now must include timezone")
    reference = reference.astimezone(dt_timezone.utc)
    local_zone = ZoneInfo(timezone)
    cutoff = _six_months_before(reference)
    scoped = [event for event in events if source_ip is None or event.source_ip == source_ip]
    dated = sorted((event for event in scoped if event.timestamp is not None and event.timestamp <= reference),
                   key=lambda event: (event.timestamp, event.event_id))
    history = [event for event in dated if event.timestamp >= cutoff]
    first = history[0].timestamp if history else None
    last = history[-1].timestamp if history else None
    category_counts = dict(sorted(Counter(event.category or "unknown" for event in history).items()))
    rule_counts = dict(sorted(Counter(event.rule_id or "unknown" for event in history).items()))
    severity_counts = dict(sorted(Counter(str(event.rule_level) if event.rule_level is not None else "unknown" for event in history).items()))
    local_times = [event.timestamp.astimezone(local_zone) for event in history]
    day = sum(8 <= value.hour < 18 for value in local_times)
    night = len(history) - day
    missing = {field: sum(getattr(event, field) is None for event in history)
               for field in ("source_ip", "destination_ip", "username", "rule_id", "rule_level", "agent_id")}
    stats: dict[str, Any] = {
        **_counts(history), "source_ip": source_ip, "as_of": reference.isoformat(), "timezone": timezone,
        "analysis_period_start": cutoff.isoformat(), "history_months_requested": 6,
        "requested_history_days": round((reference - cutoff).total_seconds() / 86400, 6),
        "first_seen": first.isoformat() if first else None, "last_seen": last.isoformat() if last else None,
        "available_first_seen": dated[0].timestamp.isoformat() if dated else None,
        "coverage_days": round((last - first).total_seconds() / 86400, 6) if first and last else 0.0,
        "observed_days": len({value.date() for value in local_times}),
        "insufficient_history": not dated or dated[0].timestamp > cutoff,
        "history_note": "집계는 최근 6개월 내 실제 관측만 포함. 관측 기간은 수집의 연속성이나 완전성을 보장하지 않음.",
        "undated_events": sum(event.timestamp is None for event in scoped),
        "excluded_future_events": sum(event.timestamp is not None and event.timestamp > reference for event in scoped),
        "excluded_old_events": len(dated) - len(history),
        "missing_field_counts": missing,
        "outcome_unknown_count": sum(event.outcome == "unknown" for event in history),
        "category_counts": category_counts,
        "category_ratios": {key: _ratio(value, len(history)) for key, value in category_counts.items()},
        "rule_counts": rule_counts, "severity_counts": severity_counts,
        "source_ip_counts": dict(sorted(Counter(event.source_ip for event in history if event.source_ip).items())),
        "day_events": day, "night_events": night,
        "day_ratio": _ratio(day, len(history)), "night_ratio": _ratio(night, len(history)),
        "day_hours": "08:00 <= local time < 18:00",
        "previous_event_gap_seconds": (history[-1].timestamp - history[-2].timestamp).total_seconds() if len(history) >= 2 else None,
        "windows": {},
        "ip_reputation": {"status": "not_checked", "result": None},
    }
    stats["login_failure_ratio"] = _ratio(stats["login_failures"], stats["login_failures"] + stats["login_successes"])
    for label, span in (("1h", timedelta(hours=1)), ("24h", timedelta(days=1)),
                        ("7d", timedelta(days=7)), ("30d", timedelta(days=30))):
        subset = [event for event in history if event.timestamp >= reference - span]
        stats["windows"][label] = _counts(subset)
    for key, formatter in (("hourly", "%Y-%m-%dT%H:00%z"), ("daily", "%Y-%m-%d"), ("monthly", "%Y-%m")):
        buckets = Counter(value.strftime(formatter) for value in local_times)
        stats[key] = [{"period": period, "count": count} for period, count in sorted(buckets.items())]
    stats["conditions"] = _core_conditions(stats) + _extended_conditions(stats, history, reference, local_zone)
    stats["condition_version"] = 2
    stats["condition_note"] = "조건과 가중치는 검토 가능한 시연 휴리스틱이며 합산 위험 확률이나 자동 대응 결정을 생성하지 않음."
    if reputation is not None:
        stats["ip_reputation"] = deepcopy(reputation)
    stats["conditions"] += _reputation_conditions(stats)
    return stats


def _event_severity(event: Event) -> str:
    if event.rule_level is None:
        return "unknown"
    return next(label for threshold, label in ((3, "info"), (6, "low"), (9, "medium"), (12, "high"), (16, "critical"))
                if event.rule_level <= threshold)


def baseline_analyze(event: Event, statistics: dict[str, Any]) -> AnalysisResult:
    """Deterministic demo, never presented as an actual LLM assessment."""
    classification, confidence = "deferred", 0.2
    summary = "관측 근거만으로 정상·오탐·공격을 구분하기 어려워 분석을 보류합니다."
    actions = ["원본 인증 로그와 관련 경보를 검토하고 관리자에게 활동 목적을 확인하세요."]
    evidence = [f"event_id={event.event_id}", f"source_ip={event.source_ip}", f"timestamp={event.timestamp.isoformat() if event.timestamp else None}",
                f"rule_level={event.rule_level}", f"outcome={event.outcome}"]
    limitations = ["demo_rules: 사전 정의된 오프라인 시연 규칙이며 Ollama/LLM 분석 결과가 아닙니다.",
                   "규칙 일치만으로 실제 침해 여부를 확정할 수 없습니다."]
    valid_scope = statistics.get("source_ip") == event.source_ip
    try:
        as_of = datetime.fromisoformat(statistics.get("as_of", ""))
        valid_scope = valid_scope and event.timestamp is not None and as_of == event.timestamp
    except (ValueError, TypeError):
        valid_scope = False
    recent = statistics.get("windows", {}).get("1h", {}) if valid_scope else {}
    failure_burst = recent.get("login_failures", 0) >= 5 and recent.get("max_events_5m", 0) >= 10
    if not event.source_ip or not event.timestamp:
        summary = "출발지 IP 또는 이벤트 시각이 없어 분석을 보류합니다."
    elif event.source == "sample" and event.synthetic and event.source_ip == "192.0.2.50" and event.category == "monitoring":
        classification, confidence = "false_positive", 0.95
        summary = "합성 샘플의 사전 정의된 모니터링 시나리오로 오탐 시연 분류를 적용했습니다."
        evidence.extend(["source=sample", "synthetic=True", "category=monitoring", "demo_allowlist=192.0.2.50"])
        actions = ["실제 환경에서는 모니터링 주체와 승인 기록을 확인한 뒤 예외를 검토하세요."]
        limitations.append("샘플 전용 허용 목록이며 실제 IP 평판이나 운영 승인 여부를 확인한 결과가 아닙니다.")
    elif event.outcome == "failure" and failure_burst:
        classification, confidence = "attack", 0.85
        summary = "최근 1시간 내 반복 인증 실패와 짧은 시간의 이벤트 집중이 있어 공격 의심으로 분류합니다."
        evidence.extend([f"windows.1h.login_failures={recent['login_failures']}", f"windows.1h.max_events_5m={recent['max_events_5m']}"])
        actions = ["동일 출발지 인증 실패와 대상 계정의 성공 로그를 검토하세요.", "담당자 승인 후 접근 제한 필요성을 검토하세요. 자동 차단은 수행하지 않습니다."]
    elif event.outcome == "success" and event.rule_level is not None and event.rule_level <= 5 and not failure_burst:
        classification, confidence = "normal", 0.7
        summary = "명시적인 인증 성공과 낮은 규칙 심각도를 근거로 정상 시연 분류를 적용했습니다."
        actions = ["접속 계정과 시각이 예상된 활동인지 확인하세요."]
        limitations.append("인증 성공 자체가 계정 탈취나 악의적 사용을 배제하지는 않습니다.")
    if statistics.get("insufficient_history", True):
        limitations.append("6개월 분량의 과거 관측이 확보되지 않았습니다.")
    if not valid_scope:
        limitations.append("입력 통계의 출발지/기준 시각이 선택 이벤트와 일치하지 않아 패턴 판단에 사용하지 않았습니다.")
    return AnalysisResult(
        event_id=event.event_id, classification=classification, confidence=confidence,
        severity=_event_severity(event), summary=summary, evidence=evidence,
        recommended_actions=actions, related_rule_ids=[event.rule_id] if event.rule_id else [],
        source_ip=event.source_ip, mode="demo_rules", limitations=limitations, statistics=statistics,
    )
