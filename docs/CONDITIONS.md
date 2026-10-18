# 분석 조건 36개

구현: `ai_soc/analytics.py`의 `_core_conditions`, `_extended_conditions`, `_reputation_conditions`.
설정 방식은 검토 가능한 Python 코드입니다. 관리자 이름 목록은 `PRIVILEGED_USERS`, 인증 관련 범주 목록은 `AUTH_CATEGORIES`에서 관리합니다. 조건 버전은 `condition_version=2`입니다.

조건은 관측된 징후를 설명하는 휴리스틱입니다. 실제 침해를 확정하거나 IP를 차단하지 않습니다. `risk_weight`는 검토 우선순위를 설명하는 상대 가중치이며, 검증된 확률이나 자동 합산 점수가 아닙니다. 오프라인 `demo_rules`의 네 가지 분류 로직은 P0 기준을 유지합니다. 36개 조건의 일치 개수를 정답으로 간주하지 않습니다.

## 값과 시간의 의미

- 모든 조건에는 `id`, `name`, `required_fields`, `criterion`, `measured_value`, `matched`, `risk_weight`, `explanation`이 있습니다. 측정값이 복합적이면 비교 기간의 건수나 누락 건수도 함께 제공합니다.
- `matched=true`는 관측값이 기준을 충족한다는 뜻입니다. `false`는 확인할 수 있는 관측값이 기준에 미달한다는 뜻입니다. `null`은 필요한 관측·기준 기간·필드가 부족해 판단을 보류한다는 뜻입니다. `false`는 안전 판정이 아닙니다.
- 누락된 목적지·계정·규칙 등을 가상의 값으로 채우지 않습니다. 조건의 임계값을 넘는 충분한 관측이 있으면 일부 누락에도 `true`가 될 수 있습니다. 반대로 누락 때문에 충족 여부를 판단할 수 없으면 `null`을 사용합니다. 기본 집계값은 확인된 관측의 수이며 전체 실제 활동 수를 보증하지 않습니다.
- 시각이 없는 이벤트는 `undated_events`로 별도 표시하고 시간 조건에서 제외합니다. `as_of` 이후의 이벤트도 제외합니다. 이벤트 분석의 기준 시각은 선택한 이벤트 시각입니다.
- 과거 범위는 UTC 기준 6개월 전 같은 일자까지이며 해당 월에 없는 일자는 말일로 조정합니다. 예: 2024-08-31 → 2024-02-29. 존재하지 않는 월·날짜의 로그를 생성하지 않습니다.
- `coverage_days`는 첫 관측과 마지막 관측 사이의 길이입니다. `insufficient_history=false`도 연속 수집이나 이력의 완전성을 뜻하지 않습니다. 관측 시점과 실제 수집 범위는 보고서에서 함께 확인해야 합니다.
- 주야간·주말·날짜 집계에는 설정한 IANA 시간대를 사용합니다. 기본값은 `Asia/Seoul`이고 주간은 08:00 이상 18:00 미만입니다. 시간별 키에는 UTC 오프셋이 포함되어 DST 종료 때 반복되는 현지 시각을 구분합니다.
- 이동 창의 양 끝은 포함합니다. 시간 비교용 이전·현재 창은 경계에서 겹치지 않도록 이전 창 `[start, boundary)`, 현재 창 `[boundary, as_of]`로 계산합니다.
- 동일 시각의 두 이벤트는 순서를 증명할 수 없습니다. 실패 후 성공 및 성공 후 무결성 경보 조건은 엄격히 이전 시각의 이벤트만 선행 관측으로 인정합니다.

## 조건 목록

아래 임계값은 현재 구현과 일치합니다. 별도 기간 설명이 없는 기본 집계는 현재 확보된 최근 6개월 관측을 대상으로 합니다.

| 번호 | ID / 조건 | 필요한 필드 | 측정 및 충족 기준 | 가중치 |
|---:|---|---|---|---:|
| 1 | `repeated_login_failure` 로그인 실패 반복 | outcome | 알려진 인증 실패 ≥ 5 | 3 |
| 2 | `burst_5m` 5분 이벤트 급증 | timestamp | 이동 5분 내 최대 이벤트 ≥ 10 | 3 |
| 3 | `high_rule_level` 높은 탐지 심각도 | rule_level | 숫자 level ≥ 10인 경보 ≥ 1 | 2 |
| 4 | `destination_diversity` 다수 목적지 접근 | destination_ip | 확인된 고유 목적지 ≥ 5 | 2 |
| 5 | `user_diversity` 다수 계정 접근 | username | 확인된 고유 사용자 ≥ 5 | 2 |
| 6 | `night_ratio` 야간 활동 집중 | timestamp | 관측 ≥ 5건, 야간 비율 ≥ 0.8 | 1 |
| 7 | `same_rule_repeat` 동일 규칙 반복 | rule_id | 동일한 알려진 규칙 ID의 관측 ≥ 10 | 2 |
| 8 | `repeated_source_access` 동일 출발지 반복 접근 | source_ip | 한 출발지의 관측 ≥ 20 | 1 |
| 9 | `login_failure_ratio` 로그인 실패 비율 | outcome | 알려진 인증 ≥ 5건, 실패 / (성공 + 실패) ≥ 0.8 | 3 |
| 10 | `rapid_repeat` 직전 이벤트와 짧은 간격 | timestamp | 최근 두 관측 사이 간격 ≤ 5초 | 1 |
| 11 | `auth_failure_burst` 동일 출발지 실패 급증 | timestamp, source_ip, outcome | 한 IP의 이동 5분 인증 실패 ≥ 10 | 4 |
| 12 | `success_after_failures` 실패 후 성공 | timestamp, source_ip, username, destination_ip, outcome | 동일 출발지·계정·대상의 성공보다 이전 10분 내 실패 ≥ 5 | 4 |
| 13 | `password_spray` 동일 대상의 다수 계정 실패 | timestamp, source_ip, destination_ip, username, outcome | 동일 출발지·대상의 이동 10분 실패 계정 ≥ 5 | 3 |
| 14 | `multi_target_account` 동일 계정의 다수 대상 실패 | timestamp, source_ip, username, destination_ip, outcome | 동일 출발지·계정의 이동 10분 실패 목적지 ≥ 3 | 3 |
| 15 | `distributed_account_failure` 여러 출발지의 계정 실패 | timestamp, username, destination_ip, source_ip, outcome | 동일 계정·대상의 이동 10분 실패 출발지 ≥ 3 | 3 |
| 16 | `privileged_failure` 관리자 이름 계정 실패 | username, outcome | 관리자 이름 목록에 해당하는 인증 실패 ≥ 3 | 2 |
| 17 | `privileged_success` 관리자 이름 계정 성공 | username, outcome | 관리자 이름 목록에 해당하는 인증 성공 ≥ 1 | 2 |
| 18 | `night_login_success` 야간 인증 성공 | timestamp, outcome | 설정 시간대의 야간 인증 성공 ≥ 1 | 1 |
| 19 | `weekend_ratio` 주말 활동 집중 | timestamp | 관측 ≥ 5건, 설정 시간대 토·일 비율 ≥ 0.8 | 1 |
| 20 | `hourly_volume_change` 직전 시간 대비 증가 | timestamp | 이전 1시간 관측 ≥ 5건, 현재 1시간 ≥ 10건, 발생량 비 ≥ 3, 2시간 비교 시작 이전 관측 존재 | 2 |
| 21 | `daily_volume_change` 직전 하루 대비 증가 | timestamp | 이전 24시간 관측 ≥ 5건, 현재 24시간 ≥ 10건, 발생량 비 ≥ 3, 48시간 비교 시작 이전 관측 존재 | 2 |
| 22 | `failure_ratio_change` 실패 비율 증가 | timestamp, outcome | 2시간 비교 시작 이전 관측 존재, 각 1시간 알려진 인증 ≥ 5건, 실패 비율 증가 ≥ 0.4 | 3 |
| 23 | `severity_escalation` 동일 출발지 탐지 레벨 상승 | timestamp, source_ip, rule_level | 순서가 확인되는 동일 출발지의 연속 두 관측에서 숫자 level 증가 ≥ 5 | 2 |
| 24 | `new_destination` 기존 관측에 없던 목적지 | timestamp, source_ip, destination_ip | IP별 최근 24시간 목적지가 이전 29일 기준 관측에 없음; 기준 관측 ≥ 10건, 7일 이상 앞선 기준 시작, 기준 필드 누락 없음 | 2 |
| 25 | `new_user` 기존 관측에 없던 계정 | timestamp, source_ip, username | IP별 최근 24시간 계정이 이전 29일 기준 관측에 없음; 기준 관측 ≥ 10건, 7일 이상 앞선 기준 시작, 기준 필드 누락 없음 | 2 |
| 26 | `category_chain` 단시간 다중 경보 유형 | timestamp, source_ip, category | 동일 IP의 이동 30분 내 알려진 경보 유형 ≥ 3 | 2 |
| 27 | `target_rule_diversity` 동일 대상의 여러 탐지 규칙 | timestamp, source_ip, destination_ip, rule_id | 동일 출발지·대상의 이동 10분 내 규칙 ID ≥ 3 | 2 |
| 28 | `malware_high_level` 악성코드 범주 높은 레벨 | category, rule_level | 정규화 범주 malware이고 숫자 level ≥ 10인 경보 ≥ 1 | 3 |
| 29 | `integrity_after_success` 인증 성공 후 파일 무결성 경보 | timestamp, source_ip, destination_ip, outcome, category | 같은 출발지·대상의 인증 성공보다 이후 30분 내 file_integrity 경보 ≥ 1 | 3 |
| 30 | `persistent_failure_days` 여러 날짜의 반복 실패 | timestamp, source_ip, outcome | 동일 출발지의 실패가 관측된 현지 날짜 ≥ 3 | 2 |
| 31 | `target_concentration` 동일 목적지 접근 집중 | source_ip, destination_ip | 동일 출발지의 목적지 확인 ≥ 10건, 한 목적지 비중 ≥ 0.9 | 1 |
| 32 | `periodic_activity` 일정 간격 반복 활동 | timestamp, source_ip | IP별 최근 24시간 최대 20건에서 간격 ≥ 6개, 평균 간격 10~3600초, 간격 표준편차 / 평균 ≤ 0.1 | 1 |
| 33 | `dormant_source_return` 오랜 관측 공백 후 재등장 | timestamp, source_ip | IP별 마지막 두 서로 다른 시각의 관측 사이 간격 ≥ 7일 | 1 |
| 34 | `auth_outcome_visibility` 인증 관련 로그의 결과 누락 | category, outcome | 인증 관련 범주 ≥ 5건, outcome=unknown 비율 ≥ 0.5 | 0 |
| 35 | `reputation_high_score` 외부 IP 악용 평판 점수 | source_ip, reputation.status/ip/checked_at/abuse_confidence_score | 유효한 동일 IP 평판 점수 ≥ 75 | 3 |
| 36 | `reputation_many_reports` 외부 IP 신고 누적 | source_ip, reputation.status/ip/checked_at/total_reports | 유효한 동일 IP 신고 수 ≥ 10 | 2 |

## 비교와 연관성의 제한

발생량 비교는 실제 확보한 관측 수를 비교합니다. 이전 기간에 관측이 없거나 비교 시작까지 도달하는 이력이 없으면 `ratio=null`, `matched=null`입니다. 관측이 없는 날을 임의로 0으로 채워 평균을 낮추지 않습니다. 이전 기간의 시작까지 관측이 있어도 수집의 연속성은 별도 검증이 필요합니다.

새 목적지·새 계정 조건은 단일 출발지 IP 조회에서만 평가합니다. 기준 기간은 최근 24시간을 제외한 앞선 29일입니다. 기준의 첫 관측은 `as_of - 8일` 이하이어야 하며, 관련 필드가 완전한 기준 관측이 최소 10건 있어야 합니다. 이는 기존 수집 기록에서 처음 본 값이라는 뜻이며 실제 시스템의 최초 접속을 증명하지 않습니다.

인증 실패 후 성공은 출발지·계정·목적지가 모두 같은 관측끼리만 연결합니다. 계정이나 목적지가 없다고 다른 이벤트의 값을 대입하지 않습니다. 무결성 경보와 성공의 관계는 출발지·대상 및 시각의 연관성이며 특정 사용자의 파일 변경 행위를 입증하지 않습니다. 경보 유형 연속 발생 역시 공격 단계의 인과관계로 단정하지 않습니다.

여러 출발지의 동일 계정 실패는 전체 IP 조회에서 유용합니다. 특정 IP로 이미 필터링한 이력에는 다른 출발지가 없으므로 그 조회만으로 분산 공격을 조사할 수 없습니다. 이 조건의 미충족은 다른 IP의 활동이 없다는 뜻이 아닙니다.

관리자 이름 조건은 `root`, `admin`, `administrator`라는 이름 규칙만 사용합니다. 도메인 접두사 및 UPN 접미사를 제외하고 대소문자 없이 비교합니다. 실제 계정 권한이나 운영 승인을 조회한 결과가 아닙니다. 야간·주말·주기적 접근 및 단일 대상 집중은 정상적인 운영 작업에서도 발생할 수 있습니다.

인증 결과 누락 조건은 공격 점수가 아닌 데이터 품질 신호이므로 가중치가 0입니다. 인증 관련 범주의 이름만 보고 성공·실패를 추정하지 않습니다.

## IP 평판을 붙이는 방법

평판 조회는 분석 함수 내부에서 실행하지 않습니다. 외부 조회 결과를 명시적으로 전달합니다.

```python
from ai_soc.analytics import calculate_statistics, with_reputation

statistics = calculate_statistics(events, source_ip=ip, now=as_of)
enriched = with_reputation(statistics, reputation_result)
# 또는 최초 계산 시:
enriched = calculate_statistics(events, source_ip=ip, now=as_of,
                                reputation=reputation_result)
```

`with_reputation`은 입력 통계 및 입력 평판을 변경하지 않고 독립된 사본을 반환합니다. 기존 평판 조건 2개를 교체하므로 반복 호출해도 조건이 늘어나지 않습니다. 정상적인 36개 조건 통계를 입력하면 반환값도 36개입니다.

평판 조건을 평가하려면 다음 값이 모두 필요합니다.

- `status="ok"`
- 조회한 `ip`와 통계의 `source_ip`가 동일
- 시간대가 있는 `checked_at`이 존재하고 `checked_at <= as_of`
- 점수는 0~100 정수, 신고 횟수는 0 이상의 정수

점수 0과 미조회는 구분합니다. 정상 응답의 점수 0은 실제 측정값 0과 `matched=false`입니다. API 비활성화·조회 오류·다른 IP·유효하지 않은 시각·기준 시각 이후 조회는 측정값과 일치 여부를 `null`로 둡니다. 점수 0도 안전 보증이 아닙니다.

과거 이벤트를 분석한 뒤 현재 평판을 조회하면 결과는 조회 시점의 참고 정보로 보존하되 `ip_reputation.temporal_relation="after_as_of"`로 표시합니다. 현재 평판을 과거 이벤트 시점에 이미 알려진 사실처럼 소급하지 않으므로 평판 조건은 보류합니다. 현재 시점의 조건을 평가하려면 평판 조회 후의 시각을 기준으로 현재 통계를 다시 계산합니다. 공급자의 신고 횟수는 검증된 공격 횟수나 고유 신고자 수가 아닙니다.

## 검증

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_analytics.py tests/test_evaluation.py -q
```

경계 검증에는 정확히 36개인 고유 조건 스키마, 필드 누락, 동일 시각의 순서 불확실성, 다른 계정·대상·출발지의 잘못된 연결 방지, 10분 창 경계, 기준 기간 부족, 겹치지 않는 시간 비교, 신규 관측의 기준 완전성, 평판 미조회와 0의 차이, 과거로 소급된 평판 차단, 윤년 말일 및 DST 반복 시각을 포함합니다. 합성 시나리오 기대값 평가와 실제 모델 성능 검증은 구분합니다.
