# 7장. Wazuh 이벤트 정규화 및 36개 분석 조건

## 학습 목표

서로 다른 Wazuh 입력을 공통 `Event`로 바꾸는 과정을 이해한다. 36개 조건의 필요한 필드와 임계값을 읽고 `true`, `false`, `null`을 구분한다. 분석 시점 이후의 정보가 과거 판단에 섞이지 않도록 범위를 확인한다.

선수 조건: 2장의 가상환경·데모 설정이 필요하다. Wazuh 서버 없이 합성 JSONL로 시작한다.

## 핵심 개념

### 7.1 정규화는 없는 근거를 채우는 작업이 아니다

Linux SSH 경보와 Windows 로그온 경보는 원래 필드 위치가 다르다. `normalize_event()`는 여러 경로에서 출발지·목적지·계정·룰을 찾아 공통 모델로 만든다. Indexer의 `_source` 래퍼도 처리한다. 시각은 UTC로 바꾸며 잘못된 시각이나 시간대 없는 시각은 임의로 보정하지 않고 `None`과 경고로 남긴다.

이벤트 ID는 정규 JSON 원문을 SHA-256으로 해시하여 만든다. 원문의 키 순서와 Indexer 래퍼 차이 때문에 같은 이벤트가 다른 것으로 취급되지 않도록 한다. 다만 원문 필드가 바뀌면 해시도 달라진다. 이것은 모든 시스템에서 사용할 수 있는 전역 사건 번호를 뜻하지 않는다.

| 필드 | 해석 |
|---|---|
| `timestamp` | 오프셋을 포함한 입력 시각을 UTC로 변환, 없거나 비정상이면 `None` |
| `source_ip`, `destination_ip` | 형식이 검증된 IP 또는 `None` |
| `username`, `agent_id`, `rule_id` | 관측된 텍스트 또는 `None` |
| `rule_level` | 0~16 정수 또는 `None` |
| `outcome` | 근거에 따른 success·failure, 없으면 unknown |
| `category` | 명시 범주 또는 규칙 그룹·이벤트 ID 기반 범주 |
| `synthetic`, `source` | 합성 표식과 입력 경로 |
| `normalization_warnings` | 누락·형식 문제 목록 |

인증 결과는 Windows 이벤트 4624·4625, 인증 관련 그룹과 명시된 결과 필드 등을 사용한다. 설명 문구만 보고 성공·실패를 만들어 내지 않는다. 일반 HTTP 상태 코드는 현재 이 모델의 인증 근거가 아니다.

### 7.2 조건 결과의 세 가지 상태

각 조건은 `id`, `name`, `required_fields`, `criterion`, `measured_value`, `matched`, `risk_weight`, `explanation`을 가진다. `matched=true`는 관측이 기준을 충족했다는 뜻이다. `false`는 평가 가능한 관측이 기준에 미달한다는 뜻이고, `null`은 필드나 이력 부족으로 판단할 수 없다는 뜻이다. 어느 상태도 단독으로 안전·침해 성공을 확정하지 않는다.

조건 버전은 현재 `condition_version=2`다. 가중치는 검토 우선순위의 상대값이며 합산 공격 확률이 아니다. 기본 집계는 기준 시각 이전 최근 6개월이며, 아래 표의 별도 시간창이 우선한다.

### 7.3 36개 조건 전체 사전

| 번호·ID | 필요한 관측 | 충족 기준 | 가중치 |
|---|---|---|---:|
| 1 `repeated_login_failure` | 인증 결과 | 실패 ≥ 5 | 3 |
| 2 `burst_5m` | 시각 | 이동 5분 이벤트 ≥ 10 | 3 |
| 3 `high_rule_level` | 룰 레벨 | level ≥ 10 경보 ≥ 1 | 2 |
| 4 `destination_diversity` | 목적지 | 고유 목적지 ≥ 5 | 2 |
| 5 `user_diversity` | 계정 | 고유 계정 ≥ 5 | 2 |
| 6 `night_ratio` | 현지 시각 | 관측 ≥ 5, 야간 비율 ≥ 0.8 | 1 |
| 7 `same_rule_repeat` | 룰 ID | 동일 룰 ≥ 10 | 2 |
| 8 `repeated_source_access` | 출발지 | 한 IP 관측 ≥ 20 | 1 |
| 9 `login_failure_ratio` | 인증 결과 | 알려진 인증 ≥ 5, 실패 비율 ≥ 0.8 | 3 |
| 10 `rapid_repeat` | 시각 | 최근 두 관측 간격 ≤ 5초 | 1 |
| 11 `auth_failure_burst` | 시각·출발지·결과 | 한 IP 이동 5분 실패 ≥ 10 | 4 |
| 12 `success_after_failures` | 시각·출발지·계정·목적지·결과 | 같은 출발지·계정·대상의 성공보다 이전 10분 실패 ≥ 5 | 4 |
| 13 `password_spray` | 시각·출발지·목적지·계정·결과 | 같은 출발지·대상의 이동 10분 실패 계정 ≥ 5 | 3 |
| 14 `multi_target_account` | 시각·출발지·계정·목적지·결과 | 같은 출발지·계정의 이동 10분 실패 목적지 ≥ 3 | 3 |
| 15 `distributed_account_failure` | 시각·계정·목적지·출발지·결과 | 같은 계정·대상의 이동 10분 실패 출발지 ≥ 3 | 3 |
| 16 `privileged_failure` | 계정·결과 | 관리자 이름 목록의 실패 ≥ 3 | 2 |
| 17 `privileged_success` | 계정·결과 | 관리자 이름 목록의 성공 ≥ 1 | 2 |
| 18 `night_login_success` | 시각·결과 | 현지 야간 인증 성공 ≥ 1 | 1 |
| 19 `weekend_ratio` | 현지 시각 | 관측 ≥ 5, 토·일 비율 ≥ 0.8 | 1 |
| 20 `hourly_volume_change` | 시각·비교 이력 | 이전 1시간 ≥ 5, 현재 ≥ 10, 비 ≥ 3, 2시간 비교 시작 이전 관측 존재 | 2 |
| 21 `daily_volume_change` | 시각·비교 이력 | 이전 24시간 ≥ 5, 현재 ≥ 10, 비 ≥ 3, 48시간 비교 시작 이전 관측 존재 | 2 |
| 22 `failure_ratio_change` | 시각·결과·비교 이력 | 각 1시간 알려진 인증 ≥ 5, 실패 비율 증가 ≥ 0.4, 비교 시작 이전 관측 존재 | 3 |
| 23 `severity_escalation` | 시각·출발지·레벨 | 순서가 확인되는 동일 출발지 연속 관측의 level 증가 ≥ 5 | 2 |
| 24 `new_destination` | 시각·출발지·목적지·기준 이력 | 최근 24시간 목적지가 이전 29일 기준에 없음. 아래 이력 요건 적용 | 2 |
| 25 `new_user` | 시각·출발지·계정·기준 이력 | 최근 24시간 계정이 이전 29일 기준에 없음. 아래 이력 요건 적용 | 2 |
| 26 `category_chain` | 시각·출발지·범주 | 같은 IP 이동 30분 내 알려진 범주 ≥ 3 | 2 |
| 27 `target_rule_diversity` | 시각·출발지·목적지·룰 | 같은 출발지·대상의 이동 10분 룰 ≥ 3 | 2 |
| 28 `malware_high_level` | 범주·레벨 | malware 범주이고 level ≥ 10 경보 ≥ 1 | 3 |
| 29 `integrity_after_success` | 시각·출발지·목적지·결과·범주 | 같은 출발지·대상의 성공 이후 30분 무결성 경보 ≥ 1 | 3 |
| 30 `persistent_failure_days` | 현지 날짜·출발지·결과 | 같은 출발지 실패 날짜 ≥ 3 | 2 |
| 31 `target_concentration` | 출발지·목적지 | 확인된 목적지 관측 ≥ 10, 한 목적지 비중 ≥ 0.9 | 1 |
| 32 `periodic_activity` | 시각·출발지 | 최근 24시간 최대 20건, 간격 ≥ 6, 평균 10~3600초, 표준편차/평균 ≤ 0.1 | 1 |
| 33 `dormant_source_return` | 시각·출발지 | 마지막 두 서로 다른 관측 시각 간격 ≥ 7일 | 1 |
| 34 `auth_outcome_visibility` | 인증 범주·결과 | 인증 관련 ≥ 5, unknown 비율 ≥ 0.5 | 0 |
| 35 `reputation_high_score` | 동일 IP의 유효한 평판 | 악용 점수 ≥ 75 | 3 |
| 36 `reputation_many_reports` | 동일 IP의 유효한 평판 | 신고 수 ≥ 10 | 2 |

신규 목적지·계정 조건은 단일 IP 범위에서 평가한다. 최근 24시간 이전 29일 중 필드가 완전한 기준 관측이 최소 10건이고, 첫 기준 관측은 `as_of - 8일` 이하이어야 한다. 현재 자료에서 처음 봤다는 뜻이며 실제 시스템의 최초 접속을 증명하지 않는다.

관리자 이름은 `root`, `admin`, `administrator` 목록에 따른다. 실제 권한 조회가 아니다. 34번은 공격 점수가 아닌 데이터 품질 신호다. 평판은 성공 상태·동일 IP·유효한 수치·시간대 있는 조회 시각이 필요하며 `checked_at <= as_of`여야 조건에 쓴다. 현재 평판을 과거 사건 당시 정보로 소급하지 않는다.

## 실습 환경

Windows PowerShell에서 2장 데모 설정을 적용한다. 실제 Wazuh 서버·API 키는 필요 없다. 실습 대상은 새로 생성한 `data/book_sample.jsonl`과 `var/book_demo/`다.

## 단계별 실습

### 실습 1. 합성 시나리오를 수집한다

```powershell
.\.venv\Scripts\python.exe -m ai_soc demo
.\.venv\Scripts\python.exe -m ai_soc ingest
```

`demo`는 샘플을 만들고 네 시나리오를 데모 규칙으로 분석한다. 샘플은 파일이 없을 때만 생성한다. 현재 생성 코드의 합성 이벤트 구성은 총 73건이지만 기존 파일과 실행 이력에 따라 신규 건수는 달라진다. 재수집의 핵심 확인은 신규·중복·거부 수이며 특정 출력을 미리 정답으로 붙이지 않는다.

### 실습 2. IP 통계를 조회한다

```powershell
.\.venv\Scripts\python.exe -m ai_soc stats --ip 198.51.100.23
```

CLI 통계는 현재 시각 기준이다. 오래전에 생성한 샘플은 최근 시간창에서 빠질 수 있다. 이벤트 분석은 선택 이벤트 시각 기준이고, 샘플 대시보드는 샘플 마지막 시각 기준이다. 비교할 때 `as_of`부터 확인한다.

### 실습 3. 빈 관측의 조건 상태를 확인한다

아래 코드는 DB나 로그를 열지 않고 순수 함수에 빈 리스트를 전달한다.

```powershell
@'
from datetime import datetime, timezone
from ai_soc.analytics import calculate_statistics
stats = calculate_statistics([], source_ip="198.51.100.23",
    now=datetime(2026, 10, 26, tzinfo=timezone.utc))
items = stats["conditions"]
assert len(items) == len({item["id"] for item in items}) == 36
print("조건 수:", len(items))
print("첫 조건의 판단:", items[0]["matched"])
print("장기 이력 부족:", stats["insufficient_history"])
'@ | .\.venv\Scripts\python.exe -
```

빈 입력을 실패 0건·안전으로 해석하지 않는다. 관측이 없어 판단할 수 없는 것과 관측 결과 임계값 미달을 구분한다.

### 실습 4. 경계 조건 테스트를 읽는다

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_ingestion.py tests/test_analytics.py tests/test_evaluation.py -q
```

이 명령은 복사본에서 임시 합성 자료를 검증한다. 테스트 이름과 실패 내용을 먼저 읽고 본문 설명과 대조한다. 36개 고유 조건, 누락 필드, 잘못된 연관, 시간창 경계, 평판 시간 관계가 검증 대상이다. 통과 건수는 실제 결과를 기록한다. 해당 명령 전체의 재실행 여부와 이번 개정의 부분 검증 범위는 13장에 구분해 기록했다.

### Hermes 이벤트에서 비어 있는 필드를 읽는 법

`hermes_sync.py`는 시각·IP·`category=web_access`·원문을 전달하고, Hermes 행 전체를 `raw.hermes`에 보존한다. Wazuh 룰·계정·목적지는 만들어 넣지 않는다. Apache의 401은 `outcome=failure`로 자동 변환되지 않으며 HTTP 200도 인증 성공을 증명하지 않는다. 관련 조건이 null이거나 인증 관측 대상에서 제외되는 것은 이런 입력 차이 때문이다. 36개 조건을 모두 채우려고 가상 룰이나 계정을 추가하지 않는다.

실제 Wazuh 파일 수집과 수동 Ollama 분석은 사용자 제공 과거 확인 항목이다. 본 장의 합성 정규화 검사는 실제 Indexer TLS·권한이나 로그 디코더 호환성을 확인하지 않는다. 별도 환경의 Wazuh 파일 수집 설정과 명령은 [12장](12_Hermes_로그_연동과_분석_큐_실습.md)을 따른다.

## 명령어 해설

`python -m ai_soc`는 패키지 진입점을 실행한다. `stats --ip`는 IP 범위를 좁히고 `pytest`의 파일 인자는 검사 범위를 제한한다. PowerShell here-string의 `@'`와 `'@`는 여러 줄 Python 코드를 문자열로 전달하며 닫는 표시는 줄 시작에 둔다.

## 결과 확인

조건 수 36, 고유 ID 36, 누락값의 보류, 재수집 중복 제거를 확인한다. 분산 계정 실패 조건은 전체 출발지 범위가 필요하다. 한 IP 통계에서 이 조건이 미충족이라고 해서 다른 IP 활동이 없다고 결론 내리지 않는다.

[실습 화면 삽입: 합성 IP 조건 표의 `criterion`, `measured_value`, `matched` 열. 현재 상태를 있는 그대로 보여 준다.]

## 오류 해결

| 증상 | 확인 |
|---|---|
| 36조건 대부분 보류 | 필요한 필드·비교 이력·평판 조회 시각 확인 |
| 실패 후 성공이 미충족 | 출발지·계정·목적지 동일성과 엄격한 시간 선후 확인 |
| 통계량이 화면과 다름 | 현재 시각·선택 이벤트 시각·샘플 마지막 시각 차이 확인 |
| 평판 0과 미조회가 같아 보임 | `status`, 수치, `matched`를 함께 확인 |

## 장 요약

36개 조건은 관측의 의미와 부족한 근거를 구조적으로 표시한다. 조건 충족과 공격 확정은 다르다. 시간·IP·계정·목적지 범위가 맞아야 여러 이벤트를 연결할 수 있다.

복습: 실패와 성공이 동일 시각이면 ‘실패 후 성공’으로 인정하지 않는 이유를 설명하자.

## 근거

- `ai_soc/models.py`, `ingestion.py`, `analytics.py`, `docs/CONDITIONS.md`
- `tests/test_ingestion.py`, `test_analytics.py`, `test_evaluation.py`
