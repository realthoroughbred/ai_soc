# 12장. Hermes와 AI Agent 통합 설계 및 검증 계획

## 학습 목표

현재 없는 연동을 명확한 입력·출력 계약으로 설계한다. 최소 이벤트 전달과 HTTP 분석 확장을 분리한다. 합성 자료로 검증 가능한 수용 기준과 단계별 시험 계획을 작성한다.

## 핵심 개념

### 12.1 두 모듈 사이에는 변환 계층이 필요하다

Hermes의 DB는 HTTP 접근 기록이고 AI Agent의 DB는 공통 보안 이벤트와 분석 이력이다. 테이블 이름이 같아도 구조가 다르다. AI Agent의 `DB_PATH`를 Hermes DB로 바꾸는 방식은 통합이 아니다. 현재 입력 소스에는 `hermes`가 없으며 수집기는 Hermes DB·통계 JSON을 읽지 않는다.

권장 1단계는 Hermes의 별도 읽기 전용 내보내기 어댑터다. 이벤트를 버전 있는 JSONL 계약으로 변환하고 AI Agent의 파일 수집 경로에 맞춘다. 아래 점선 부분은 **설계안이며 미구현**이다.

```mermaid
flowchart LR
    H[(Hermes DB)] -. 읽기 전용 어댑터 필요 .-> J[버전 있는 HTTP JSONL]
    J -. HTTP 정규화 확장 필요 .-> N[AI Agent Event]
    N --> D[(AI Agent DB)]
    D --> Q[작업 큐]
    Q --> A[분석·관제·보고서]
```

최소 이벤트가 저장되는 것과 HTTP 특징을 모델이 이해하는 것은 별도 단계다. 현재 `Event`는 HTTP 필드를 정식 열로 정의하지 않으며 `extra='ignore'`다. `raw`에 보존한 값이 자동으로 통계·도구·판단 근거에 반영되지 않는다.

### 12.2 필드 변환 계약 초안

| Hermes | 전달·정규화 설계 | 주의점 |
|---|---|---|
| `event_time` | 시간대 검증 후 `timestamp` UTC | 기존 오프셋을 잃지 않고 원문 메타데이터 보존 |
| `ip` | 정규화한 `source_ip` | 잘못된 값 격리·경고 |
| `service` | HTTP 서비스 또는 출처 메타데이터 | 서비스명을 목적지 IP로 바꾸지 않음 |
| `method`, `path`, `status` | 정식 HTTP 확장 필드·검증 스키마 | 경로 마스킹·상태 범위 검증 필요 |
| `raw_line` | 정책에 따라 마스킹된 `full_log` | 원문 자동 외부 전송 금지 정책 검토 |
| `source_file`, `line_number` | 추적 메타데이터 | 단독으로 전역 이벤트 ID가 되지 않음 |
| `source_type`, `label` | 출처·합성 여부·라벨 출처 별도 정의 | 고정 real 값을 실제 검증으로 취급하지 않음 |
| 대응 없음 | `destination_ip`, `username`, `rule_id`, `rule_level` 미확인 | 가상 값으로 36조건을 채우지 않음 |

전달용 예시는 다음과 같다. 이것은 **제안 스키마**이며 그대로 기존 `normalize_event()`에 넣는다고 모든 항목이 반영되지는 않는다.

```json
{
  "schema_version": "hermes-http/1",
  "producer_event_id": "SYNTHETIC-BOOK-HTTP-0001",
  "timestamp": "2026-10-25T18:00:00+00:00",
  "source_ip": "198.51.100.23",
  "category": "web_access",
  "synthetic": true,
  "http": {"method": "POST", "path": "/login", "status": 401},
  "provenance": {"service": "siem", "source_file": "SYNTHETIC", "line_number": 1}
}
```

현재 정규화는 원문 해시를 자체 이벤트 ID로 사용한다. 따라서 `producer_event_id`와 내부 `event_id`의 대응을 별도로 보존해야 한다. 어댑터가 내보낼 때마다 생성 시각을 원문에 추가하면 내용 해시가 달라져 중복 제거가 깨질 수 있다. 변하지 않는 관측과 전송 메타데이터를 분리한다.

### 12.3 통계 전달과 이벤트 전달을 구분한다

Hermes 통계 JSON에는 요약값만 있다. 이것으로 개별 이벤트의 순서·목적지·계정을 복원할 수 없다. 이벤트 전달을 기본으로 하고 40개 지표는 출처·기준 시각·계산 버전과 함께 별도 참고로 붙이는 방식을 검토한다.

두 통계의 비교 계약에는 적어도 다음 항목이 필요하다. Hermes는 저장 전체 기간, 0~100 비율, 00~05시 야간, 고정 5분 버킷을 사용한다. AI Agent는 최근 6개월과 별도 시간창, 0~1 비율, 18~08시 야간, 이동 5분 창을 사용한다. 정의가 다른 값을 같다고 주장하지 않는다.

## 실습 환경

이 장은 구현 전 설계 실습이다. Windows·Ubuntu 원본과 실제 DB를 연결하지 않는다. 4~7장의 합성 예제와 소스만 사용한다. 실행 가능한 브리지·CLI·설정 항목은 아직 없으므로 가상의 `hermes-import` 명령을 제시하지 않는다.

## 단계별 실습

### 실습 1. 현재 계약을 소스에서 확인한다

Ubuntu에서 원본 실행 없이 코드 문자열을 찾는다.

```bash
cd "$HOME/ai-soc-lab/hermes"
rg -n 'CREATE TABLE|UNIQUE|source_type|INSERT OR IGNORE' collect.py stats.py
```

Windows PowerShell에서 현재 입력 모드와 공통 모델을 찾는다.

```powershell
Set-Location D:\ai_soc_lab
Select-String -Path .\ai_soc\config.py -Pattern 'data_source:'
Select-String -Path .\ai_soc\models.py -Pattern 'class Event','source_ip:','rule_level:','outcome:'
```

`rg`가 없으면 VS Code 텍스트 검색으로 같은 문자열을 찾는다. 소스만 읽고 실제 DB로 호환성 실패를 재현하지 않는다.

### 실습 2. 변환 결정을 기록한다

학습 노트에 다음 질문의 답을 적는다.

1. 하나의 IP가 프록시 뒤 여러 사용자를 대표할 때 출발지 식별을 어떻게 설명할 것인가?
2. 원문 경로에 토큰이 있으면 어느 단계에서 마스킹하고 원문 보존 권한은 누가 갖는가?
3. 로그 회전·재전송에도 유지할 식별자는 무엇인가?
4. 시간대 없는 시각과 잘못된 IP는 거부할 것인가, 경고와 함께 보존할 것인가?
5. 원본 HTTP 401이 인증 실패라는 추가 근거가 없으면 어떤 값을 남길 것인가?

기본 답은 누락·불확실성을 보존하는 것이다. 목적지나 계정을 다른 이벤트에서 임의로 가져오지 않는다. HTTP 상태를 Wazuh 룰 레벨로 대응시키지 않는다.

### 실습 3. 제안 JSON만 검증한다

아래 순수 Python 코드는 제안 스키마의 일부 불변식을 확인한다. DB·로그·모델에 접근하지 않으며 브리지를 구현한 코드가 아니다. Windows에서 복사본의 가상환경을 사용한다.

```powershell
@'
from datetime import datetime, timezone
from ipaddress import ip_address
payload = {
    "schema_version": "hermes-http/1",
    "timestamp": "2026-10-25T18:00:00+00:00",
    "source_ip": "198.51.100.23",
    "synthetic": True,
    "http": {"method": "POST", "path": "/login", "status": 401},
}
stamp = datetime.fromisoformat(payload["timestamp"])
assert stamp.tzinfo is not None
assert stamp.astimezone(timezone.utc).hour == 18
assert str(ip_address(payload["source_ip"])) == payload["source_ip"]
assert 100 <= payload["http"]["status"] <= 599
assert payload["synthetic"] is True
print("제안 스키마의 합성 예시 확인. 실제 연동은 미구현.")
'@ | .\.venv\Scripts\python.exe -
```

### 실습 4. 수용 시험 표를 작성한다

| 시험 | 입력·조작 | 수용 기준 | 현재 상태 |
|---|---|---|---|
| 신규 전달 | 합성 HTTP 12행 | 전달·저장·거부 합계 설명 가능 | 미구현 |
| 동일 재전송 | 같은 12행 재전송 | 신규 0, 기존 ID 유지 | 미구현 |
| 로그 회전 | 이름·행 위치 변경 | 정책에 맞는 동일성 유지 | 미구현 |
| 잘못된 시각 | 시간대 누락·비정상 값 | 거부/보류 정책 준수, 임의 시각 생성 없음 | 미구현 |
| 필드 누락 | 계정·목적지·룰 없음 | 미확인 유지, 관련 조건 보류 | 미구현 |
| HTTP 상태 | 200·401·403·404 | 인증·공격 확정으로 자동 변환하지 않음 | 미구현 |
| 부분 실패 | 일부 잘못된 행 | 정상 자료 보존, 실패 건수·재처리 범위 기록 | 미구현 |
| 중단 복구 | 전달 중 종료 | 재개 후 유실·중복을 추적 가능 | 미구현 |
| 큐 연결 | 신규 이벤트 등록 | 이벤트당 작업 하나, 모드 고정 | 기존 큐 구현, 브리지 시험 필요 |
| 근거 검증 | 모델이 없는 필드 인용 | 허위 근거 거부·보류 | 기존 모델 검증, HTTP 확장 필요 |
| 화면·보고서 | HTTP 이벤트 선택 | 출처·합성·원본 ID 대응·한계 표시 | 확장 필요 |
| 성능 | 단계별 입력 규모 증가 | 처리량·메모리·지연·한도 측정 | 미검증 |

### 실습 5. 구현 순서를 정한다

첫 단계는 합성 파일 계약·식별자·변환 테스트다. 두 번째는 읽기 전용 어댑터와 증분 체크포인트다. 세 번째는 HTTP 모델·통계·도구·근거 검증 확장이다. 네 번째는 큐·화면·보고서 종단 시험이다. 마지막으로 승인된 마스킹 자료와 실서버에서 운영 조건을 확인한다.

각 단계는 입력 고정→기대값 선언→실행→원래 결과 보존→실패 원인 기록 순서로 진행한다. 결과가 기대와 다르다고 모델 출력이나 기대 라벨을 조용히 바꾸지 않는다.

## 명령어 해설

`rg`와 `Select-String`은 소스 문자열을 찾는다. 두 명령 모두 프로그램을 import하거나 DB를 초기화하지 않는다. 제안 JSON 검증 코드는 Python 객체의 필드·시간대·범위만 확인한다. 네트워크 연결이나 데이터 전달을 시험하는 명령은 아니다.

## 결과 확인

이 장의 완료 산출물은 변환 표, 누락값 정책, 식별 정책, 수용 시험 계획이다. 실제 연동 완료 판정은 위 표의 시험을 구현·실행한 뒤 내릴 수 있다. 현재는 ‘통합 설계 및 검증 계획 작성’으로 표현한다.

[실습 화면 삽입] 합성 계약 검증 결과. [검증 필요] 브리지 구현 후에만 넣을 이벤트 전달·중복·종단 화면. 아직 없는 화면을 합성하여 성공 사례로 쓰지 않는다.

## 오류 해결

| 오해·문제 | 해결 방향 |
|---|---|
| DB 경로만 바꾸면 된다고 판단 | 두 `events` 스키마와 생성 시 부작용 비교 |
| `raw`에 넣었으니 모델이 안다고 판단 | 통계·도구·프롬프트·검증 근거 전달 경로 확인 |
| 40개 요약값으로 36조건 모두 계산 | 필요한 원이벤트·계정·목적지·룰·평판의 부재 확인 |
| 재전송마다 신규 발생 | 동적 메타데이터와 해시 입력 분리 |
| 테스트 통과를 운영 완성으로 표현 | 모의·합성·마스킹·실서버 검증 수준 구분 |

## 장 요약

연동은 파일 하나를 넘기는 작업보다 넓다. 필드의 의미·식별·시각·실패·자료 출처까지 계약해야 한다. 현재 두 프로젝트의 강점을 유지하면서 HTTP 분석을 확장하려면 최소 전달과 분석 고도화를 단계적으로 검증해야 한다.

## 근거

- Hermes `collect.py`, `stats.py`
- AI Agent `config.py`, `models.py`, `ingestion.py`, `storage.py`, `service.py`, `analytics.py`, `agent.py`
- 제안 JSON·브리지·시험표는 이 책의 설계안이며 기존 구현으로 제시하지 않음
