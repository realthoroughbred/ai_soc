# 아키텍처

## 멀티 에이전트 확장 (2026-10-18)

```mermaid
flowchart TD
    C[별도 워커의 주기 수집 스레드] --> S[(기존 SQLite 이벤트)]
    S --> Q[(영구 작업 큐: 이벤트당 1개)]
    Q --> O[SOC Orchestrator]
    O --> L[Python 로그 조사]
    L --> A[Python 36조건 통계]
    A --> T[Ollama 위협 분석 / Tool Calling]
    T --> F{검토 필요?}
    F -->|공격·오탐·불확실| V[Ollama 독립 오탐 검토]
    F -->|불필요·통신 오류| R[Python 기본 보고서]
    V --> R
    R --> P[Python 정책 검토 / 승인 대기]
    P --> B[JSON·Markdown 전체 감사 보고서]
    O --> H[(시도·단계·도구·인계 이력)]
    H --> U[Streamlit 관제: 조회 및 명시적 큐·검토 조작]
    Q --> U
```

`orchestrator.py`는 단계 순서와 입력·출력 전달을 관리하고 `specialists.py`가 기존 통계·Agent 엔진을 재사용합니다. 외부 서버 없는 데모에서는 두 추론 단계도 명시적인 Python 규칙 검토를 실행합니다. 검토를 생략할 때에는 skipped와 사유를 저장하며 LLM 실행으로 집계하지 않습니다. 각 단계의 모델과 실제 도구 dispatch는 별도로 기록합니다.

`task_store.py`는 기존 DB에 `task_jobs`, `task_attempts`, `task_runs`, `task_handoffs`, `task_state`를 추가합니다. 기존 이벤트·분석·보고서 테이블을 초기화하지 않습니다. 트랜잭션으로 단일 claim과 소유자·lease 검증을 수행하고, 만료된 실행을 제한된 재시도로 회수합니다. 수동 재시도는 budget 내 attempt를 초기화하고 total_attempt를 계속 증가시킵니다. 입력·출력 JSON에는 최대 2 MB 제한이 있습니다.

`worker.py`는 Streamlit과 별도 프로세스입니다. 수집 스레드는 별도 Repository 연결을 사용하므로 LLM 추론 중에도 수집할 수 있습니다. Indexer 부분 수집은 확보한 이벤트를 큐에 등록하되 체크포인트는 갱신하지 않습니다. 종료 요청은 다음 scroll 전 확인하고 소유한 cursor만 해제합니다. 실행 중 HTTP 요청은 설정된 timeout까지 걸릴 수 있고, 강제 종료된 분석은 lease 만료 후 복구합니다. UI 갱신은 분석이나 외부 요청을 시작하지 않습니다.

DB별 워커 gate와 프로젝트 공통 `var/llm_gate.db`를 분리합니다. `llm_gate.py`는 SQLite 소유권과 heartbeat로 여러 Python 프로세스의 생성 요청을 한 개로 직렬화합니다. 연결 실패·timeout·gate 오류는 안전한 코드로 기록합니다. 다른 프로젝트나 외부 Ollama 클라이언트의 요청은 이 gate가 제어하지 않습니다.

`policy_review.py`와 `policy_store.py`는 관측 범위가 일치하는 반복 규칙만 검토안으로 저장합니다. 승인/반려는 원자적이며 원래 awaiting_approval 실행 이력을 유지합니다. 외부 배포 경로는 없습니다. `multi_reports.py`는 실제 DB 기록을 읽어 각 파일을 원자적으로 교체하며 두 파일과 DB 전체를 하나의 트랜잭션으로 취급하지 않습니다. `report_exports.py`의 별도 내보내기 상태로 파일 오류를 표시·복구합니다.

SQLite와 통계 집계는 로컬 실습 규모를 대상으로 합니다. 화면은 최근 200건 중심이고 전체 감사 보고서는 선택 작업의 모든 시도를 포함합니다. 운영 규모에서 보존 정책·배치 집계·인증·성능 검증이 추가로 필요합니다.

## 기존 단일 분석 경로

```mermaid
flowchart LR
    S[SYNTHETIC JSONL] --> N[파싱 / 정규화 / 중복 제거]
    W[Wazuh alerts.json 또는 Indexer] --> N
    N --> DB[(SQLite)]
    DB --> ST[IP 통계 / 조건별 근거]
    ST --> D[오프라인 데모 규칙]
    ST --> O[Ollama JSON 분석 / Agent]
    D --> V[검증된 분석 기록]
    O --> V
    V --> R[JSON / Markdown 보고서]
    V --> UI[Streamlit]
    ST --> UI
```

`models.py`는 검증된 공통 모델, `ingestion.py`는 다양한 중첩 Wazuh 구조 처리, `storage.py`는 SQLite 영속화, `analytics.py`는 실제 관측 집계와 조건 레지스트리입니다. `service.py`는 CLI와 Streamlit이 공유하는 흐름을 구성합니다. 서버가 없을 때에는 동일한 수집·저장·통계·보고서 경로를 사용하고 분석기만 `demo_rules`로 선택합니다.

UTC로 저장하고 주야간 통계에 설정한 시간대를 적용합니다. 데이터 부족은 null/unknown 상태로 보존합니다. 동일 원본을 정규 JSON 해시로 식별하고 재수집을 허용합니다. 샘플은 TEST 표식과 전용 저장소로 구분합니다.

AI 프롬프트는 `prompts/analysis_system.txt`입니다. 로그는 명령이 아닌 비신뢰 관측값이며, 출력 스키마와 근거 목록을 검증합니다. 이벤트 ID/IP/모드/분석 시각은 애플리케이션이 지정합니다. 분석 실패를 정상 판정이나 숨겨진 데모 결과로 바꾸지 않습니다.

외부 서버 설정을 수정하거나 IP를 차단하는 기능은 없습니다. Wazuh 룰 제안은 사람이 검토할 초안이며 자동 배포하지 않습니다.

## 확장 계층

`indexer.py`는 읽기 전용 검색 snapshot과 scroll cursor를 사용하며, 커서 해제 외의 원격 변경 요청을 하지 않습니다. `polling.py`는 완전 수집에만 체크포인트를 갱신하고 겹치는 기간을 재수집합니다. 부분 성공을 전체 성공으로 표시하지 않습니다.

`reputation.py`는 선택적 AbuseIPDB 조회입니다. 키 없음·비공인 IP·오류·성공을 구분하고, unknown을 0점으로 바꾸지 않습니다. 현재 평판과 과거 로그를 시간상 다른 근거로 표시합니다.

`agent.py`는 엄격한 인자 스키마와 7개 도구의 허용 목록을 제공합니다. 모델에는 임의 Python 실행, 셸, URL/경로 선택, 승인 또는 배포 도구가 없습니다. 선택한 IP와 시각 범위를 애플리케이션이 고정하며, 도구 결과의 실제 사실만 최종 근거로 인용하도록 검증합니다. 호출 흔적과 확장 통계는 최종 분석에 함께 보존됩니다.

`alerts.py`는 경보·제안·검토 이력을 SQLite에 저장하고 중복 경보와 중복 승인을 방지합니다. `rules.py`는 입력 근거와 디코더 필드가 확인될 때만 순수 함수로 XML 초안을 생성합니다. 승인 상태는 로컬 데이터이며 실제 적용 작업이나 관리자 인증과 분리되어 있습니다. 36개 분석 조건은 Python 코드의 계산 정의로 확장할 수 있습니다.

## 공식 API 참고

- [Ollama Chat](https://docs.ollama.com/api/chat), [Tags](https://docs.ollama.com/api/tags), [Structured outputs](https://docs.ollama.com/capabilities/structured-outputs)
- [Wazuh Indexer API](https://documentation.wazuh.com/current/user-manual/indexer-api/reference.html)
- [Wazuh alerts 검색 예시](https://documentation.wazuh.com/current/user-manual/indexer-api/use-case.html)
- [AbuseIPDB API v2](https://docs.abuseipdb.com/)
- [Streamlit AppTest](https://docs.streamlit.io/develop/api-reference/app-testing/st.testing.v1.apptest)
- [Wazuh 룰 XML 구문](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html), [사용자 정의 룰](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)

구현 시 API 계약을 확인한 자료이며, 실제 실습 서버의 버전/호환성을 확인한 기록은 아닙니다.
