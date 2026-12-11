# AI SOC Analyst

> 공유 범위: 소스·테스트·문서와 합성 샘플만 포함합니다. `.env`, 실행 DB·로그·보고서, 실제 수집 데이터는 Git에서 제외됩니다. 새 환경에서는 `.env.example`을 참고해 개인 `.env`를 설정하세요. `var/`의 검증 기록은 로컬 산출물로 저장소에 포함되지 않습니다.
>
> 검증 범위: 자동 테스트와 데모 결과는 실제 LLM 탐지 정확도를 뜻하지 않습니다. 2026-10-18 별도 실행에서 Ollama 연결 및 모델 응답을 확인했으나, 근거 부족으로 보류되는 결과와 도구를 호출하지 않는 결과가 있어 실제 탐지 품질 평가는 남아 있습니다. Wazuh 실제 alerts.json 파일 수집과 Ollama 수동 분석은 확인했습니다. Indexer 직접 연결은 별도 검증이 필요합니다. 관리자 인증이 없는 로컬 팀 프로젝트이므로 대시보드는 기본값인 `127.0.0.1`에서 사용하세요.

Wazuh 로그를 정규화해 SQLite에 저장하고, IP 통계와 Ollama를 이용해 정상·오탐·공격·분석 보류를 판단하는 대학 팀 프로젝트입니다. **기본 설정은 외부 서버 없이 실행되는 SYNTHETIC 데모**입니다. Python 3.11 이상을 사용합니다.

기존 기능에 **7개 역할의 멀티 에이전트 자동 처리와 관제 화면**을 추가했습니다. 기존 348개 테스트를 유지했고, 확장 P0 단계에서 전체 443개 테스트를 통과한 후 P1을 구현했습니다. 최종 **503개 테스트 통과**(2026-10-18) 및 실제 실행 결과는 [검증 상태](docs/STATUS.md)에 기록했습니다. 사용자가 확인한 qwen3:8b 단일 Agent 연결은 유지하며, 이번 확장 검증은 외부 서버에 접속하지 않고 샘플·모의 HTTP로 수행했습니다.


## Hermes 통합 현황

기존 AI Agent에 Apache 로그 수집과 신규 이벤트 분석 큐 연결을 추가했습니다.

| 항목 | 현재 상태 |
|---|---|
| Wazuh 실제 경보 | alerts.json 파일 수집 및 Ollama 수동 분석 확인 |
| Hermes 수집 | Apache 접근 로그를 SQLite에 저장, 동일 기록 중복 방지 |
| 기존 데이터 통합 | 최초 반영 시 Apache 3,273건과 Wazuh 9건, 총 3,282건 확인 |
| IP별 조회 | 가져온 Apache 로그와 Agent 자체 통계의 대시보드 표시 확인 |
| 자동 동기화 | 기존 서버에서 1분 주기 실행 확인 |
| 자동 분석 연결 | 신규 Hermes 이벤트를 agent 모드 큐에 등록하고 워커가 처리하도록 구현 |
| Hermes 통계 | stats.py에서 IP별 40개 지표 생성 |
| 통계 직접 연동 | Hermes의 40개 지표 JSON을 Agent에 직접 전달하는 기능은 미구현 |

위 건수는 최초 통합 시점의 기록이며 현재 DB 건수를 뜻하지 않습니다.
동기화는 신규 이벤트만 큐에 등록하며 기존 로그 전체를 자동 분석하지 않습니다.
대시보드의 기존 로그 수집 기능과 Hermes 동기화는 별도 경로입니다.

### 실행 안내
[Hermes 통합 실행 방법](docs/HERMES_INTEGRATION.md)을 참고하세요.
Hermes 원본 수집·통계 코드는 `hermes/`에 포함되어 있습니다.
기존 서버는 수집 5분, 동기화 1분 주기로 설정했습니다.
새 환경에서는 연결 설정과 예약 작업을 별도로 구성해야 합니다.
저장소를 복제하는 것만으로 자동 실행이 시작되지는 않습니다.

### 검증과 남은 작업
- 기존 503개 테스트 통과는 2026-10-18 버전의 기록입니다.
- 이번 통합 변경은 Python 문법 검사와 Git 공백 검사를 통과했습니다.
- 이번 변경에 대한 전체 회귀 테스트는 아직 다시 실행하지 않았습니다.
- 이벤트 저장과 큐 등록 사이 실패 시 누락 작업 복구를 보완해야 합니다.
- 로그 회전, 대량 로그 처리, 장시간 자동 실행 안정성 검증이 남아 있습니다.
- 실제 LLM 탐지 정확도 평가는 기능 연결 확인과 별도로 진행해야 합니다.
- 실습서 원고는 아직 이 브랜치에 포함하지 않았습니다.

## 멀티 에이전트 빠른 실행

외부 연결 없이 워커와 대시보드를 함께 시작하려면 프로젝트 PowerShell에서 실행합니다. 기존 `.env`, 샘플 파일, DB는 보존하고 `var/multi_demo/`에 별도 이력을 쌓습니다.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\start_multi_demo.ps1
```

브라우저에서 <http://127.0.0.1:8502>를 열고 **AI 에이전트 관제**를 선택하세요. `5초마다 관제 이력 새로고침`을 켜면 실제 처리 기록을 갱신합니다. Python 실행과 LLM 실행, 분석 완료와 실제 도구 호출 횟수를 따로 표시합니다. 이 명령의 실행 정책 옵션은 해당 PowerShell 프로세스에만 적용됩니다. 종료 시 스크립트가 시작한 워커만 중지합니다.

화면 없이 모든 샘플을 처리하는 명령은 아래와 같습니다. 재실행해도 처리한 이벤트는 새 작업으로 만들지 않습니다. 이미 시연을 실행했다면 완료·보류·승인 대기 이력이 바로 보입니다. 실패/보류 작업은 관제 화면에서 명시적으로 재시도할 수 있습니다.

```powershell
.\.venv\Scripts\python.exe -m ai_soc multi-demo
```

기존 `.env`의 연결과 DB를 사용하는 경우 두 터미널에서 각각 실행하세요. 두 프로세스의 `DB_PATH`와 `DATA_SOURCE`가 같아야 합니다.

```powershell
# 터미널 1: 기존 Ollama를 사용하는 실제 모델 워커
.\.venv\Scripts\python.exe -m ai_soc worker --mode agent
# 터미널 2: 관제 화면
.\.venv\Scripts\python.exe -m streamlit run app.py
```

화면만 실행하면 워커는 시작되지 않습니다. 워커는 수집을 별도 스레드에서 `POLL_SECONDS` 주기로 실행하고, SQLite 작업 큐를 처리합니다. 기본 주기는 30초이며 한 번의 수집이 주기보다 길면 다음 수집을 겹쳐 실행하지 않습니다. `worker --once`는 한 번 수집하고 작업 최대 1개를 실행합니다. Ctrl+C로 중지합니다.

### 기존 분석 방식과의 관계

| 설정·명령 | 동작 |
|---|---|
| 기존 수동 `ANALYSIS_MODE=demo_rules/ollama/agent` | 기존 단일 분석 기능 유지 |
| 자동 등록 + `ANALYSIS_MODE=demo_rules` | Python 데모 멀티 에이전트 작업 등록 |
| 자동 등록 + `ANALYSIS_MODE=ollama` 또는 `agent` | Tool Calling 위협 분석 + 독립 모델 검토 작업 등록 |
| `worker --mode demo_rules` | 새 작업은 데모로 등록, 기존 데모 작업만 처리. Indexer 소스는 거부 |
| `worker --mode agent` | 새 작업은 Agent로 등록, 기존 Agent 작업만 처리 |
| `worker` | 기존 작업에 저장된 방식을 사용, 신규 작업은 설정에 따라 등록 |
| `MULTI_AGENT_ENABLED=false` | 자동 큐 등록·워커 실행 비활성화, 기존 수동 분석·이력 조회 유지 |

작업은 **이벤트 ID당 하나**입니다. 이미 등록한 작업의 모드·모델을 새로고침이나 중복 등록으로 바꾸지 않습니다. 기본 모델은 `qwen3:8b`이고 기존 `OLLAMA_MODEL` 값이 우선합니다. 선택적인 `THREAT_ANALYSIS_MODEL`, `FALSE_POSITIVE_REVIEW_MODEL`로 역할별 모델을 지정할 수 있습니다. 기존 `REQUEST_TIMEOUT`을 사용하고 `MAX_CONCURRENT_LLM_REQUESTS=1`만 허용합니다. 수동 분석과 워커의 Ollama 생성 요청은 같은 프로젝트의 SQLite gate로 직렬화합니다.

로그 조사·36조건 통계·보고서·정책 검토는 Python으로 실행합니다. 위협 분석은 기존 Agent 도구를 사용하며, 공격/오탐/보류 판단이나 confidence 0.7 미만일 때 오탐 검토를 실행합니다. 위협 분석의 통신 오류 후에는 검토를 실행하지 않습니다. `synthetic=true`만으로 정상이나 오탐을 확정하지 않으며, 실제 운영 오탐에는 현재 스키마로 확인할 수 없는 업무 승인 근거가 필요해 보류될 수 있습니다.

타임아웃·접속 실패·일시 서버 오류는 기본 최대 3회, 1·2초 간격으로 재시도합니다. 강제 종료된 실행은 lease 만료 후 회수하고 실패 시도도 보존합니다. 수동 재시도는 재시도 예산을 새로 부여하며 과거 이력은 유지합니다.

### 정책 검토와 감사 보고서

반복 규칙이 관측되면 정책 검토 단계가 근거·개선안·추정 영향을 저장하고 `awaiting_approval`로 남깁니다. 관제 화면의 선택 작업에서 승인/반려를 기록할 수 있습니다. 전체 제안 검토가 끝나면 작업은 completed가 되며, 당시 실행의 승인 대기 기록은 보존됩니다. 검토자 이름은 자기 기입 기록으로, 관리자 인증 시스템은 아닙니다. 승인해도 `applied=false`이고 원격 설정 변경은 실행하지 않습니다. 기존 단일 분석의 XML 제안은 기존 **경보 및 룰 검토** 화면에서 계속 관리합니다.

기존 보고서에 더해 `multi_<analysis_id>.json/.md`가 모든 시도의 입력·출력·도구·인계·36조건·정책 검토를 담습니다. 보고서는 생성 시점의 스냅샷입니다. 이후 승인 이력까지 반영하려면 아래 명령으로 다시 생성하세요. 파일 생성 실패는 분석 재실행과 분리해 기록하고 워커 재시작 시 최대 3회까지 복구합니다.

```powershell
.\.venv\Scripts\python.exe -m ai_soc tasks
.\.venv\Scripts\python.exe -m ai_soc retry <job_id>
.\.venv\Scripts\python.exe -m ai_soc export-report <job_id>
```

명령은 현재 설정된 DB에 적용됩니다. 격리 시연 DB를 조회할 때에는 `DB_PATH=var/multi_demo/soc.db`, `REPORT_DIR=var/multi_demo/reports`, `DATA_SOURCE=sample`을 같은 터미널에 설정하세요. 상세 시연은 [DEMO.md](DEMO.md)를 참고하세요.

## Windows / VS Code 실행

프로젝트 폴더의 PowerShell 터미널에서 실행하세요. 가상환경 활성화가 필요 없어 PowerShell 실행 정책을 변경할 필요가 없습니다.

```powershell
cd D:\ai_soc
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m ai_soc demo
.\.venv\Scripts\python.exe -m streamlit run app.py
```

이번 작업에서 `.venv`와 의존성을 설치했다면 마지막 두 명령만 실행하면 됩니다. 브라우저에서 <http://127.0.0.1:8501>을 엽니다. `.env` 없이도 실행됩니다. 샘플은 최초 생성 후 보존하며, 데모 통계 기준은 샘플 마지막 이벤트 시각입니다. 실시간 통계 기준은 현재 시각입니다.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ai_soc --help
.\.venv\Scripts\python.exe -m ai_soc stats --ip 198.51.100.23
.\.venv\Scripts\python.exe -m ai_soc evaluate --mode demo_rules
.\.venv\Scripts\python.exe -m ai_soc watch --iterations 1
```

CLI의 Windows 한글이 깨지면 `$env:PYTHONIOENCODING='utf-8'`을 설정하세요. JSON/Markdown 파일은 항상 UTF-8입니다. `requirements.txt`는 호환 범위이고 `requirements-lock.txt`는 이번 Windows 검증 환경의 고정 버전입니다.

## 화면 사용

1. **대시보드**: 총 이벤트, Wazuh 높은 레벨, 최신 분석 분류, 시간 그래프, 최근 로그.
2. **AI 로그 분석**: 로그 선택 → 분석 방식 선택 → 분석 실행. DB와 JSON/Markdown 보고서 자동 저장.
3. **IP 분석**: IP별 통계, 조건별 측정값·필요 필드·충족 여부·위험도 근거.
4. **보고서**: 분석 이력 확인 및 파일 다운로드.
5. **설정 및 연결 상태**: Ollama 연결과 설치된 모델 목록 확인.
6. **경보 및 룰 검토**: 위험 경보 확인 처리, 룰 XML 초안 다운로드, 승인·반려 기록.
7. **AI 에이전트 관제**: 워커 heartbeat, 작업 상태, 역할별 실제 실행·도구·인계, 재시도, 정책 검토, 감사 보고서.

`demo_rules`는 설명 가능한 규칙 기반 데모이며 LLM 추론을 흉내 낸 결과로 표시하지 않습니다. `ollama`는 실제 서버에 요청하며 연결 실패/잘못된 응답은 **분석 보류**로 저장합니다. 탐지 규칙 이름만으로 침해 성공을 확정하지 않습니다. confidence는 교정된 확률이 아닙니다.

`evaluate --mode ollama --model <설치된모델>`은 샘플 기대값과 실제 모델 반환값을 비교하고 원래 응답과 혼동 행렬을 보존합니다. `var/reports/sample/evaluation_ollama.json`에 저장되며, 연결 오류도 통과 사례로 계산하지 않습니다. `watch`는 `POLL_SECONDS` 간격으로 수집하며 Ctrl+C로 종료합니다. 파일 모드는 매번 읽고 중복 제거하므로 대형 파일에는 Indexer 방식이 적합합니다.

`ANALYSIS_MODE=agent` 또는 분석 화면의 Agent 모드는 모델이 최근 경보·IP 이력·통계·평판·관측된 규칙 정보·보고서 초안·탐지 룰 초안 도구를 선택하도록 합니다. 조회는 선택 IP와 해당 이벤트 시각으로 제한됩니다. 최대 4회 도구 선택 라운드/12회 호출이며 결과 크기에도 상한이 있습니다. 도구 호출과 결과는 SQLite/JSON 보고서에 저장됩니다. 보고서 도구는 메모리의 근거 초안을 만들고, 최종 검증된 판단의 파일은 서비스가 저장합니다. 과거 조회는 최대 10,000건이며 초과 시 `agent_history_truncated`를 표시합니다.

`/api/show`에서 Tool Calling 지원을 확인하지 못한 모델은 일반 Ollama 분석으로 전환하고 `agent_unsupported_fallback` 상태를 표시합니다. 연결 오류는 도구 미지원으로 숨기지 않고 보류합니다. 기대값 평가에서는 요청한 Agent 모드를 온전히 완료하지 않은 fallback도 통과시키지 않습니다. 실제 모델의 도구 사용 품질은 서버 연결 후 검증해야 합니다.

## 실제 환경 연결

```powershell
Copy-Item .env.example .env
```

기존 `.env`가 있으면 복사 대신 해당 파일을 수정하세요. `.env`는 Git 제외 대상입니다.

Ollama는 `OLLAMA_BASE_URL`과 `OLLAMA_MODEL`, `ANALYSIS_MODE=ollama`를 설정합니다. 대시보드에서 연결 확인 후 모델을 선택하거나 아래 명령을 실행합니다.

```powershell
.\.venv\Scripts\python.exe -m ai_soc models
```

Wazuh 파일은 `DATA_SOURCE=file`, `ALERTS_PATH=D:/logs/alerts.json`으로 설정합니다. 원본을 변경하지 않고 JSON Lines를 읽습니다. 같은 로그를 다시 수집해도 중복 저장하지 않습니다.

Indexer는 `DATA_SOURCE=indexer`, `WAZUH_URL=https://<서버>:9200`, `WAZUH_USERNAME`, `WAZUH_PASSWORD`, 필요 시 `WAZUH_CA_BUNDLE`을 설정합니다. Wazuh Manager API(보통 55000)와 다른 주소입니다. 인덱스 검색/scroll/해당 scroll 해제 권한이 필요하고, 연결 상태 확인에는 cluster health 권한도 필요합니다. health 권한이 없어도 검색 권한은 별도로 확인하세요. TLS 검증이 기본이며 실습 인증서의 CA 파일 사용을 권장합니다.

Indexer 최초 수집은 최근 6개월, 이후에는 마지막 완료 시각보다 5분 앞에서 다시 수집해 중복 제거합니다. 완전 수집 성공에만 체크포인트를 갱신합니다. 5분보다 늦게 도착한 로그는 `ingest --full`로 재조회하세요. 기본 500건 × 200페이지 한도에 도달하면 `truncated`로 표시하며 체크포인트를 이동하지 않습니다. 데이터량에 맞게 `WAZUH_MAX_PAGES`/`WAZUH_PAGE_SIZE`를 설정해야 합니다. 시간 범위 검색에는 시각 필드가 없는 원격 문서가 포함되지 않습니다. 파일 수집에서는 이러한 문서를 누락 상태로 보존합니다.

```powershell
.\.venv\Scripts\python.exe -m ai_soc ingest
.\.venv\Scripts\python.exe -m ai_soc ingest --full
.\.venv\Scripts\python.exe -m ai_soc watch --interval 30
```

샘플 기본 DB는 `var/soc_sample.db`, 실제 데이터는 `var/soc_live.db`입니다. `DB_PATH`를 직접 지정할 때에도 분리해야 합니다. 샘플 이벤트와 실제 이벤트가 섞인 DB는 거부합니다. 보고서는 각각 `var/reports/sample`, `var/reports/live`에 저장됩니다.

필요한 연결정보: Wazuh Indexer URL/읽기 전용 계정/인덱스 패턴/CA 인증서 또는 alerts.json 경로, Ollama URL/설치 모델명, 선택적 AbuseIPDB 키. VMware VM은 앱이 직접 제어하지 않으므로 VM과 Windows 간 네트워크 접근만 준비하면 됩니다. 관리자 비밀번호를 코드나 채팅에 넣지 말고 `.env`에 설정하세요.

IP 평판은 선택 사항입니다. `ABUSEIPDB_API_KEY` 설정 후 IP 화면의 조회 버튼 또는 `python -m ai_soc reputation <IP>`를 사용합니다. 키가 없으면 `disabled`, 키가 있어도 비공인 IP는 `not_applicable`이며 외부 요청을 하지 않습니다. 공인 IP 조회 시 해당 IP만 AbuseIPDB에 전송합니다. 점수 미확인은 `null`이며 0점으로 대체하지 않습니다. 현재 조회된 평판은 과거 이벤트 당시의 평판을 의미하지 않습니다. 성공 결과 캐시는 클라이언트 수명 내 5분이며 UI의 새 요청은 새 클라이언트를 사용합니다.

## 분석 조건과 경보·룰 검토

분석 조건은 [36개 조건 목록](docs/CONDITIONS.md)에 설명되어 있고 `ai_soc/analytics.py`에서 관리합니다. 이름·필요 필드·기준·실측값·충족 여부·위험도 근거를 함께 반환합니다. 데이터가 부족하면 `matched=null`이며 공격 부재를 의미하지 않습니다. 현재 조회한 평판이 선택 이벤트 시각보다 나중이면 평판을 과거에 소급 적용하지 않습니다.

수집한 Wazuh level 10 이상 이벤트와, 충분한 confidence를 가진 완료된 공격 분석은 로컬 경보 이력으로 저장합니다. 같은 이벤트와 경보 종류는 중복 생성하지 않으며, 확인 처리해도 기록은 유지됩니다. 경보는 화면과 DB에 저장하며 이메일/외부 메신저로 발송하지 않습니다.

반복 인증 실패가 공격으로 분석되고 부모 규칙·통계 범위·정적 srcip 매핑이 확인되면 검토용 Wazuh XML 초안을 자동 저장합니다. 근거가 부족한 다른 이벤트에는 임의 XML을 만들지 않습니다. 빈도·기간은 제안값이며, XML 구조 검사만 수행합니다. 실제 서버의 디코더·기존 룰·ID 충돌과 Wazuh logtest 검증은 별도입니다. 여러 제안을 함께 적용할 때에도 ID 충돌을 확인해야 합니다.

경보 화면에서 검토자 이름·메모와 승인/반려를 기록하고 XML을 내려받을 수 있습니다. 이는 **로컬 검토 기록이며 인증된 관리자 계정 시스템은 아닙니다**. 승인 상태가 되어도 `applied=false`를 유지하며 실제 Wazuh 변경/IP 차단 기능은 제공하지 않습니다. 별도 적용은 실습 환경의 관리자가 수행해야 합니다.

```powershell
.\.venv\Scripts\python.exe -m ai_soc alerts
.\.venv\Scripts\python.exe -m ai_soc proposals
```

## 분석의 범위

- 실제 확보한 로그만 집계하며, 최대 6개월을 조회합니다. 관측 기간은 연속 수집을 보증하지 않습니다.
- 누락 시각은 현재 시각으로 바꾸지 않습니다. 시간 통계에서 제외하고 누락 수를 표시합니다.
- 선택 이벤트 이후의 관측치를 해당 이벤트 판단에 사용하지 않습니다.
- 데모 오탐은 합성 모니터링 IP `192.0.2.50`에만 허용됩니다. 실제 운영 allowlist는 별도 검토가 필요합니다.
- Ollama는 알려진 필드/통계 사실만 근거로 인용하도록 검증합니다. 언어모델의 자유 서술 전체를 기계적으로 사실 보증할 수는 없으므로 운영 판단은 사람이 확인해야 합니다.
- 6개월 대규모 데이터 성능 부하는 아직 측정하지 않았습니다. 현재 통계 엔진은 조회된 이벤트를 메모리에서 집계합니다.
- 로컬 시연 도구로, 기본 바인딩은 `127.0.0.1`입니다. 다중 사용자 인증/운영 배포는 범위 밖입니다.

아키텍처는 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), 시연 흐름은 [DEMO.md](DEMO.md), 구현/검증 상태는 [docs/STATUS.md](docs/STATUS.md), 재현 가능한 검증 방법은 [docs/TESTING.md](docs/TESTING.md)를 참고하세요. VS Code 작업 메뉴의 `AI SOC: Demo`, `AI SOC: Test`도 사용할 수 있습니다.
