# 12장. Hermes 로그 연동과 분석 큐 실습

## 학습 목표와 선수 조건

Apache 접근 기록이 Hermes DB에서 Agent 이벤트·작업·분석 결과로 이어지는 경로를 실행하고 ID로 추적한다. 최초 가져오기, 재실행 중복, 큐 누락 복구와 예약 실행의 경계를 이해한다. 2장의 Python 환경, 5장의 두 DB 스키마, 7장의 누락 필드, 8장의 로컬 Ollama, 9장의 작업 상태를 먼저 익힌다.

이 장의 명령은 **독자의 별도 Ubuntu 실습 서버 Bash**에서 실행한다. 본문의 `python3`는 표준 라이브러리용, `.venv/bin/python`은 Agent 의존성을 설치한 실행기다. 컨테이너 내부 명령은 호스트에서 `docker exec`로 호출한다. 운영 DB·실제 로그를 복사하지 않는다. 앞 장의 합성 12행은 통계 학습 전용으로 유지한다. 현재 브리지는 합성 여부를 `False`로 고정하므로 그 자료를 가져와 실제 관측인 것처럼 표시하는 실습에 재사용하지 않는다.

## 핵심 개념

### 12.1 현재 구현된 흐름

```mermaid
flowchart LR
    A[별도 실습 Apache] --> H[hermes/collect.py]
    H --> HD[(Hermes events.db)]
    HD --> S[hermes_sync: 읽기 전용 조회·정규화]
    S --> AD[(Agent DB events)]
    AD --> Q[(task_jobs: 신규 ID만 agent 등록)]
    Q --> W[hermes_queue_worker: 최대 1건]
    W --> R[(analyses·실행 이력)]
    R --> U[Streamlit·보고서]
    Z[Wazuh alerts.json] --> I[ingest: JSONL 정규화]
    I --> AD
```

`DATA_SOURCE`에는 여전히 sample·file·indexer만 있다. Hermes는 네 번째 일반 입력 모드가 아니라 별도 모듈 진입점이다. `hermes_sync`는 `DATA_SOURCE=file`을 요구하지만 `ALERTS_PATH`를 읽지 않는다. 반면 `ingest`와 일반 `worker`는 file 모드에서 `ALERTS_PATH`를 읽는다. 두 경로를 혼동하면 의도하지 않은 Wazuh 재수집이 발생할 수 있다.

| 항목 | Wazuh 파일 경로 | Hermes 경로 |
|---|---|---|
| 원자료 | Wazuh 경보 JSONL | Apache 접근 로그를 저장한 SQLite |
| 명령 | `python -m ai_soc ingest` | `python -m ai_soc.hermes_sync` |
| 위치 설정 | `ALERTS_PATH` | `HERMES_DB_PATH` |
| 정규화 출처 | `source=file` | `source=hermes` |
| 큐 등록 | 자동화 활성 시 저장 DB의 전체 이벤트를 등록 시도 | 이번에 신규로 판별한 ID만 agent 등록 |
| 증분 방식 | 파일 전체 재독 후 내용 중복 제거 | real 행 전체 재조회 후 내용 중복 제거 |

### 12.2 변환되는 값과 남는 한계

| Hermes 값 | Agent의 위치·처리 |
|---|---|
| `event_time` | `timestamp`: 오프셋 검사 후 UTC |
| `ip` | `source_ip`: IP 형식 검사·정규화 |
| `raw_line` | `full_log` |
| 행 전체 | `raw.hermes`: `id`, 파일·행 번호, 서비스, HTTP 값 등 보존 |
| 고정 메타데이터 | `category=web_access`, `synthetic=false`, `hermes.dataset=kt66_apache` |
| 없는 값 | 목적지·계정·Wazuh 룰·레벨을 생성하지 않음 |

`dataset`은 현재 코드의 고정 문자열로, 독자 환경의 실제 서비스명을 자동 식별하지 않는다. HTTP 필드는 정식 Event 분석 필드가 아니라 raw 안에 남는다. HTTP 401을 인증 실패로, 200을 로그인 성공으로 바꾸지 않는다. 시각이나 IP가 잘못된 행이 있으면 이번 조회 전체의 변환이 예외로 중단되며, 해당 실행의 삽입 단계에는 도달하지 않는다. 행별 격리·거부 통계는 없다.

40개 통계 JSON은 전달하지 않는다. Agent는 가져온 이벤트로 자체 36조건 통계를 계산한다. 저장 성공은 HTTP 위협 분석의 품질이나 Wazuh 대응 자동화를 뜻하지 않는다.

## 실행 환경과 시작 디렉터리

책의 기준은 저장소 `hermes/`다. 개정 시 운영 Hermes 세 Python 파일과 해시가 일치했다. 운영의 DB·cron·비밀 설정은 배포본이 아니다. 이 절차는 `~/ai_soc`에 받은 소스에서 **새 실행 복사본**을 만든다. 해당 소스 경로는 독자의 위치로 바꾼다. 3장에서 명시한 `kt66-web`과 세 로그 경로를 갖춘 별도 실습 Apache가 필요하다. 현재 저장소에 Dockerfile·Compose가 없으므로 그 배포 자료 확보와 신규 환경 재현은 [검증 필요]다. 준비가 안 됐다면 여기서 Docker 수집을 실행하지 말고 13장 과제로 남긴다.

Ubuntu 호스트 Bash:

```bash
lab_source="$HOME/ai_soc"
lab_root="$HOME/ai-soc-integration-lab"
if [ -e "$lab_root" ]; then
    echo '기존 경로입니다. 새 실습 경로를 정하세요.'
else
    mkdir "$lab_root"
    cp -r "$lab_source/ai_soc" "$lab_source/prompts" "$lab_root/"
    mkdir "$lab_root/hermes"
    cp "$lab_source/hermes/collect.py" "$lab_source/hermes/analyze.py" "$lab_source/hermes/stats.py" "$lab_root/hermes/"
    cp "$lab_source/app.py" "$lab_source/requirements.txt" "$lab_root/"
fi
```

이 복사는 Hermes 코드 세 파일만 가져오며 기존 로그·DB·보고서는 포함하지 않는다. 기존 경로를 발견한 경우 아래 실행 단계로 계속 진행하지 않는다. 새 경로를 정해 처음부터 다시 준비한다.

```bash
cd "$HOME/ai-soc-integration-lab"
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
```

이후의 모든 블록은 이 루트에서 실행한다. `.env`와 기존 `var/`를 복사하지 않는다. 새로운 실습 복사본만 사용하며 처음 실행하기 전에 `hermes/data/events.db`와 `var/book_live/soc.db`가 없어야 한다.

## 단계별 실습

### 실습 1. Agent 대상 DB를 초기화한다

```bash
export DATA_SOURCE=file
export ANALYSIS_MODE=agent
export DB_PATH="$PWD/var/book_live/soc.db"
export REPORT_DIR="$PWD/var/book_live/reports"
export HERMES_DB_PATH="$PWD/hermes/data/events.db"
export TIMEZONE=Asia/Seoul
export OLLAMA_BASE_URL=http://127.0.0.1:11434
export OLLAMA_MODEL=qwen3:8b
export MULTI_AGENT_ENABLED=true
export WORKER_MAX_ATTEMPTS=3
export MAX_CONCURRENT_LLM_REQUESTS=1
export ABUSEIPDB_API_KEY=''
.venv/bin/python - <<'PY'
from ai_soc.config import get_settings
from ai_soc.service import SOCService
with SOCService(get_settings()) as service:
    print('Agent DB 이벤트 수:', service.repository.event_count())
PY
```

`SOCService`를 여는 이 명령은 스키마를 초기화하며 수집·모델 요청을 하지 않는다. 브리지는 대상 DB 파일이 미리 있어야 하고 원본 DB와 경로가 같으면 거부한다. `HERMES_DB_PATH`를 생략하면 코드에 들어 있는 운영 기본 경로를 사용하므로 **실습에서는 반드시 지정**한다. 이 변수는 config Settings가 아니라 동기화 모듈이 직접 읽는다. `.env`에만 쓰면 다른 실행기가 해석하는 방식과 혼동할 수 있으므로 이 장은 export를 사용한다.

### 실습 2. 별도 Apache의 로그를 Hermes에 수집한다

3장의 구성 계약과 권한이 준비된 새 실습 서버에서만 실행한다.

```bash
python3 hermes/collect.py
```

컨테이너 내부의 `/var/log/apache2/` 세 파일을 호스트 Python이 읽고 `hermes/data/events.db`에 저장한다. `HERMES_DB_PATH`로 이 출력 위치가 바뀌지는 않는다. 각 파일의 오류·신규 저장 메시지를 확인한다. 총 행 수가 있다는 이유만으로 세 파일이 모두 성공했다고 판단하지 않는다. 로그에 합성 시험 요청을 포함했다면 별도 실습 환경 기록에 그 사실을 남긴다. 현재 브리지는 합성 표식을 자동 보존하지 않는다.

### 실습 3. 최초 가져오기와 동일 입력 재실행을 비교한다

```bash
.venv/bin/python -m ai_soc.hermes_sync
.venv/bin/python -m ai_soc tasks
.venv/bin/python -m ai_soc.hermes_sync
```

첫 동기화 JSON의 `inserted`, `duplicates`, `total_events`, `enqueued`, `checked_at`을 기록한다. 변경이 없는 원본으로 단일 프로세스에서 두 번째 실행하면 신규 삽입과 신규 큐 등록은 0이 기대된다. 고정 성공 출력을 제공하지 않는다. 과거 Apache 3,273건·Wazuh 9건·총 3,282건은 최초 통합 시점의 확인 기록이며 독자 환경의 기대 건수가 아니다.

동기화는 `source_type='real'`만 ID 순으로 읽고 모든 행을 메모리에 만든다. Agent의 기존 ID도 전체 조회한다. 체크포인트나 마지막 Hermes ID 이후만 조회하는 구현은 아니다. 원본의 같은 행은 변환 JSON 해시로 중복 제거되지만 Hermes DB 재구축·행 ID 변경·회전 로그 메타데이터 변경은 새 해시를 만들 수 있다.

### 실습 4. 이벤트와 큐 등록을 연결해 확인한다

Ubuntu 호스트에서 아래 코드는 원문을 출력하지 않고 ID와 상태만 읽는다. DB 경로는 앞의 환경변수다.

```bash
.venv/bin/python - <<'PY'
import json, os, sqlite3
from pathlib import Path
path = Path(os.environ['DB_PATH']).resolve()
with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as db:
    db.row_factory = sqlite3.Row
    for row in db.execute('''
        SELECT e.event_id, e.payload, j.job_id, j.mode, j.status,
               j.attempt, j.total_attempt, j.result_analysis_id,
               a.analysis_id AS saved_analysis_id
        FROM events e LEFT JOIN task_jobs j ON j.event_id=e.event_id
        LEFT JOIN analyses a ON a.analysis_id=j.result_analysis_id
        ORDER BY e.timestamp DESC LIMIT 200
    '''):
        value = dict(row)
        event = json.loads(value.pop('payload'))
        if event['source'] == 'hermes':
            value['hermes_row_id'] = event['raw']['hermes']['id']
            print(json.dumps(value, ensure_ascii=False))
PY
```

최근 200건을 먼저 조회한 뒤 Hermes를 골라내므로 Wazuh가 많으면 대상이 안 보일 수 있다. 독자 실습 DB에서 필요한 범위를 늘리거나 화면의 해당 이벤트 ID를 선택한다. `event_id → job_id → result_analysis_id → saved_analysis_id`가 연결되어야 한다. pending이면 분석 ID가 비어 있는 것이 정상이다. null job은 큐 미등록 조사 대상이다. 완료 결과가 없더라도 오류 코드와 시도 이력을 기록한다.

### 실습 5. 분석 큐를 한 건 처리한다

8장의 모델 연결·태그 확인을 별도 환경에서 마친 후 실행한다. **다음 명령은 실제 Ollama 요청을 할 수 있다.** 원고 개정 작업에서는 실행하지 않았다.

```bash
.venv/bin/python -m ai_soc.hermes_queue_worker
.venv/bin/python -m ai_soc tasks
```

전용 워커는 수집이나 전체 큐 비우기를 하지 않고 최대 1건 처리한다. `job_id`, `status`, `attempt`, `error_code`, `analysis_id`를 출력하며 작업이 없으면 출력 없이 끝날 수 있다. 같은 DB의 다른 agent 작업도 대상이다. `pending`이 있어도 mode가 demo_rules이거나 available_at이 미래라면 처리할 agent 작업이 없을 수 있다.

실습 4의 조회를 반복해 결과 ID를 확인한다. 작업이 보류되었다면 분류와 실행 상태를 읽고 누락 필드·근거·모델 오류를 구분한다. 수동 재분석은 큐 상태와 별개이므로 수동 보고서가 있다는 사실만으로 큐 작업이 완료되었다고 쓰지 않는다.

동일 설정을 가진 Ubuntu 터미널에서 Streamlit을 실행한다.

```bash
.venv/bin/python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8503
```

서버의 로컬 브라우저에서 `http://127.0.0.1:8503`을 연다. 원격 PC에서의 SSH 포트 전달은 해당 실습 환경의 승인된 접속 절차를 따른다. 관제 화면에서 작업의 시도·역할·도구 호출·인계를 확인하고 보고서 화면에서 분석 ID를 대조한다. `tasks` 기본 목록도 최근 200건이므로 전체 현황과 개별 작업 조회를 구분한다.

[실습 화면 삽입: 별도 환경의 Hermes 이벤트 ID·작업 ID·분석 ID 연결, 모드·보류 사유·실제 도구 호출 수. 주소·원문·인증정보 제외]

### 실습 6. Wazuh 파일 수집과 비교한다

새 별도 환경에서 읽기 권한이 있는 경보 파일을 준비했을 때만 수행한다. 경로는 예시이며 운영 서버 주소를 뜻하지 않는다. 앞의 live 실습 DB는 Wazuh와 Hermes의 공통 이벤트를 함께 저장할 수 있다. sample DB와는 섞지 않는다.

```bash
export ALERTS_PATH="$HOME/lab-input/wazuh/alerts.json"
.venv/bin/python -m ai_soc ingest
```

이 명령은 Wazuh 파일을 줄별로 정규화하며 잘못된 JSON을 거부 건수로 기록한다. 자동화가 켜져 있으면 DB의 전체 이벤트를 큐에 등록 시도하므로 이전 Hermes 큐 누락도 등록될 수 있다. 이것을 Hermes 자체의 누락 복구 보장으로 설명하지 않는다. 사용자 제공 기록의 실제 Wazuh 파일 수집·Ollama 수동 분석과, 미검증 실제 Indexer 연결을 구분한다.

## 실패 복구와 예약 실행

### 저장됐는데 큐가 없는 경우

동기화는 원본 조회→기존 ID 스냅샷→삽입 commit→새 서비스에서 큐 등록 순서다. 삽입 이후 실패하면 다음 동기화에서 이미 존재하는 ID로 보아 자동 등록하지 않는다. 실습 4로 누락 ID를 확인하고 그 ID만 명시적으로 등록한다. 아래 값은 자신의 조회 결과로 바꾼다.

```bash
read -r -p '큐가 없는 이벤트의 event_id: ' event_id
.venv/bin/python -m ai_soc enqueue "$event_id" --mode agent
```

이미 작업이 있으면 이벤트당 유일 제약으로 새 작업을 만들지 않는다. 실패·보류 작업은 enqueue가 아니라 `retry`를 사용한다.

```bash
read -r -p '실패 또는 보류 작업의 job_id: ' job_id
.venv/bin/python -m ai_soc retry "$job_id"
```

retry는 접수이고 처리는 다음 워커 실행이다. 시도 기록은 보존한다. 이벤트 삭제나 해시 변경으로 재등록을 강제하지 않는다. 원본 변환 오류는 행별 격리가 없어 별도 원자료 정정·검증 절차가 필요하며 운영 DB를 직접 고쳐 우회하지 않는다.

### cron 구성 예시

기존 서버에서 수집 5분·동기화 1분 실행 확인 기록이 있지만 저장소 clone으로 cron이 설치되지는 않는다. 아래는 **설명용 구성 예시이며 실제 설치·실행 결과가 아니다.** 신규 실습 사용자가 자신의 절대경로로 바꿔 검토한다. 이번 개정에서는 crontab을 읽거나 바꾸지 않았다.

먼저 개인 실습 루트에 `book-env.sh`를 작성하고 위 실습 1의 export들을 절대경로로 넣는다. 별도 `.env`의 비밀값을 그대로 복사하지 않는다. cron 셸은 대화형 터미널의 환경변수를 상속한다고 가정하지 않는다. 다음은 `/home/lab/ai-soc-integration-lab`이라는 **예시 위치**다. 디렉터리와 `var/`가 준비되어 있어야 한다.

```cron
SHELL=/bin/bash
PATH=/usr/local/bin:/usr/bin:/bin
*/5 * * * * cd /home/lab/ai-soc-integration-lab && /usr/bin/flock -n var/book-collect.lock /usr/bin/python3 hermes/collect.py >> var/book-collect.log 2>&1
* * * * * cd /home/lab/ai-soc-integration-lab && . ./book-env.sh && /usr/bin/flock -n var/book-sync.lock .venv/bin/python -m ai_soc.hermes_sync >> var/book-sync.log 2>&1
* * * * * cd /home/lab/ai-soc-integration-lab && . ./book-env.sh && /usr/bin/flock -n var/book-worker.lock .venv/bin/python -m ai_soc.hermes_queue_worker >> var/book-worker.log 2>&1
```

세 작업의 주기는 서로 다르게 조정할 수 있다. 워커 주기는 기존 서버에서 확인한 주기가 아니라 이 책의 예시다. 1분당 최대 한 건이면 유입량이 그보다 많을 때 큐가 계속 쌓인다. 요청 시간·대기 수·실패율을 보고 처리 용량을 따로 측정한다. cron은 분 단위이며 한 번의 모델 요청이 길면 다음 실행이 잠금 때문에 건너뛸 수 있다.

`flock`은 같은 잠금 파일을 쓰는 실행끼리만 조정한다. 수동 동기화도 같은 잠금을 사용해야 중복 실행을 막을 수 있다. 내부 워커 gate는 `DB_PATH`의 확장자를 `.worker_gate.db`로 바꾼 파일이며 일반 워커와 공유한다. 충돌 시 전용 모듈은 GateBusy를 CLI처럼 친절한 메시지로 처리하지 않아 traceback이 날 수 있다. 잠금 DB를 삭제해 우회하지 않는다.

전용 모듈은 `Worker.run()`의 5초 주기 worker 상태 heartbeat 스레드와 보고서 복구 루틴을 시작하지 않는다. 대신 실행 중에는 오케스트레이터가 작업 lease를 갱신하면서 worker 상태도 갱신한다(60초 lease에서는 약 20초 주기). gate heartbeat는 별도다. UI의 heartbeat를 읽을 때 일반 워커와 이 갱신 주기 차이, 프로세스·작업 상태를 함께 확인한다. 강제 종료 후 running만 남았는데 pending이 0이면 전용 모듈이 claim 전에 반환하여 lease 회수에 도달하지 못할 수 있다. 이 복구 경로는 코드 보완과 격리 장애 시험이 필요한 제한이다.

수집·동기화는 내부 공통 잠금이 없고 원본 전체 조회와 목적지 스냅샷 사이에 경쟁이 가능하다. SQLite busy timeout은 중복 스케줄 방지를 대신하지 않는다. 로그의 raw 오류·파일 경로가 남을 수 있으므로 실습 로그도 공개 배포하지 않고 보존·회전 정책을 정한다. `flock` 경로·사용법과 cron 동작은 대상 Ubuntu에서 [검증 필요]다.

## 오류 해결

| 증상 | 원인과 확인 |
|---|---|
| `DATA_SOURCE must be file` | 해당 터미널 export와 실행 복사본 확인 |
| 대상 DB 검사 실패 | Agent 초기화 여부, 원본과 다른 절대경로 확인 |
| 원본 열기 실패 | `HERMES_DB_PATH` 지정·존재·읽기 권한 확인. 빈 DB를 새로 만들지 않음 |
| 정상 시각/IP 변환 오류 | 원본 행의 형식 검증. 현재 전체 중단 방식임을 기록 |
| 이벤트만 증가하고 작업 없음 | 저장/큐 분리 실패, 기존 ID 여부를 확인해 명시적 enqueue |
| 작업이 있는데 워커 출력 없음 | 모드·available_at·pending·최종 상태 확인 |
| 중복 워커 예외 | 일반/전용 워커의 동일 DB 사용과 gate 확인 |
| 분석 ID 있으나 파일 없음 | 내보내기 상태 확인 후 `export-report JOB_ID`. 모델 재호출과 분리 |

## 이 장에서 확인할 것과 남은 검증

독자의 완료 기준은 신규 이벤트·작업 등록, 동일 입력 재실행 중복 방지, 한 건 처리 전후 상태, 이벤트와 분석 ID 연결을 자신의 실행 기록으로 남기는 것이다. 이번 개정은 코드 경로와 격리된 동기화 검증을 확인했으며 운영 수집·모델·cron은 재실행하지 않았다. 신규 Apache 배포부터 실제 모델 결과까지의 종단 재현, 장애·동시성·장시간 운영 시험은 남아 있다.

향후 작업은 40개 지표의 기준 시각·정의·계산 버전을 포함한 직접 전달 계약, HTTP 전용 분석 근거, 증분 체크포인트, 저장/큐 사이 누락 복구, 합성 표식 보존, 행별 오류 격리와 회전 로그 식별 정책이다. 자세한 출판 수용 기준은 [13장](13_편집자_검토_체크리스트_및_부족한_자료.md)을 따른다.

근거: `hermes/collect.py`, `ai_soc/hermes_sync.py`, `hermes_queue_worker.py`, `ingestion.py`, `storage.py`, `service.py`, `task_store.py`, `worker.py`, `llm_gate.py`.
