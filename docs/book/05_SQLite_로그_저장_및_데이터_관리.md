# 5장. SQLite 로그 저장 및 데이터 관리

## 학습 목표

Hermes 이벤트 스키마를 이해하고 합성 자료만 담은 SQLite DB를 만든다. 매개변수 쿼리, 중복 제약과 트랜잭션을 설명한다. AI Agent와 DB를 공유할 수 없는 이유를 구조적으로 확인한다.

선수 조건: 4장의 합성 로그 12행과 SYNTHETIC_ONLY 표식이 필요하다. SQL은 이 장에서 사용하는 문장부터 익힌다.

## 핵심 개념

### 5.1 데이터베이스는 필드 사이의 약속이다

SQLite는 별도 DB 서버 없이 파일에 데이터를 저장한다. Python의 `sqlite3` 모듈로 SQL을 실행할 수 있다. 테이블은 행과 열로 구성되며 제약 조건은 저장 가능한 값과 중복의 기준을 정한다.

Hermes의 `events`에는 12개 열이 있다. `id`는 내부 일련번호이고, 나머지는 출처·시간·IP·HTTP 정보·자료 구분·원문이다.

| 열 | 의미 |
|---|---|
| `id` | 자동 증가 기본키 |
| `source_file`, `line_number` | 원본 파일명과 행 번호 |
| `event_time` | 오프셋을 포함한 ISO 시각 문자열 |
| `ip`, `service` | 출발지와 파일명 기반 서비스 |
| `method`, `path`, `status` | HTTP 요청·응답 관측 |
| `source_type`, `label` | 자료 구분·라벨. 현재 수집기는 `real`·`unknown` 고정 |
| `raw_line` | 원본 한 줄 |

원문은 재검토에 도움이 되지만 보존·공유 시 민감정보를 포함할 수 있다. 합성 실습과 실제 운영 보존 정책을 같은 것으로 취급하지 않는다.

### 5.2 중복 제거의 범위를 이해한다

`UNIQUE(source_file, line_number, raw_line)`은 같은 파일명·행 번호·내용의 재삽입을 막는다. 파일 회전으로 행 번호가 바뀌면 같은 내용도 다른 기록으로 저장될 수 있다. 반대로 출처를 구분하는 호스트 식별자가 없으므로 서로 다른 호스트의 동일 파일·행·내용을 구별하지 못할 가능성도 있다.

`INSERT OR IGNORE`는 제약에 걸리는 삽입을 건너뛴다. 이것만으로 모든 종류의 DB 오류가 복구되는 것은 아니다. `commit()`은 트랜잭션의 변경을 확정한다.

## 실습 환경

Ubuntu의 `~/ai-soc-lab/hermes`에서 4장의 합성 로그만 사용한다. Docker 수집을 수행해 DB가 이미 생겼다면 이 실습은 새 폴더에서 진행한다. 기존 DB에 합성 자료를 추가하지 않는다.

## 단계별 실습

### 실습 1. 합성 전용 DB를 만든다

다음은 수집기 스키마를 재현한 교육용 입력 준비 코드다. `collect.py` 자체를 실행하지 않는다. 시작 전에 DB 존재를 확인하고, 있으면 중단한다.

```bash
cd "$HOME/ai-soc-lab/hermes"
LC_TIME=C python3 - <<'PY'
import re
import sqlite3
from pathlib import Path
from datetime import datetime

assert Path('SYNTHETIC_ONLY.txt').exists(), '합성 실습 경로인지 확인하세요.'
db = Path('data/events.db')
assert not db.exists(), '새 실습 폴더를 사용하세요.'
db.parent.mkdir(exist_ok=True)
pattern = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) [^"]+" (?P<status>\d{3})'
)
with sqlite3.connect(db) as conn:
    conn.execute('''CREATE TABLE events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_file TEXT NOT NULL,
        line_number INTEGER NOT NULL,
        event_time TEXT NOT NULL,
        ip TEXT NOT NULL,
        service TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        status INTEGER NOT NULL,
        source_type TEXT NOT NULL DEFAULT 'real',
        label TEXT NOT NULL DEFAULT 'unknown',
        raw_line TEXT NOT NULL,
        UNIQUE(source_file, line_number, raw_line)
    )''')
    lines = Path('logs/siem_access.log').read_text(encoding='utf-8').splitlines()
    for number, line in enumerate(lines, 1):
        match = pattern.match(line)
        assert match, f'합성 행의 형식을 확인하세요: {number}'
        value = match.groupdict()
        stamp = datetime.strptime(value['time'], '%d/%b/%Y:%H:%M:%S %z')
        conn.execute('''INSERT INTO events
            (source_file,line_number,event_time,ip,service,method,path,status,
             source_type,label,raw_line) VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
            ('siem_access.log', number, stamp.isoformat(), value['ip'], 'siem',
             value['method'], value['path'], int(value['status']),
             'real', 'SYNTHETIC_BOOK_ONLY', line))
    print('합성 DB 행 수:', conn.execute('SELECT COUNT(*) FROM events').fetchone()[0])
PY
```

`stats.py`가 `source_type='real'`만 조회하므로 이 격리 예제는 코드 호환을 위해 그 값을 사용한다. **자료의 실제 출처는 합성**이며 `label`과 디렉터리 안내로 명확히 표시한다. 운영 DB에 이런 값을 넣지 않는다. 향후 개선안은 `synthetic`을 지원하는 통계 입력 계약을 추가하는 것이다.

### 실습 2. 읽기 전용 연결로 집계한다

```bash
python3 - <<'PY'
import sqlite3
from pathlib import Path
assert Path('SYNTHETIC_ONLY.txt').exists()
conn = sqlite3.connect('file:data/events.db?mode=ro', uri=True)
try:
    count = conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
    rows = conn.execute('SELECT status, COUNT(*) FROM events GROUP BY status ORDER BY status').fetchall()
    print('합성 자료 수:', count)
    print('합성 상태 집계:', rows)
finally:
    conn.close()
PY
```

`mode=ro`는 읽기 전용 연결이다. 경로가 틀리면 새 빈 DB를 만드는 대신 연결에 실패한다. 이 명령을 원본 DB 경로로 바꾸지 않는다.

### 실습 3. 매개변수 쿼리를 읽는다

`stats.py`의 `WHERE ip = ? AND source_type = 'real'`을 확인한다. IP 값은 SQL 문자열에 이어 붙이지 않고 `(ip,)` 튜플로 전달한다. 물음표는 값이 들어갈 자리다. 문자열 조합으로 SQL을 만들면 입력이 쿼리 구조를 바꾸는 문제가 발생할 수 있다.

중복 제약은 합성 DB의 같은 행을 `INSERT OR IGNORE ... SELECT`로 한 번 더 삽입하여 확인할 수 있다. 이 검사는 합성 DB만 수정한다.

```bash
python3 - <<'PY'
import sqlite3
from pathlib import Path
assert Path('SYNTHETIC_ONLY.txt').exists()
with sqlite3.connect('file:data/events.db?mode=rw', uri=True) as conn:
    before = conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
    conn.execute('''INSERT OR IGNORE INTO events
        (source_file,line_number,event_time,ip,service,method,path,status,
         source_type,label,raw_line)
        SELECT source_file,line_number,event_time,ip,service,method,path,status,
               source_type,label,raw_line FROM events LIMIT 1''')
    after = conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
    print('중복 삽입 전후:', before, after)
    assert before == after
PY
```

### 실습 4. AI Agent 저장 구조와 비교한다

Windows 복사본에서 `ai_soc/storage.py`를 읽는다. 해당 `events`는 `event_id`, `fingerprint`, `timestamp`, `source_ip`, `payload`로 구성된다. `payload`에는 검증된 `Event` 전체가 들어간다. `analyses`와 `tool_traces`는 별도 테이블이다. 작업 큐와 정책 이력은 추가 저장 계층이 관리한다.

같은 `events`라는 이름이어도 SQL 계약이 다르다. AI Agent가 Hermes DB를 직접 열면 필요한 열이 없어 실패할 수 있고 생성 시도 자체가 기존 DB 변경을 동반할 수 있다. 실제 DB로 이 오류를 재현하지 말고 구조 비교로 확인한다.

### 두 DB 사이의 연결과 중복 기준

12장의 동기화는 Hermes DB를 `mode=ro`로 열고 Agent의 별도 DB에 `Event`를 저장한다. 같은 파일을 두 프로그램의 저장소로 지정하지 않는다. Agent 이벤트 ID는 변환된 JSON의 해시다. 변환 JSON에는 Hermes의 `id`, 파일명·행 번호 등도 들어가므로 원본 DB를 다시 만들거나 행 메타데이터가 바뀌면 같은 HTTP 원문도 새 이벤트가 될 수 있다. 동일 입력의 재실행 중복 방지와 로그 회전·DB 재구축의 동일성 보장은 다르다.

이벤트 저장과 작업 등록은 별도 트랜잭션이다. 신규 이벤트가 보이더라도 분석 큐 등록까지 성공했는지는 작업 ID와 함께 확인해야 한다. 이 장은 합성 스키마·중복 제약을 다루며, 강제 종료·동시 동기화의 복구 검증은 13장 과제로 남긴다.

## 명령어 해설

`with sqlite3.connect(...)`는 정상 종료 시 트랜잭션을 확정하고 예외 시 롤백한다. 연결 자체는 명시적으로 닫는 것이 좋다. 긴 수명의 프로그램에서는 `close()` 또는 프로젝트의 Repository 컨텍스트 관리를 사용한다. `GROUP BY`는 상태별로 행을 묶고 `COUNT(*)`는 각 묶음의 건수를 센다.

## 결과 확인

4장 자료가 그대로라면 합성 행 수는 12, 중복 삽입 전후도 12여야 한다. 이 값은 합성 입력의 기대값이다. 이번 개정의 임시 Linux 복사본에서 본문 DB 생성·조회·중복 검사로 12행 유지를 확인했다. 신규 Ubuntu 설치 환경의 재현은 [검증 필요]다. 실제 데이터 수는 조회하지 않는다.

[실습 화면 삽입: 합성 DB의 집계·중복 검사 결과. DB 브라우저에서 운영 원문을 연 화면은 사용하지 않는다.]

## 오류 해결

| 문제 | 원인·조치 |
|---|---|
| `no such table: events` | 다른 파일에 연결했는지 확인. 스키마 초기화 단계를 재점검 |
| `database is locked` | 다른 실습 프로세스 종료 여부·트랜잭션 확인. DB 파일 삭제로 해결하지 않음 |
| 통계에서 자료가 없음 | 선택 IP와 `source_type` 조건 확인. 합성/실제 구분을 임의로 바꾸지 않음 |
| `no such column` | Hermes와 AI Agent 스키마 혼용 여부 확인 |

## 장 요약

DB는 단순한 파일 경로가 아니라 스키마·식별자·제약의 계약이다. Hermes와 AI Agent의 저장소는 독립적으로 유지한다. 운영 보존 기간, 접근 권한, 백업·복구, 마스킹, 회전 로그의 식별 정책은 추가 설계 과제다.

복습: 파일명·행 번호·내용 조합과 내용 해시가 각각 어떤 상황에서 중복을 잘못 판단할 수 있는지 사례를 적자.

## 근거

- Hermes `collect.py`의 테이블·삽입, `stats.py`의 조회
- AI Agent `ai_soc/storage.py`, `tests/test_storage.py`, `tests/test_workflow.py`
