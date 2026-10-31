# 4장. Python 기반 보안 로그 수집

## 학습 목표

Apache 접근 로그를 정규식으로 구조화하고 시각을 변환한다. 파일 집계와 Docker 수집의 차이를 이해한다. 실제 로그를 읽지 않고 합성 문자열로 파서의 동작과 한계를 설명한다.

선수 조건: 2장의 Hermes 코드 복사본과 Python 3이 필요하다. Docker 없이 합성 입력부터 진행한다.

## 핵심 개념

### 4.1 한 줄을 필드로 나눈다

로그 파싱은 문자열에서 의미 있는 부분을 추출하는 과정이다. Hermes 정규식의 이름 있는 그룹은 `ip`, `time`, `method`, `path`, `status`다. 다음 줄은 책에서 만든 합성 예시다.

```text
198.51.100.23 - - [26/Oct/2026:03:00:00 +0900] "POST /login HTTP/1.1" 401 120
```

`\S+`는 공백이 아닌 문자열을, `\d{3}`는 세 자리 숫자를 찾는다. 이름이 `ip`인 그룹이라고 해서 IP 형식이 자동 검증되는 것은 아니다. 현재 수집 정규식은 첫 토큰을 그대로 저장한다. `stats.py`의 IP 입력 검증과 수집 단계의 검증은 다른 기능이다.

요청 경로는 쿼리 문자열을 포함한 원문 토큰이다. 개인정보가 들어갈 수 있으므로 실제 로그를 본문에 붙이지 않는다. 실습에서는 `/login`, `/health`, `/missing`만 사용한다.

### 4.2 수집기의 실제 처리 순서

`collect.py`는 실행 시 디렉터리·DB를 준비하고 테이블을 만든다. 이후 로그 파일마다 `docker exec ... cat ...`을 호출한다. 읽기 실패는 오류를 출력하고 다음 파일로 넘어간다. 정규식 불일치와 날짜 변환 실패는 건너뛰고, 나머지 행을 `INSERT OR IGNORE`로 저장한다.

이 파일에는 `if __name__ == '__main__'` 보호 구문이 없다. 함수를 가져오려는 목적으로 `import collect`를 실행해도 최상위 수집 코드가 실행된다. 책에서는 소스 텍스트를 읽고 필요한 개념을 작은 독립 예제로 재현한다.

## 실습 환경

Ubuntu Bash, 2장에서 만든 `~/ai-soc-lab/hermes` 복사본과 Python 3을 사용한다. 이 경로에 기존 실제 로그·DB가 없어야 한다. 명령은 전부 합성 학습 폴더에서만 실행한다.

## 단계별 실습

### 실습 1. 합성 접근 로그를 만든다

아래 코드는 교육용 보조 예제이며 원래 프로젝트에 추가된 기능이 아니다. 원본 Python 파일은 수정하지 않는다. `x` 모드는 파일이 이미 있으면 덮어쓰지 않고 오류를 낸다.

```bash
cd "$HOME/ai-soc-lab/hermes"
python3 - <<'PY'
from pathlib import Path
from datetime import datetime, timedelta, timezone

root = Path('logs')
root.mkdir(exist_ok=True)
kst = timezone(timedelta(hours=9))
start = datetime(2026, 10, 26, 3, 0, tzinfo=kst)
rows = []
for index in range(10):
    when = start + timedelta(seconds=10 * index)
    rows.append((when, 'POST', '/login', 401))
rows.extend([
    (datetime(2026, 10, 27, 12, 0, tzinfo=kst), 'GET', '/health', 200),
    (datetime(2026, 10, 27, 12, 1, tzinfo=kst), 'GET', '/missing', 404),
])
with (root / 'siem_access.log').open('x', encoding='utf-8') as handle:
    for when, method, path, status in rows:
        stamp = when.strftime('%d') + '/Oct/' + when.strftime('%Y:%H:%M:%S %z')
        handle.write(f'198.51.100.23 - - [{stamp}] "{method} {path} HTTP/1.1" {status} 120\n')
Path('SYNTHETIC_ONLY.txt').write_text(
    '이 디렉터리의 학습 입력은 책에서 만든 합성 자료입니다.\n', encoding='utf-8')
print('합성 입력 12행 생성')
PY
```

월 이름을 `Oct`로 고정한 것은 로그 입력 형식을 일관되게 만들기 위해서다. 파싱할 때 영문 월 이름을 해석하는 로케일도 확인해야 한다. 이 예제는 네트워크 요청을 발생시키지 않으며 실제 서버 활동을 기록한 자료가 아니다.

### 실습 2. 한 줄의 파싱과 시각 변환을 확인한다

```bash
LC_TIME=C python3 - <<'PY'
import re
from datetime import datetime
line = '198.51.100.23 - - [26/Oct/2026:03:00:00 +0900] "POST /login HTTP/1.1" 401 120'
pattern = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) [^"]+" '
    r'(?P<status>\d{3})'
)
match = pattern.match(line)
assert match is not None
event = match.groupdict()
stamp = datetime.strptime(event['time'], '%d/%b/%Y:%H:%M:%S %z')
assert event['status'] == '401'
assert stamp.utcoffset().total_seconds() == 9 * 3600
print({'method': event['method'], 'status': event['status'], 'time': stamp.isoformat()})
print('정규식 불일치:', pattern.match('SYNTHETIC invalid line') is None)
PY
```

`assert`는 조건이 틀리면 실행을 멈춘다. 위 검사는 로그 수집 전체의 자동 테스트를 대신하지 않지만, 한 줄의 형식과 시간대 해석을 분리해서 확인하는 데 도움이 된다. [검증 필요] 해당 Ubuntu·로케일에서 본문 예제 재실행.

### 실습 3. 기존 파일 분석기를 실행한다

```bash
cd "$HOME/ai-soc-lab/hermes"
LC_TIME=C python3 analyze.py
```

이 명령은 방금 만든 합성 `logs/siem_access.log`를 읽는다. 기존 원본 경로에서 실행하지 않는다. `analyze.py`는 SQLite를 읽지 않으며 DB를 만들지도 않는다.

합성 입력의 구성상 전체 요청은 12건, POST는 10건, GET은 2건이다. HTTP 상태별 집계는 401이 10건, 200과 404가 각각 1건이어야 한다. 이는 입력에서 계산한 기대값이다. 이번 개정에서는 임시 복사본에서 합성 생성·파싱을 실행했다. 신규 Ubuntu에서 `analyze.py`의 화면 출력 재현은 별도 확인한다.

### 실습 4. Docker 수집 경로를 코드로 추적한다

VS Code에서 실습 복사본의 `collect.py`를 연다. `subprocess.run`의 인자 목록, `capture_output=True`, `returncode`, `conn.commit()` 위치를 찾는다. `capture_output`은 외부 명령의 출력과 오류를 메모리로 받는다. 현재 코드는 로그 전체를 읽기 때문에 크기가 커질수록 메모리 사용량이 늘 수 있다.

실제 수집 실행은 3장의 합성 전용 컨테이너 구성이 재현된 경우에만 다음 명령으로 진행한다.

```bash
cd "$HOME/ai-soc-lab/hermes"
LC_TIME=C python3 collect.py
```

이 명령은 컨테이너 내부 로그를 실제로 읽는다. 컨테이너가 운영 자료를 담고 있거나 출처를 확인할 수 없으면 실행하지 않는다. 이 단계는 [검증 필요]다. 이 책의 필수 실습은 5장에서 Docker 없이 합성 DB를 만들어 계속 진행한다.

### 현재 수집 경로와 실패 범위

Ubuntu 호스트에서 `python3 collect.py`를 실행하면 스크립트 자신의 `data/events.db`에 저장한다. `HERMES_DB_PATH`는 이 수집기의 옵션이 아니라 12장 Agent 동기화의 입력 설정이다. 수집기는 세 파일을 매번 전부 읽고, 파일마다 commit한다. 컨테이너의 `cat` 실패는 출력 후 다음 파일로 넘어가므로 종료코드만으로 세 파일 수집 성공을 판단하지 않는다. 파일별 메시지와 새 행 수를 함께 기록한다. Docker 실행 파일 자체가 없으면 `subprocess.run`에서 예외가 날 수 있다. 잘못된 정규식·날짜 행은 건너뛰지만 거부 건수를 별도로 집계하지 않는다.

이 장의 합성 파싱 검사는 Apache 컨테이너 배포와 실로그 연속 수집을 확인하지 않는다. 저장한 행은 12장의 동기화 대상이 되며, 로컬 `analyze.py` 출력이 자동으로 Agent에 전달되는 것은 아니다.

## 명령어 해설

`python3 -`는 표준 입력으로 전달한 Python 코드를 실행한다. `<<'PY'`는 셸이 본문 안의 변수나 명령 치환을 확장하지 않게 한다. `LC_TIME=C`는 해당 실행의 시간 로케일을 지정하며 시스템 전역 설정을 바꾸지 않는다.

`datetime.strptime`는 문자열을 날짜 객체로 바꾼다. `%z`가 있으므로 UTC 오프셋을 포함한다. `isoformat()`으로 바꾸면 저장과 다른 시스템 전달에 쓰기 쉬운 형식이 된다.

## 결과 확인

필수 확인 항목은 합성 12행 생성, 정상 줄 파싱, 비정상 줄 불일치, 로컬 파일 집계다. `401`은 HTTP 인증 요구와 관련된 응답이지만 이 로그만으로 특정 계정의 인증 실패나 공격 의도를 확정하지 않는다.

[실습 화면 삽입: 합성 `analyze.py` 집계 결과와 `SYNTHETIC_ONLY` 안내. 실제 로그 줄은 사용하지 않는다.]

## 오류 해결

| 증상 | 원인·조치 |
|---|---|
| 합성 파일 생성 시 `FileExistsError` | 기존 파일 보호 동작. 새 실습 폴더를 사용하고 실제 자료와 혼합하지 않음 |
| 날짜 변환 `ValueError` | 월 이름·형식·로케일 확인. `analyze.py`는 날짜 오류를 개별 격리하지 않음 |
| 전체 요청 0 | 실행 위치, `logs/` 하위 이름, 정규식 형식 확인 |
| 수집기에서 Docker 오류 | 합성 컨테이너 배포·접근 권한·내부 경로 확인 |
| 수집 후 로컬 로그가 없음 | 수집기는 DB에 저장하며 로컬 `logs/`를 갱신하지 않음 |

## 장 요약

로그 파싱은 문자열 형식과 날짜 해석을 동시에 다룬다. Hermes의 파일 집계와 Docker 수집은 입력 경로가 다르다. 합성 예제로 파싱을 먼저 확인하면 인프라 문제와 Python 처리 문제를 분리할 수 있다.

복습: 요청 경로에 개인정보가 들어 있는 실제 로그를 모델에 보내기 전에 어떤 처리 계약이 필요한지 적어 보자.

## 근거

- Hermes `collect.py`, `analyze.py`
- 본문의 합성 자료 생성기는 이 책을 위한 교육용 예제이며 저장소의 기존 기능이 아님
