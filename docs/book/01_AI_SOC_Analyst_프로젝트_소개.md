# 1장. AI SOC Analyst 프로젝트 소개

## 학습 목표

이 장을 마치면 로그, 이벤트, 경보, 분석 판단을 구별하고, Hermes와 AI Agent가 각각 어떤 일을 맡는지 설명할 수 있다. 또한 ‘구현되어 있다’, ‘테스트 코드가 있다’, ‘실제 서버에서 검증했다’라는 세 문장의 차이를 이해한다.

선수 조건: 터미널에서 디렉터리 이동과 파일 열기를 할 수 있어야 한다. Python·DB 경험은 이 장에서 요구하지 않는다.

## 핵심 개념

### 1.1 보안 관제는 질문을 좁히는 과정이다

웹 서버에 짧은 시간 동안 많은 요청이 들어왔다고 하자. 운영 점검일 수도 있고, 검색 로봇일 수도 있으며, 공격 준비일 수도 있다. 요청량을 세는 것만으로 의도를 확정할 수는 없다. 분석가는 시간, 요청 경로, 응답 코드, 계정, 목적지와 같은 관측을 모아 가능한 설명을 비교한다.

SOC(Security Operations Center)는 이러한 조사와 대응을 수행하는 조직·업무 체계다. 이 책의 프로젝트는 그중 수집, 집계, 분석 보조, 보고와 검토를 작은 규모로 구현한다. 실제 침해 대응 조직의 전체 기능이나 운영 승인 체계를 제공하지는 않는다.

| 용어 | 이 책에서의 의미 | 예 |
|---|---|---|
| 로그 | 시스템이 기록한 원자료 | Apache 접근 기록 |
| 이벤트 | 공통 필드로 구조화한 관측 | 시각·IP·메서드·응답 코드 |
| 경보 | 탐지 기준에 의해 검토 대상으로 올라온 기록 | Wazuh 규칙 경보 |
| 분석 판단 | 확보한 근거에 대한 분류와 설명 | 공격 의심, 근거 부족 보류 |
| 정책 제안 | 사람이 검토할 변경 후보 | 반복 실패 상관 규칙 초안 |

### 1.2 두 프로젝트의 책임

Hermes는 Apache 접근 로그에서 출발한다. `collect.py`는 Docker 안의 로그를 읽고 SQLite에 저장한다. `stats.py`는 한 IP에 대해 40개 HTTP 통계 지표를 계산한다. `analyze.py`는 별도로 준비된 로컬 접근 로그를 집계한다.

AI Agent는 Wazuh 경보와 Hermes에서 동기화한 접근 이벤트를 공통 모델로 변환한 뒤 통계·규칙·Ollama를 사용해 분석한다. 36개 조건은 Python 코드로 계산하며, 모델은 정해진 스키마에 따라 설명과 분류를 반환한다. 분석이 어려우면 `deferred`로 남긴다. 멀티 에이전트 확장은 이를 여러 역할과 영구 작업 큐로 나눈다.

```mermaid
flowchart LR
    A[Apache 접근 로그] --> H[Hermes 수집]
    H --> HD[(Hermes SQLite)]
    HD --> HS[40개 HTTP 통계]
    S[합성 Wazuh JSONL 또는 Wazuh] --> N[AI Agent 정규화]
    N --> D[(AI Agent SQLite)]
    D --> C[36개 조건과 분석]
    C --> R[보고서·Streamlit 관제]
    HD --> SY[hermes_sync: 읽기 전용 변환]
    SY --> N
    D --> Q[신규 이벤트 분석 큐]
    Q --> WK[별도 워커]
    WK --> C
```

로그 변환·저장·큐 등록은 현재 구현된 경로다. 워커 실행은 별도이며, 40개 지표 JSON은 이 경로로 전달되지 않는다. 40과 36을 더해 ‘76개 위협 탐지’라고 표현하면 계산 지표와 판단 기준을 섞게 된다.

### 1.3 관측과 추론을 분리한다

‘인증 실패 12건’은 관측을 집계한 문장이다. ‘비밀번호 추측 공격일 가능성이 있다’는 추론이다. ‘공격자가 시스템에 침입했다’는 문장은 성공 증거가 추가로 필요하다. 보고서에서는 이 세 수준을 구분한다.

AI Agent의 `classification`에는 `normal`, `false_positive`, `attack`, `deferred`가 있다. `attack`도 침해 성공의 증명이 아니다. `confidence`는 교정된 확률이 아니므로 0.85를 실제 공격 확률 85%로 설명하지 않는다.

## 실습 환경

이 장은 코드 읽기 중심이다. Windows에는 AI Agent 소스가 `D:\ai_soc`에 준비되어 있다고 가정한다. Ubuntu에서는 배포받은 저장소의 `hermes/`를 읽는다. Windows 소스 배포 절차와 가상 머신 사양은 다음 장에서 정리한다. 실제 로그나 기존 DB를 열 필요는 없다.

## 단계별 실습

### 실습 1. Python 실행 환경을 확인한다

Windows PowerShell:

```powershell
Set-Location D:\ai_soc
py --version
Get-Item .\app.py, .\ai_soc\models.py, .\README.md | Select-Object Name
```

Ubuntu Bash:

```bash
cd "$HOME/ai_soc/hermes"
python3 --version
ls collect.py analyze.py stats.py
```

아직 수집기나 대시보드를 실행하지 않는다. 세 Hermes 스크립트는 실행 시 로그·DB에 접근할 수 있으며 `stats.py`는 보고서를 생성한다.

### 실습 2. 입력과 출력 계약을 읽는다

Windows에서 VS Code로 `ai_soc/models.py`를 열고 `Event`의 `timestamp`, `source_ip`, `outcome`을 찾는다. `AnalysisResult`에서 `classification`, `evidence`, `limitations`, `mode`를 찾는다. 이 파일은 데이터가 어떤 모양이어야 하는지 정의한다.

Ubuntu에서 `collect.py`의 `CREATE TABLE`과 `INSERT OR IGNORE`를 읽는다. 저장 필드에는 HTTP 메서드·경로·상태 코드가 있지만, 계정·Wazuh 룰 레벨은 없다. 없는 필드를 뒤 단계에서 자동으로 알게 되는 것은 아니다.

### 실습 3. 기능 지도를 작성한다

개인 학습 노트에 다음 질문의 답을 적는다. 원본 프로젝트 안에 노트를 저장할 필요는 없다.

1. Apache 로그와 Wazuh 경보는 같은 데이터인가?
2. 통계 수치만으로 공격 성공을 확정할 수 있는가?
3. Hermes 개별 로그 연동과 40개 통계 JSON 직접 연동은 같은 기능인가?
4. `demo_rules` 실행을 Ollama 추론 시험으로 설명할 수 있는가?

답은 각각 ‘아니다’, ‘추가 근거가 필요하다’, ‘아니다’, ‘아니다’다. 이후 장의 기능 설명도 이 구분을 유지한다.

## 명령어 해설

`Set-Location`과 `cd`는 작업 위치를 바꾼다. `Get-Item`과 `ls`는 지정한 소스 파일의 존재를 확인한다. `--version`은 실행기의 버전을 출력한다. 소스 위치 확인과 실행 환경 확인을 분리하면 ‘경로 문제’와 ‘Python 설치 문제’를 구별하기 쉽다.

`py`는 Windows Python 런처다. 설치 형태에 따라 없을 수 있다. 그런 경우 `python --version`을 확인하고 다음 장의 가상환경 생성 명령도 해당 실행기로 바꾼다.

## 결과 확인

완료 기준은 지정한 소스 파일을 찾고 두 모듈의 입력·저장·출력 경로를 자신의 문장으로 설명하는 것이다. 현재 환경에서 처리된 이벤트 수나 실제 공격 탐지 건수는 이 장의 결과가 아니다.

[실습 화면 삽입: 두 프로젝트의 소스 파일 트리. `logs/`, `data/`, `.env`, 기존 보고서 내용은 펼치지 않은 상태로 촬영한다.]

## 오류 해결

| 증상 | 확인할 점 |
|---|---|
| `D:\ai_soc`를 찾을 수 없음 | 수업 배포본을 받은 실제 위치 확인. 다운로드 URL은 현재 근거에 없어 [검증 필요] |
| Python 명령이 없음 | Python 3.11 이상 설치 및 새 터미널에서 재확인 |
| Hermes에 README가 없음 | 현재 분석 범위에는 별도 README가 없으므로 세 소스를 직접 근거로 사용 |
| ‘503 passed’를 현재 결과로 오해 | `docs/STATUS.md`의 과거 검증 기록임을 표시 |

## 장 요약

Hermes는 웹 접근 관측을 모으고 수치로 설명한다. AI Agent는 Wazuh 관측과 통계를 바탕으로 판단을 기록한다. 개별 로그 연동은 구현되어 있고, 40개 지표 직접 전달과 통합 버전 회귀·부하 검증은 남아 있다. 앞으로의 실습은 합성 자료로 재현 가능한 동작을 확인하는 데서 시작한다.

복습: ‘높은 Wazuh 레벨’과 ‘공격 분류’가 서로 다른 지표인 이유를 세 문장으로 설명하자.

## 근거

- Hermes: `collect.py`, `analyze.py`, `stats.py`
- AI Agent: `README.md`, `ai_soc/models.py`, `docs/ARCHITECTURE.md`, `docs/STATUS.md`
