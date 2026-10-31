# AI SOC Analyst

Wazuh 경보와 Apache 접근 로그를 수집하고, IP별 통계와 Ollama 기반 AI 에이전트로 분석한 결과를 Streamlit 대시보드에서 확인하는 프로젝트입니다.

## 현재 진행 상황

| 기능 | 구현 및 확인 내용 |
|---|---|
| 로그 수집 | Wazuh 경보 파일 수집, Hermes의 Apache 로그 수집·SQLite 저장·중복 방지 |
| 로그 분석 | Agent의 36개 분석 조건, Hermes의 별도 IP별 40개 통계 지표 |
| AI 에이전트 | Ollama 실제 경보 분석 확인, 신규 Hermes 이벤트 큐 등록·워커 처리 구현 |
| 대시보드 | 이벤트 현황, IP별 통계, AI 분석 결과, 보고서와 작업 상태 조회 |
| 자동화 | 기존 서버에서 수집 5분·동기화 1분 주기 실행 확인 |

최초 통합 시 Wazuh 9건과 Apache 3,273건, 총 3,282건의 저장 및 대시보드 조회를 확인했습니다. 현재 건수는 실행 환경에 따라 달라집니다.

Hermes의 40개 지표 JSON 직접 연동, 통합 버전 회귀 테스트, 장시간 실행 안정성 및 탐지 정확도 검증은 남아 있습니다. 기존 503개 테스트 통과는 2026-10-18 버전의 기록입니다.

실제 IP 차단이나 Wazuh 설정 변경은 자동 실행하지 않습니다.

## 다운로드 및 데모 실행

새 Windows PC의 PowerShell 기준입니다.
Git, Python 3.11 이상과 비공개 저장소 접근 권한이 필요합니다. 아래 clone 명령은 원격에 원고 브랜치가 배포된 경우의 예시입니다. 현재 개정 작업은 로컬 `docs/ai-soc-book`에서 진행했으며 커밋·푸시하지 않았습니다. 배포본의 브랜치·태그와 접근 권한은 별도로 확인해야 합니다.

```powershell
git clone -b docs/ai-soc-book https://github.com/realthoroughbred/ai_soc.git
cd ai_soc
python -m venv .venv
$env:DATA_SOURCE = 'sample'
$env:ANALYSIS_MODE = 'demo_rules'
$env:DB_PATH = 'var/book_demo/soc.db'
$env:REPORT_DIR = 'var/book_demo/reports'
$env:SAMPLE_PATH = 'data/book_sample.jsonl'
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m ai_soc demo
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1
```

브라우저에서 http://127.0.0.1:8501 을 엽니다.

위 명령은 합성 로그 데모입니다. 실제 로그와 Ollama 분석은 별도 연결 설정이 필요합니다. 대시보드 실행만으로 자동 분석 워커가 시작되지는 않습니다.

## 실제 환경 연결

- `.env.example`을 참고해 Wazuh 로그 경로와 Ollama 주소·모델을 설정합니다.
- Hermes 실제 수집에는 Docker 접근 권한과 `kt66-web` 컨테이너가 필요합니다.
- 실제 로그·DB·비밀 설정·cron 설정은 저장소에 포함되지 않습니다.
- 새 환경의 수집·동기화·자동 분석 예약 작업은 별도로 설정해야 합니다.
- [실습서 전체 목차](docs/book/00_목차.md): 2026-10-31 통합 코드 기준 개정 원고입니다. 1~12장과 편집자 검증 체크리스트를 포함합니다.
- [12장 로그 연동 실습](docs/book/12_Hermes_로그_연동과_분석_큐_실습.md): DB 분리, 신규 이벤트 큐 등록, 1건 워커, 결과 추적과 실패 복구를 다룹니다.
- 문서 개정은 신규 환경 설치·실제 모델·운영 안정성 검증 완료를 뜻하지 않습니다. 기준 코드와 남은 검증은 [13장](docs/book/13_편집자_검토_체크리스트_및_부족한_자료.md)에 기록합니다.

## 상세 문서

- [Hermes 통합 실행 방법](docs/HERMES_INTEGRATION.md)
- [기존 상세 사용 안내](docs/README_DETAILS.md) — 이전 버전 기준이며, 현재 통합 현황은 이 README를 우선합니다.
- [36개 분석 조건](docs/CONDITIONS.md)
- [검증 기록](docs/STATUS.md)
