# Hermes와 AI SOC 통합

## 구성
- hermes/collect.py: Apache 로그 수집 및 SQLite 저장
- hermes/stats.py: IP별 40개 통계 지표 생성
- hermes/analyze.py: 로컬 접근 로그 집계
- ai_soc/hermes_sync.py: 신규 로그 동기화 및 분석 큐 등록
- ai_soc/hermes_queue_worker.py: 대기 분석 작업 1건 처리

Hermes의 40개 지표 JSON을 Agent에 직접 전달하지는 않는다.
Agent는 가져온 이벤트로 자체 통계를 계산한다.

## 실행 방법
저장소 루트에서 실행한다. Python 환경과 Agent 설정은 README를 따른다.
DATA_SOURCE=file로 설정하고 Agent DB를 먼저 초기화한다.
Ollama 주소와 모델 설정도 필요하다.
수집에는 Docker 접근 권한과 kt66-web 컨테이너가 필요하다.

```bash
python3 hermes/collect.py
export HERMES_DB_PATH="$PWD/hermes/data/events.db"
.venv/bin/python -m ai_soc.hermes_sync
.venv/bin/python -m ai_soc.hermes_queue_worker
```

기존 운영 DB는 HERMES_DB_PATH에 해당 절대경로를 지정한다.
미지정 시 /home/server/kt66/hermes/data/events.db를 사용한다.
cron은 별도로 등록하며, 기존 수집 작업을 중복 등록하지 않는다.

## 현재 제한
- 동기화 시 실제 로그 전체를 조회한다.
- 이벤트 저장 후 큐 등록 실패 시 누락 작업을 별도로 확인해야 한다.
- 작업 처리기는 Hermes 외의 대기 작업도 처리할 수 있다.
- 실제 로그, DB, 비밀 설정과 백업 파일은 Git에 포함하지 않는다.
