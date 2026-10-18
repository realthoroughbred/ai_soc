# 검증 방법

멀티 에이전트 확장은 기존 348개 테스트를 유지하고, **P0 전체 443개 통과 후 P1을 진행**했습니다. 최종 전체 수치는 [STATUS.md](STATUS.md)에 기록합니다.

```powershell
.\.venv\Scripts\python.exe -m ai_soc multi-demo
.\.venv\Scripts\python.exe -m pytest -q tests/test_orchestrator.py tests/test_worker.py tests/test_control_ui.py
```

| 확장 요구사항 | 검증 |
|---|---|
| 영구 큐 | 신규 등록·재수집 중복 방지, 동시 claim, 소유권, 만료 복구, 모드 필터, 재시도 예산·이력 |
| 전문 에이전트 | 과거 동일 IP 조사, 36조건 결과 전달, 역할별 입력·출력·인계, 조건부 검토와 skipped |
| 모델·도구 | 모의 Ollama Tool Calling 0회/1회와 분석 완료 구분, 독립 오탐 검토, 합성 표식 오용 거부 |
| 요청 동시성 | 별도 Python 프로세스 간 gate, heartbeat, timeout·예외 후 소유권 해제 |
| 지속 수집 | 분석이 대기 중일 때 두 번째 수집 실행, 모의 Indexer 부분 성공·체크포인트·중복·취소·cursor 해제 |
| 정책·보고서 | 근거 범위, 반복 규칙, 미적용 XML, 원자적 승인·반려, 모든 시도 감사 보고서, 파일 실패 독립 복구 |
| 관제 | AppTest 실제 이력·필터·도구 횟수·stale heartbeat·재시도·정책 검토·안전한 다운로드·외부 요청 없음 |

`multi-demo`는 실제 저장·분석·보고서 작업을 수행하지만 LLM을 호출하지 않습니다. Mock 테스트 통과와 실제 모델 품질은 구분합니다. 이번 확장 작업 중 실제 Ollama/Wazuh/AbuseIPDB에 요청하지 않았습니다. 외부 통합 시험은 사용자 승인 후 별도로 진행합니다.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ai_soc demo
.\.venv\Scripts\python.exe -m ai_soc evaluate --mode demo_rules
.\.venv\Scripts\python.exe -m ai_soc watch --iterations 1
.\.venv\Scripts\python.exe -m pip check
```

테스트는 임시 폴더의 SQLite/보고서를 사용합니다. 외부 API는 httpx MockTransport로 대체하며 실제 서버·유료 API·VMware를 필요로 하지 않습니다. Streamlit은 공식 AppTest로 로그 선택, 분석 실행, 보고서 다운로드 구성, 화면 전환을 확인합니다. 이 검증은 실제 브라우저의 픽셀 배치나 실습 서버 연결 시험을 대신하지 않습니다.

CLI의 분석/수집/평판 오류는 종료코드 1입니다. `evaluate`는 모든 기대 사례가 완료·일치하면 0, 오류·미완료·불일치가 있으면 1이며 결과 파일은 그대로 보존합니다. `watch`는 수집 실패를 출력한 뒤 다음 주기에 다시 시도하므로 장시간 수집기 상태는 각 출력의 status를 확인하세요.

| 요구사항 | 검증 범위 |
|---|---|
| 수집 | JSONL 줄별 오류 격리, Linux/Windows/Indexer 필드, 누락·비정상 값 |
| 저장 | 재수집 중복 제거, 날짜 범위/정렬, 분석/도구 기록 영속화 |
| 통계 | 선택 시각 이후 로그 제외, 최근 창, 시간대, 빈 데이터, 6개월 기간 |
| Ollama | 네 가지 분류 응답, 스키마/근거/규칙 검증, 허위 주소, 오류 시 보류 |
| 보고서/화면 | UTF-8 파일, 경로 탈출 방지, 비신뢰 내용 표시, 버튼 실행 |
| Indexer | snapshot 페이지, 동일 시각 데이터, 10,503건, timeout/권한/한도/부분 실패 |
| 주기 수집 | 완료 시각 영속화, 실패 재시도, 중복 조회, UTC/시계 역행 |
| 평판 | 키 없음/비공인 IP 요청 금지, 응답 IP 검증, 캐시, 오류와 미확인 구분 |
| Agent | 7개 도구, 인자/범위 검증, 미래/타 IP 차단, 근거 인용, 자원 상한, 미지원 fallback |
| 36개 조건 | 빈 입력, 기준 이력 부재, 인증 순서의 IP/계정/목적지 범위, 평판 0점/unknown/과거 시각 |
| 경보/룰 | 위험도 경계, 중복/재시작, 잘못된 분석 거부, XML 검증, 단일 승인 전이·동시 검토 경쟁 |
| 검토 화면 | 공격 분석→초안 생성→다운로드 구성→경보 확인→승인 기록→재시작 후 applied=False 유지 |

`evaluate`의 기대값은 `ai_soc/evaluation.py`에 선언되어 있습니다. 모델 반환값을 기대값으로 수정하지 않습니다. 혼동 행렬은 실제 반환 라벨을 기록하고, 오류로 반환된 보류는 기대 라벨과 같더라도 통과시키지 않습니다. 야간 접속과 여러 종류의 경보는 의도만으로 정답을 확정할 수 없어 점수 집계에서 제외합니다.

실제 Ollama 연결 후에는 `evaluate --mode ollama --model <모델명>`을 실행해 `evaluation_ollama.json`과 개별 보고서를 검토하세요. 실습 데이터의 실제 정상/오탐/공격 여부는 담당자 확인과 추가 근거로 별도 라벨링해야 합니다.
