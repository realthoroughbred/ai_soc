# 구현 및 검증 상태

## 후속 실행 확인 및 저장소 공유 (2026-10-18)

아래 개발 완료 기록 이후, 별도 실행에서 실제 Ollama 연결과 qwen3:8b 응답을 확인했습니다. 다만 근거 검증 또는 업무 승인 근거 부족으로 보류되는 분석과 도구 미호출 사례가 있어 탐지 품질 검증 완료를 의미하지 않습니다. 실제 Wazuh/AbuseIPDB 통합 검증은 남아 있습니다. 접속 주소·인증정보·실행 결과는 저장소에 포함하지 않습니다.

이 문서의 `var/verification/` 링크는 개발 PC의 로컬 검증 기록입니다. DB·로그·보고서와 함께 Git 업로드에서 제외되어 GitHub에서는 열리지 않습니다. 새 환경의 검증은 `python -m pytest -q`와 README의 샘플 실행 명령으로 재현할 수 있습니다.

## 멀티 에이전트 확장 완료 (2026-10-18, Asia/Seoul)

기존 프로젝트와 `.env`의 연결 설정·모델명을 유지하면서 요청한 P0/P1 확장을 구현했습니다. 기존 `.env`에는 없는 멀티 에이전트 설정 5개만 추가했습니다. 기본 모델은 qwen3:8b이며 기존 OLLAMA_MODEL이 우선합니다. 이전 기능과 데이터는 삭제하지 않았습니다.

| 단계 | 구현 및 검증 |
|---|---|
| P0 | 영구 큐·중복 방지·Orchestrator·로그 조사·36조건 통계·Tool Calling 위협 분석·조건부 독립 오탐 검토·별도 워커·관제 화면 |
| P0 게이트 | 기존 348개 테스트 유지, 전체 **443 passed in 47.95s** 후 P1 착수 |
| P1 | 정책 검토·로컬 승인/반려 감사·전체 실행 보고서·이력 필터/다운로드·독립 수집 스레드·Indexer 부분 수집/취소·보고서 오류 별도 복구 |
| 최종 회귀 | **503 passed in 103.92s** — [실행 로그](../var/verification/pytest_multi_agent.txt) |
| 모의 외부 통합 | Mock Ollama 도구 0회/1회·스키마·근거·timeout·검토 실패, Mock Indexer→큐→7단계→보고서, 프로세스 간 LLM 요청 직렬화 |
| 실제 로컬 시연 | CLI에서 샘플 73개 자동 처리, 영구 역할 기록 511개(조건부 검토의 skipped 포함), 통합 보고서 73쌍 |
| UI | AppTest 실제 시연 DB 조회·카드·필터·재시도·정책 승인/반려·다운로드, 임시 Streamlit `/`와 `/_stcore/health` HTTP 200 |
| 추가 확인 | `pip check`, Python 컴파일, VS Code 작업 JSON, PowerShell 실행기 구문 검증 통과. 임시 HTTP 검증 서버 종료 |

시연 DB는 `var/multi_demo/soc.db`, 보고서는 `var/multi_demo/reports/`입니다. 처리 직후 작업은 **completed 9 / deferred 32 / awaiting_approval 32 / failed 0**, 대기·실행 중은 0입니다. 분석 라벨은 정상 16 / 오탐 10 / 공격 15 / 보류 32입니다. 분석 판단과 정책 승인 대기는 서로 다른 상태입니다. 이 시연은 Python 데모이므로 실제 LLM 도구 호출은 0회이며 모델 정확도 시험이 아닙니다.

워커 재실행 시 수집 중복 73개, 신규 이벤트 0개, 신규 작업 0개, 재처리 0개를 확인했습니다. 정책 제안 32개는 모두 applied=False입니다. [실행 요약](../var/verification/multi_agent_runtime.json), [최초 워커 로그](../var/verification/multi_demo.log).

사용자가 기존 qwen3:8b 단일 Agent 연결을 확인했다는 내용을 반영했습니다. 이번 확장 개발에서는 **실제 Ollama/Wazuh/AbuseIPDB에 접속하지 않았습니다.** 외부 통합 시험과 실제 모델 판단 품질 평가는 사용자 승인 후 별도로 해야 합니다. 실제 브라우저의 픽셀 배치 검토·운영 규모 부하 시험·관리자 인증 시스템은 검증/구현 범위 밖입니다. 원격 규칙 적용·IP 차단·VMware 변경 기능은 제공하지 않습니다.

빠른 실행과 역할별 시연 순서는 [DEMO.md](../DEMO.md), 설정 관계는 [README.md](../README.md)를 참고하세요.

## 초기 단일 Agent 개발 기록

아래는 2026-10-15~16 초기 작업 기록입니다. 당시 실제 서버 접속정보는 제공되지 않았습니다.

| 단계 | 범위 | 상태 |
|---|---|---|
| P0 | 샘플 수집, 정규화, 저장, 통계, 데모 분류 | 완료: 73개 샘플 수집, 네 가지 분류, 재수집 중복 방지 확인 |
| P0 | Ollama HTTP/JSON 스키마, 오류 보류 | 모의 HTTP 테스트 통과; 실제 서버 미검증 |
| P0 | Streamlit, 보고서, CLI, README | 완료: P0 최초 통합 77 tests 통과, AppTest 및 HTTP 200 확인 |
| P1 | Indexer → 평판 → Agent → 36조건 → 경보/룰 제안 | 코드 구현 및 로컬/모의 검증 완료 |
| P1-1 | Wazuh Indexer scroll 수집/주기 수집/체크포인트 | 구현, 모의 Indexer 테스트 34개 통과. 실제 서버 미검증 |
| P1-2 | IP 평판 API / 키 없음 / 비공인 IP / TTL 캐시 | 구현, 모의 HTTP 포함 전체 197 tests 통과. 실제 API 미검증 |
| P1-3 | Ollama Tool Calling Agent / 7개 도구 / 일반 분석 fallback | 구현, Agent 44 tests 및 서비스·화면 통합 검증 통과. 실제 모델 미검증 |
| P1-4 | 36개 분석 조건 / 기준 이력 / 평판 시간 검증 | 완료: 통계·평가·Agent 87 tests 통과 |
| P1-5 | 자동 경보 / 룰 초안 / 승인·반려 기록 | 완료: 저장 계층 63 tests, XML 구조 10 tests 및 화면 승인 흐름 통과. 실제 Wazuh 적용 미검증 |

P0 후 보완: HTTP/DB 자원 정리, 안전한 모델 텍스트 표시, DST 집계, 설정 검증의 비밀값 비노출, 샘플/실제 DB 분리 검사. `evaluate --mode demo_rules`는 네 시나리오 모두 기대값과 일치(4/4). 이 값은 실제 모델 정확도가 아닙니다. 주기 수집 1회 실행과 `pip check`도 통과했습니다.

## 최종 로컬 검증 (2026-10-16, Asia/Seoul)

- `python -m pytest -q`: **348 passed in 19.20s**. [실행 로그](../var/verification/pytest.txt)
- `python -m ai_soc demo`: 73개 샘플 재수집 시 중복 73개, 거부 0개. 네 가지 분류와 JSON/Markdown 파일 생성.
- `python -m ai_soc evaluate --mode demo_rules`: 기대 시나리오 4/4 일치. 실제 모델은 실행하지 않음.
- `python -m ai_soc watch --iterations 1`: 중복 없이 한 주기 실행.
- `python -m pip check`: 의존성 충돌 없음. Python 3.13.7 / Windows `.venv`에서 검증.
- Streamlit AppTest: 화면 이동·모델 기본값·수집 후 갱신·분석·보고서 다운로드 구성·경보 확인·룰 승인 기록 검증.
- Streamlit 로컬 `/_stcore/health`와 `/`: HTTP 200 확인. 실제 브라우저 화면의 픽셀 검토는 수행하지 않음.
- 현재 데모 DB: 이벤트 73개, 경보 26개, 룰 제안 1개. 제안의 실제 적용은 모두 False. [실행 요약](../var/verification/runtime.json)

## 남은 외부 검증과 범위 밖 기능

- [ ] 실제 Wazuh 파일/Indexer에 대한 연결, 계정 권한, TLS/CA, 로그 디코더 호환성 검증
- [ ] 교수님 Ollama의 설치 모델/JSON 출력/도구 지원/실제 판단 품질 평가
- [ ] 실제 AbuseIPDB 키를 사용한 연결과 계정 제한 확인
- [ ] 제안 XML의 실습 서버 `wazuh-logtest` 검증과 관리자 별도 적용
- [ ] 6개월 운영 데이터 규모에서의 메모리·응답 시간 부하 검증

요청한 P0/P1 코드 범위는 구현했습니다. 실제 서버 검증을 구현 완료와 구분합니다. 관리자 계정 인증/역할 권한/다중 사용자 배포는 구현하지 않았으며 검토자 이름은 로컬 자기 기입 기록입니다. 실제 차단/룰 자동 적용은 요구사항에 따라 제공하지 않습니다.
