# 8장. Ollama 기반 AI 보안 위협 분석

## 학습 목표

데모 규칙과 실제 모델 요청을 구분한다. Ollama 응답을 구조화된 결과로 검증하고, 정상 응답·보류·통신 오류를 구별한다. Tool Calling이 언제 실행되었는지 이력으로 확인한다.

선수 조건: 7장의 누락 필드·조건·이벤트 시각 개념을 이해한다. 실제 모델 절차에는 별도 로컬 Ollama 준비가 필요하다.

## 핵심 개념

### 8.1 모델에게 질문하는 것과 분석을 검증하는 것

LLM은 입력된 관측을 바탕으로 설명을 생성한다. 자연스러운 문장이 나왔다고 근거가 확보된 것은 아니다. `ollama_client.py`는 구조화 응답 스키마를 사용하고 허용된 관측 근거·규칙·분류를 검증한다. 애플리케이션이 이벤트 ID·IP·분석 시각·모드를 정한다.

| 방식 | 수행 주체 | 외부 연결 | 결과 해석 |
|---|---|---|---|
| `demo_rules` | Python 규칙 | 없음 | 합성 시연 규칙 결과 |
| `ollama` | Ollama 모델 | 설정된 서버 | 검증된 구조화 판단 또는 보류 |
| `agent` | 모델과 허용 도구 | Ollama, 선택적 평판 | 도구 이력을 포함한 판단 또는 fallback·보류 |

네 분류는 정상·오탐·공격·보류다. 통신 실패를 숨겨 데모 결과로 바꾸지 않는다. 보류 라벨이라도 `status=completed`이면 모델이 근거 부족 판단을 완료한 경우일 수 있고, 오류 상태의 보류라면 분석 실행 문제다. 라벨과 실행 상태를 함께 읽는다.

### 8.2 허용된 7개 도구

| 도구 | 범위 |
|---|---|
| `get_recent_alerts` | 선택 IP·이벤트 시각 이전 최근 경보 |
| `get_ip_history` | 선택 IP의 제한된 과거 이력 |
| `calculate_ip_statistics` | 해당 IP·시각의 통계 |
| `check_ip_reputation` | 선택 IP의 현재 평판 참고 정보 |
| `get_rule_information` | 저장된 경보에서 관측된 룰 메타데이터 |
| `generate_security_report` | 메모리 안의 근거 초안 |
| `propose_detection_rule` | 검토용 룰 미리보기 |

룰 정보 도구는 실서버 전체 규칙 조회가 아니다. 보고서 도구는 최종 파일을 직접 저장하지 않는다. 셸 실행, 임의 URL 접근, 승인·배포·차단 도구도 없다. 현재 Agent는 최대 4라운드·12회 호출과 출력 크기 제한을 둔다. 실제 호출 횟수는 모델의 계획 문장이 아니라 저장된 dispatch 이력에서 확인한다.

## 실습 환경

Windows 복사본과 2장 데모 설정, 새 합성 DB를 사용한다. 로컬 Ollama 설치와 `qwen3:8b` 모델 확보는 별도 단계다. 모델 실행에 필요한 RAM·VRAM, GPU 드라이버, 응답 속도는 하드웨어별 [검증 필요]다. 프로젝트 기본 모델이라는 이유만으로 모든 PC에서 실행된다고 가정하지 않는다.

공식 참고: [Ollama Windows 다운로드](https://ollama.com/download/windows), [Quickstart](https://docs.ollama.com/quickstart), [Chat API](https://docs.ollama.com/api/chat), [Structured outputs](https://docs.ollama.com/capabilities/structured-outputs). 설치 절차와 모델 지원 상태는 출판 시 재확인한다.

## 단계별 실습

### 실습 1. 데모 기준 결과를 기록한다

```powershell
.\.venv\Scripts\python.exe -m ai_soc demo
.\.venv\Scripts\python.exe -m ai_soc evaluate --mode demo_rules
```

이 명령은 Ollama를 요청하지 않는다. 네 개의 선언된 합성 시나리오를 평가한다. 네 개 기대값이 모두 맞더라도 운영 정확도 100%로 쓰지 않는다.

### 실습 2. 로컬 Ollama를 준비한다

공식 Windows 설치 프로그램을 설치하고 새 PowerShell에서 확인한다. 아래 모델 다운로드는 인터넷 연결과 디스크 공간을 사용한다. 원고 작성 과정에서는 실행하지 않았다.

```powershell
ollama --version
ollama list
ollama pull qwen3:8b
```

이미 실행 중인 Ollama가 없다면 별도 터미널에서 `ollama serve`를 실행한다. 이미 앱이 서버를 띄웠다면 추가 실행 시 포트 충돌이 날 수 있다. 로컬 모델만 사용하고, 클라우드 모델·추가 계정 기능은 이 실습의 범위에 포함하지 않는다.

### 실습 3. 애플리케이션 연결을 확인한다

2장 데모 설정이 적용된 터미널에서 실행한다.

```powershell
$env:OLLAMA_BASE_URL = 'http://127.0.0.1:11434'
$env:OLLAMA_MODEL = 'qwen3:8b'
.\.venv\Scripts\python.exe -m ai_soc models
```

연결 상태와 모델 목록에서 지정한 태그를 확인한다. VM의 `localhost`는 Windows 호스트가 아니다. 이 장은 Windows 안의 로컬 서버를 대상으로 하므로 VM IP를 입력하지 않는다. 원격 Ollama 접근은 별도 네트워크·인증 설계가 필요한 [검증 필요] 확장이다.

### 실습 4. 실제 모델 결과를 평가한다

```powershell
.\.venv\Scripts\python.exe -m ai_soc evaluate --mode ollama --model qwen3:8b
$LASTEXITCODE
```

평가 보고서는 2장 설정 기준 `var/book_demo/reports/evaluation_ollama.json`에 생성된다. 각 사례의 `actual`, `status`, `actual_mode`, `confidence`와 완료율·혼동 행렬을 확인한다. 라벨이 기대와 같아도 오류 상태면 통과가 아니다. 모델의 불일치를 기대값으로 덮어쓰지 않는다.

### 실습 5. Agent 도구 이력을 확인한다

```powershell
.\.venv\Scripts\python.exe -m ai_soc evaluate --mode agent --model qwen3:8b
$LASTEXITCODE
```

생성된 개별 합성 보고서 또는 10장의 화면에서 `tool_trace`를 확인한다. 지원하지 않는 모델은 일반 분석 fallback 상태를 남길 수 있다. 지원 모델도 도구를 선택하지 않을 수 있다. `analysis_completed`와 실제 도구 호출 수는 별도 검증 항목이다.

평판 도구는 API 키가 없거나 문서용·사설 IP이면 외부 요청을 생략한다. 이 실습에서 API 키를 입력하거나 실제 공인 IP를 조회하지 않는다. 기존 프로젝트는 키가 설정되어 공인 IP를 분석할 때 외부 평판 조회를 수행할 수 있으므로 실데이터 확장 전에 전송 범위를 따로 검토해야 한다.

### 실제 로그 분석으로 확장할 때

사용자 제공 기록에는 Wazuh 실제 파일 수집과 Ollama 수동 분석 확인이 있다. 이번 원고의 재실행 결과는 아니다. Hermes 이벤트도 수동 분석 또는 큐의 Agent 모드로 처리할 수 있지만, HTTP 원문에서 읽은 설명과 Python이 계산해 제공한 근거를 구별한다. 모델의 자연어 설명 전체가 사실 검증되는 것은 아니므로 경로·응답 코드·계정·침해 성공 주장마다 원자료를 대조한다. 없는 인증 결과를 추론한 문장은 추가 조사 대상으로 남긴다.

공식 설치 안내는 2026-10-31에 재확인했다. 본문은 로컬 Ollama API만 사용하며 프로젝트 기본 태그는 `qwen3:8b`다. Ollama 실행 파일 버전과 모델 digest·양자화는 고정되어 있지 않아 신규 Windows에서 설치·구조화 출력·Tool Calling 재현 검증이 필요하다.

## 명령어 해설

`models`는 Ollama 상태·모델 목록을 확인한다. `evaluate`는 샘플 수집과 분석을 실행하고 평가 JSON을 저장한다. `--model`은 모델 선택이며, `analyze` 명령에는 동일한 `--model` 옵션이 없다. 개별 CLI 분석 모델은 환경변수 또는 화면 선택으로 지정한다.

`$LASTEXITCODE`는 직전 외부 프로그램의 종료코드다. 평가에서는 모든 선언 사례가 완료·일치하면 0, 미완료·불일치·오류가 있으면 1이다. 종료코드가 0이어도 실제 침해 탐지 품질이 입증된 것은 아니다.

## 결과 확인

[검증 필요] 현재 PC의 Ollama 버전, 모델 태그·양자화, JSON 출력, 도구 지원, 실제 응답·보류 원인을 기록한다. 과거 `STATUS.md`의 연결 기록을 자신의 실행 결과로 인용하지 않는다.

[실습 화면 삽입: 로컬 모델 목록, 합성 시나리오 실제 모델 결과, 도구 호출 유무와 fallback 표시. 실패·보류도 지우지 않는다.]

## 오류 해결

| 증상 | 진단 |
|---|---|
| 접속 실패 | 로컬 서버 실행·주소·포트 확인 |
| 모델 없음 | `ollama list`와 정확한 태그 대조 |
| 시간 초과 | 모델 메모리·다른 요청·응답 시간 확인. `REQUEST_TIMEOUT` 허용 범위 1~600초 |
| JSON/근거 검증 실패 | 상태와 한계 확인. 검증기를 제거하여 통과시키지 않음 |
| 도구 0회 | 모델 미지원·선택 생략·사전 거부·fallback을 이력으로 구분 |
| 실제 오탐 판단이 보류 | 현재 스키마에 업무 승인 근거가 부족할 수 있음 |

## 장 요약

Ollama 연결 확인, 모델 실행 성공, 근거에 맞는 판단, 실제 탐지 품질은 서로 다른 검증 단계다. 도구 호출도 실행 기록으로 확인해야 한다. 분석가는 잘 만들어진 설명보다 근거의 범위와 실패 상태를 먼저 읽는다.

복습: 기대 라벨이 보류인 사례에서 통신 오류로 보류가 반환되면 왜 평가 통과로 세면 안 되는가?

## 근거

- `ai_soc/ollama_client.py`, `agent.py`, `evaluation.py`, `service.py`, `prompts/analysis_system.txt`
- `tests/test_ollama.py`, `test_agent.py`, `test_evaluation.py`, `docs/STATUS.md`
