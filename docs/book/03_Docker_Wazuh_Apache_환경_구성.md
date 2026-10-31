# 3장. Docker·Wazuh·Apache 환경 구성

## 학습 목표

Docker, Apache, Wazuh가 담당하는 영역을 구분한다. 저장소에 없는 배포 구성을 식별하고, 신규 실습 VM에서 확인할 절차와 수용 기준을 만든다. 이 장의 설치·연결 절차는 [검증 필요]이며 기존 환경에 적용하지 않는다.

선수 조건: 2장의 별도 VM·저장 경로 구분을 이해하고 새 VM의 관리자 권한을 준비한다. 기존 서버에는 설치 명령을 적용하지 않는다.

## 핵심 개념

### 3.1 컨테이너와 로그 경로는 별개의 계약이다

Docker는 애플리케이션을 격리된 실행 단위로 구동한다. Apache는 HTTP 요청을 처리한다. 컨테이너가 실행되었다고 해서 Hermes가 기대하는 로그 파일이 생기는 것은 아니다. 이미지, 설정, 로그 형식과 파일 위치가 모두 맞아야 한다.

현재 `collect.py`는 `kt66-web`이라는 컨테이너에서 `/var/log/apache2/siem_access.log`, `/var/log/apache2/ai_access.log`, `/var/log/apache2/landing_access.log`를 읽는다. 그러나 분석한 두 프로젝트에는 이 컨테이너를 재구성할 Dockerfile·Compose 파일·Apache 가상 호스트 설정이 없다.

공식 `httpd` 이미지를 실행하는 기본 예제만으로 이 계약이 충족된다고 가정하지 않는다. 이미지별 설정·로그 배치를 확인해야 한다. 참고: [Docker 공식 httpd 이미지](https://hub.docker.com/_/httpd).

### 3.2 Wazuh 중앙 구성과 수집 대상

Wazuh의 중앙 구성에는 서버, Indexer, 대시보드가 있다. 수집 대상에는 에이전트가 설치될 수 있다. AI Agent는 Wazuh 파일 또는 Indexer의 경보를 읽으며 Wazuh 서버를 설치하거나 Apache 수집 설정을 생성하지 않는다. 참고: [Wazuh Quickstart](https://documentation.wazuh.com/current/quickstart.html).

```mermaid
flowchart LR
    A[실습 Apache] --> L[접근 로그]
    L -. 수집·디코더 설정 필요 .-> W[Wazuh 서버]
    W --> I[Wazuh Indexer]
    I --> U[Wazuh 대시보드]
    I -. 연결 검증 필요 .-> AI[AI Agent]
    L --> H[Hermes]
```

Wazuh 대시보드와 10장의 Streamlit 대시보드는 서로 다른 프로그램이다. Apache 접근 요청 한 건이 반드시 Wazuh 경보 한 건이 되는 것도 아니다.

## 실습 환경

신규 VMware Ubuntu VM을 사용한다. 기존 실습 서버를 이 장의 설치 대상으로 사용하지 않는다. 권장 기준 OS 후보는 Ubuntu 24.04 LTS이며 프로젝트에서 고정한 버전은 아니다. VMware 버전과 자원 배분은 [검증 필요]다. 설치 전에 VM 스냅샷과 네트워크 연결 범위를 수업 담당자가 정한다.

Docker 설치와 Wazuh 설치는 각각 별도 확인 단계다. Windows 합성 데모만 수행하는 독자는 이 장의 설치를 건너뛰고 7장으로 이동해도 된다.

## 단계별 실습

### 실습 1. 신규 VM의 상태를 확인한다

Ubuntu Bash:

```bash
cat /etc/os-release
uname -m
python3 --version
free -h
df -h /
```

운영체제·아키텍처·가용 자원을 학습 기록에 적는다. 이 출력에는 로그 본문이나 인증정보가 포함되지 않는다. Wazuh와 모델을 함께 실행할 때 필요한 자원은 별도 측정하며 임의의 최소 사양을 확정하지 않는다.

### 실습 2. Docker Engine을 준비한다

기존 Docker가 없고 충돌 패키지가 없는 새 VM에서만 아래 절차를 사용한다. 기존 설치가 있으면 제거 명령을 일괄 실행하지 말고 공식 문서의 전제조건부터 확인한다. 다음은 공식 APT 저장소 설치 흐름이다. 참고: [Docker Engine Ubuntu 설치](https://docs.docker.com/engine/install/ubuntu/), 확인일 2026-10-31.

```bash
sudo apt update
sudo apt install ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
```

이어서 현재 Ubuntu 코드명과 아키텍처를 확인하여 저장소 파일을 만든다. 아래 명령은 `/etc/apt/sources.list.d/docker.sources`를 작성하므로 기존 Docker 설정이 없는 신규 VM에서만 실행한다. 셸 치환 결과가 빈 문자열이면 진행하지 않는다.

```bash
. /etc/os-release
lab_codename="${UBUNTU_CODENAME:-$VERSION_CODENAME}"
lab_architecture="$(dpkg --print-architecture)"
test -n "$lab_codename"
test -n "$lab_architecture"
```

앞의 두 검사가 성공한 경우에만 다음 블록을 실행한다.

```bash
sudo tee /etc/apt/sources.list.d/docker.sources > /dev/null <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: ${lab_codename}
Components: stable
Architectures: ${lab_architecture}
Signed-By: /etc/apt/keyrings/docker.asc
EOF
```

[검증 필요] 출판 검증 VM의 코드명·아키텍처·실제 저장소 접근·패키지 버전 고정 목록. 이 절차의 성공을 원고 작성 중 확인한 것은 아니다.

```bash
sudo apt update
sudo apt install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo docker version
sudo docker run --rm hello-world
```

`hello-world`는 Docker 실행만 확인한다. Apache 로그 수집이나 Wazuh 연동 확인 결과가 아니다. Docker 권한을 해결하려고 소켓을 모든 사용자에게 쓰기 가능하도록 바꾸지 않는다.

### 실습 3. Apache 구성 계약을 작성한다

현재 자료만으로 원래 `kt66-web` 구성을 재현하는 실행 명령은 제공할 수 없다. 다음 표를 채운 배포 자료가 확보된 뒤 새 VM에서 구축한다.

| 구성 항목 | 현재 코드에서 확인되는 요구 | 추가 자료 |
|---|---|---|
| 컨테이너 이름 | `kt66-web` | 생성 명령 또는 Compose |
| 로그 경로 | `/var/log/apache2/*_access.log` 3종 | 볼륨·권한·파일 생성 설정 |
| 접근 로그 형식 | IP, `[시각]`, 요청 행, 3자리 상태 코드 | Apache LogFormat·CustomLog |
| 서비스 구분 | 파일명에서 `_access.log` 제거 | 가상 호스트와 서비스 대응 |
| 시각 | `%d/%b/%Y:%H:%M:%S %z` | 타임존·로케일 확인 |
| 노출 포트 | 소스에 없음 | 로컬 바인딩·포트 표 |
| 이미지 버전 | 소스에 없음 | 이미지 태그·digest |

실습 구성 후에는 콘텐츠 대신 상태만 검사한다. 다음 명령은 컨테이너가 존재하는 승인된 합성 실습 VM에서만 사용한다.

```bash
docker ps --format '{{.Names}}\t{{.Status}}'
docker exec kt66-web apache2ctl -t
docker exec kt66-web test -r /var/log/apache2/siem_access.log
docker exec kt66-web test -r /var/log/apache2/ai_access.log
docker exec kt66-web test -r /var/log/apache2/landing_access.log
```

`apache2ctl`의 존재는 이미지에 따라 다르다. [검증 필요] 실제 이미지의 구문 검사 명령. 로그 파일은 `cat`으로 열지 않는다. 접근 가능 여부만으로 파싱 성공을 보증할 수 없으므로 형식 검증은 4장의 합성 문자열에서 먼저 수행한다.

### 실습 4. Wazuh 배포를 준비한다

공식 Quickstart의 지원 OS·자원 표를 확인하고 선택한 버전의 설치 도구를 새 VM에 내려받는다. 설치 도구 URL의 버전은 공식 Quickstart에서 확인하고 실습 기록에 남긴다. 이번 개정에서는 설치 도구·패키지 버전을 고정하거나 실행하지 않았으므로 특정 버전의 재현을 보장하지 않는다. 출판 시 지원 상태와 재현 버전을 다시 고정한다. 설치 도구는 계정 초기화와 비밀값 출력을 동반할 수 있으므로 이 원고에서는 실행 결과나 초기 비밀번호를 수집하지 않는다.

설치와 초기 인증은 담당자가 비공개 절차로 수행한다. 독자는 설치가 끝난 합성 전용 환경에서 아래 상태만 확인한다.

```bash
systemctl is-active wazuh-manager
systemctl is-active wazuh-indexer
systemctl is-active wazuh-dashboard
```

서비스 이름과 동시 설치 구성은 [검증 필요]다. Docker 배포에는 이 명령을 그대로 적용하지 않는다. 에이전트 등록, Apache 수집 경로, 디코더·규칙 연결은 별도 검증이 끝나야 한다. 인증정보를 출력하는 보조 스크립트나 설정 파일 덤프는 실습에 포함하지 않는다.

### 실습 5. 연결 완료 기준을 정한다

Apache→Wazuh 검증에는 합성 요청의 발생 시각, 수집 위치, 적용 디코더, 경보 생성 여부, Indexer 저장 여부를 각각 기록한다. 민감한 원문은 보관하지 않는다. 경보가 생기지 않으면 ‘Apache 연결 성공’이라고 쓰지 않는다. Apache→Wazuh 전체 연결의 신규 환경 재현은 미검증이다. 기존 Wazuh `alerts.json`의 Agent 수집 확인 기록은 이 인프라 배포 전체의 재현을 뜻하지 않는다.

## 명령어 해설

`systemctl is-active`는 서비스 실행 상태를 확인한다. `test -r`는 읽기 권한을 검사하며 파일 내용을 출력하지 않는다. `docker exec`는 지정한 컨테이너 안에서 명령을 실행한다. 컨테이너 이름·내부 경로가 맞지 않으면 호스트에서 파일을 찾는 것과 다른 오류가 발생한다.

## 결과 확인

이 장의 1차 완료 기준은 Docker 자체 실행 확인과 배포 계약의 빈칸 식별이다. Apache 세 서비스와 Wazuh 연동 완료는 추가 자료 확보·재현 시험 후 판정한다.

[실습 화면 삽입: 신규 VM의 Docker 버전·합성 컨테이너 상태]

[실습 화면 삽입: 합성 환경 Wazuh 구성요소 상태. 주소·계정·인증 관련 영역을 제외한다]

## 오류 해결

| 증상 | 진단 |
|---|---|
| Docker 저장소 패키지 없음 | OS 코드명·저장소 정의·APT 갱신 확인 |
| Docker 접근 거부 | 권한과 daemon 상태 확인. 원래 Hermes 코드가 `sudo`를 붙이지 않는다는 점 확인 |
| 컨테이너 없음 | 이름과 배포 상태 확인. 비슷한 운영 컨테이너로 임의 대체 금지 |
| 로그 경로 없음 | 이미지 기본 경로와 Hermes 계약 대조 |
| Wazuh 서비스 정상이나 이벤트 없음 | 에이전트·수집 경로·디코더·룰·인덱싱을 단계별 분리 확인 |

## 장 요약

Docker 설치, Apache 로그 생성, Wazuh 수집, AI Agent 입력은 각각 검증해야 한다. 현재 저장소는 전체 인프라 배포본을 포함하지 않는다. 다음 장부터는 그 공백 때문에 학습이 멈추지 않도록 합성 데이터로 Python 처리 과정을 재현한다.

## 근거와 남은 검증

- `collect.py`의 컨테이너 이름·로그 경로·정규식
- `README.md`의 Wazuh 파일/Indexer 입력 설명
- 공식 문서: 위 링크 참조. 설치 성공 출력·서버 인증·실제 경보는 이번 원고에서 확인하지 않음
