# 사용자 시나리오 — Linux 서버의 중요 파일 변조 실시간 탐지 및 위험도 분석 도구 (FileGuard)

| 항목 | 내용 |
|---|---|
| 팀명 | FileGuard |
| 팀원 (이름/학번) | FileGuard 개발자 1인 (이름·학번은 수업 제출 채널에서 제공) |
| 제출일 | 2026-12-20 (제출 예정) |
| 문서 버전 | v2 |

## 1. 프로젝트 개요

Linux 서버의 중요 설정 파일이 변경되면 관리자는 그 변경의 보안 영향을 검토해야 한다. FileGuard는 지정한 디렉토리의 기준 상태를 저장하고 Linux `inotify`와 SHA-256으로 변경을 확인하는 C CLI 도구다. SSH 설정값의 조합과 직전 관측 대비 변화를 평가하고, 승인·거부 및 미끼 파일 접근 이력을 기록한다. 위험도는 프로젝트 정책에 따른 검토 우선순위를 뜻한다.

## 2. 사용자

| 사용자 | 설명 |
|---|---|
| Linux 서버 관리자 | 감시 경로 지정, 기준 정보 생성, 실시간 변경 감시, 경고 로그 확인 |
| 개발·시험 담당자 | 테스트 디렉토리에서 정상/변경/예외 시나리오를 재현하고 결과를 검증 |

## 3. 시나리오

### SC-01. 정상 운영 중 중요 설정 파일 변경 탐지

- **사용자** — Linux 서버 관리자
- **상황** — 정상 유지보수와 위험한 SSH 설정 변경을 구별해야 한다.
- **목표** — 초기 기준을 저장하고 변경 전후 설정값과 위험도를 실시간으로 확인한다.

**진행 흐름**

1. 프로젝트 루트에서 `./scripts/setup_manual_demo.sh`로 독립 sandbox의 기준을 생성한다.
2. 터미널 1에서 스크립트가 출력한 경로로 이동해 `../fileguard watch sandbox`를 실행한다.
3. 터미널 2에서 같은 경로로 이동한다. 주석을 추가한 뒤 root 로그인과 비밀번호 인증을 순서대로 실습용 파일에서 허용한다. 조작 사이에 경고의 출력을 기다린다.
4. 감시 자식이 inotify 이벤트를 익명 pipe로 전달한다. 분석 부모의 `check`는 현재 목록과 직전 관측값을 비교하고 이벤트를 저장한다.

**실행 예시**

```bash
ssh=sandbox/etc/ssh/sshd_config
printf '\n# maintenance\n' >> "$ssh"
sed -i 's/^PermitRootLogin no$/PermitRootLogin yes/' "$ssh"
sed -i 's/^PasswordAuthentication no$/PasswordAuthentication yes/' "$ssh"
```

**결과** — 주석 변경은 `SSH policy unchanged`, root 허용은 HIGH, 두 항목 허용은 CRITICAL이다. 복합 위반 이후 주석만 추가하면 `Existing SSH policy violation persists`와 `Settings unchanged · No new risk`가 함께 표시된다.

### SC-02. 예외 상황 — 파일 교체 경쟁과 감시 종료

- **사용자** — Linux 서버 관리자와 시험 담당자
- **상황** — `sed -i`가 검사 중 임시 파일을 이동하거나 접근 권한이 없는 파일을 만난다.
- **기대 동작** — 불완전한 목록을 폐기하고 일시 오류를 재시도한다. 종료 시 자식과 FIFO를 정리한다.

**진행 흐름**

1. `make test`로 읽기 도중의 교체·이동·삭제와 반복 `sed -i`를 재현한다.
2. `EAGAIN` 또는 `ENOENT`가 발생하면 최대 네 번 재시도한다. 실패 시 관측·기준·이력을 유지한다. 권한 오류는 `.fileguard/errors.log`에 남긴다.
3. 터미널 1에서 Ctrl+C를 누른다. 종료 플래그를 확인한 부모가 감시 자식을 회수하고 제어 FIFO를 제거한다.

**실행 예시** — 터미널 2에서 종료 후 실행한다.

```bash
../fileguard status
test ! -e .fileguard/control && echo 'Control FIFO removed'
```

**결과** — `OFFLINE`과 FIFO 제거를 확인한다. 기준과 이력은 보존된다.

### SC-03. 잘못된 경로 또는 기준 정보 부재

- **사용자** — Linux 서버 관리자
- **상황** — 존재하지 않는 경로나 지원하지 않는 명령을 입력한다.
- **기대 동작** — 오류 이유 또는 사용법을 출력하고 비영 종료 코드를 반환한다.

**실행 예시** — 프로젝트 루트에서 실행한다.

```bash
./fileguard check ./missing-fileguard-sandbox
./fileguard bogus
```

**결과** — 첫 명령은 `Invalid directory`와 종료 코드 1, 둘째는 `Usage:`와 종료 코드 2를 반환한다. 기준 없이 유효한 경로를 검사하면 `state (run init first)` 오류가 발생한다.

### SC-04. 미끼 파일 활동과 관리자 변경 검토

- **사용자** — Linux 서버 관리자
- **상황** — 중요 SSH 변경 및 보호 대상으로 지정된 가상 파일의 활동을 검토한다.
- **목표** — 위험도와 승인 상태를 독립적으로 확인하고 감사 자료를 만든다.

**진행 흐름**

1. SC-01의 감시 세션에서 미끼를 읽고 수정한 뒤 삭제한다. 각 조작 후 터미널 1의 HIGH 경고를 확인한다.
2. `review`에서 SSH 경로의 최신 PENDING ID를 확인한다. 아래 `id`에 해당 값을 입력하고 `show`로 확인한다.
3. `approve`가 동일 버전을 검증하면 Baseline을 갱신한다. 승인 이후에도 CRITICAL 규칙은 적용된다. 최신 미끼 이벤트 등 별도 PENDING 건에는 `reject`와 사유를 사용할 수 있다.
4. 보고서를 sandbox 밖에 새 파일로 저장한다.

```bash
bait=sandbox/private/admin_credentials.txt
cat "$bait"
printf 'manual test\n' >> "$bait"
rm -- "$bait"
../fileguard review
read -r -p 'Pending SSH event ID: ' id
../fileguard show "$id"
../fileguard approve "$id" --reason 'Authorized manual demo change'
../fileguard status
../fileguard report --output report.md
```

**결과** — `Decoy file read`, `Decoy file modified`, `Decoy file deleted`가 기록된다. Baseline과 Observed 모두 CRITICAL로 표시되고 보고서에 결정과 사유가 포함된다. 승인하려는 버전이 달라지면 STALE로 처리한다.

## 4. 시스템 구조

### 4.1 프로세스·스레드 구성

| 프로세스/스레드 | 역할 | 생성·종료 방식 |
|---|---|---|
| 분석 부모 | 스캔, 의미·위험 분석, 승인, 상태 파일 저장 | `watch_loop` 진입, `fork`, 종료 시 `waitpid` |
| 감시 자식 | 하위 디렉토리의 inotify 알림 수집 | `watcher`, 종료 시 inotify FD 닫기 |
| 관리자 CLI | 상태·이력 조회, 승인·거부, 보고서 생성 | 별도 터미널 명령, 응답 수신 후 종료 |

### 4.2 IPC·동기화 방식

| 사용 위치 | 방식 | 사용 이유 |
|---|---|---|
| 감시 자식 → 분석 부모 | 익명 비차단 pipe | 재검사·오버플로·미끼 접근 플래그 전달 |
| 관리자 CLI ↔ 분석 부모 | `.fileguard/control`, `reply-PID` FIFO | 고정 길이 요청 및 상태·길이·텍스트 응답 |
| 상태 작성 | `flock` | 한 작업 디렉토리의 중복 감시·동시 쓰기 방지 |
| 종료 | SIGINT/SIGTERM | 종료 플래그 설정 후 정상 루프에서 정리 |

### 4.3 데이터 저장 형식

| 파일/데이터 | 형식 | 구조 |
|---|---|---|
| `config/fileguard.conf`, `config/policies.conf` | 텍스트 | 미끼 경로, 시간 창·임계치, SSH 조합 정책 |
| `.fileguard/state` | 바이너리 | 헤더, Baseline, Observed, 이벤트 배열, SHA-256 무결성 값 |
| `Version`, `Event` | C 구조체 | 메타데이터와 해시 및 SSH 네 값, 이벤트 판단과 결정 이력 |
| `.fileguard/errors.log` | 텍스트 | 시각, 경로 또는 메시지, 오류 사유 |
| `report.md` | Markdown | 기준·관측의 위험도와 전체 이력 |

### 4.4 UML — 유스케이스 다이어그램

![관리자의 FileGuard 유스케이스](images/use-case.png)

### 4.5 UML — 시퀀스 다이어그램

![감시, 분석 및 관리자 FIFO 요청 흐름](images/sequence.png)

## 5. 역할 분담

| 팀원 | 담당 |
|---|---|
| FileGuard 개발자 1인 | REQ-01~REQ-13 설계 및 검증, FEAT-01~FEAT-13 구현과 시연 |

## 6. 기타 메모

- 실제 시스템 설정 대신 프로젝트 안의 sandbox만 조작한다. 원문 SSH 파일이나 실제 인증정보를 상태 파일에 쓰지 않는다.
- 공식 템플릿의 섹션 순서와 기존 SC-01~SC-03을 유지했다. v1에서 단일 프로세스와 TSV를 구상했으며, v2에서 실제 부모·자식/FIFO 구조와 바이너리 상태 저장을 반영하고 SC-04를 추가했다.
- 자세한 명령은 [수동 시연 가이드](../MANUAL_DEMO.md), 구현 대응은 [최종 명세](FileGuard_spec.xlsx)에서 확인한다.
