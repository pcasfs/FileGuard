# FileGuard 수동 시연 — 터미널 두 개로 실시간 탐지 확인하기

같은 Linux 환경에서 같은 사용자로 Bash 터미널 두 개를 연다. **터미널 1은 감시 화면으로 두고 터미널 2에서만 파일을 조작한다.** 아래 명령은 기본 정책을 사용한다. 실제 시스템의 설정과 구분하기 위해 경로는 모두 새 실습 폴더 기준이다. sudo는 필요 없다.

## 1. 터미널 1에서 준비하고 감시 시작하기

프로젝트 루트에서 한 번 실행한다.

```bash
./scripts/setup_manual_demo.sh
```

실행 파일을 빌드하고 프로젝트 안의 새 `.run-demo.XXXXXX` 폴더에 테스트용 SSH 파일과 가상 미끼를 만든다. 그 폴더에서 `../fileguard init sandbox`로 기준을 만들고 `../fileguard check sandbox`로 확인한다. `initialized files=2`와 `files=2 changes=0`이 보이면 준비가 끝났다.

**스크립트의 `Terminal 1: Start monitoring.` 아래 명령을 복사해 실행한다.** 아래 경로는 예시다. 실행할 때마다 끝 여섯 글자가 달라진다.

```bash
cd -- /path/to/FileGuard/.run-demo.ABC123 && ../fileguard watch sandbox
```

감시를 포그라운드에서 시작한다. `FileGuard WATCHING .../sandbox`가 뜰 때까지 기다린다. 이후 경고는 이 화면에 자동으로 출력된다. 감시 중에 check나 review를 반복할 필요가 없다.

### 터미널 2에서 같은 실습 폴더 열기

터미널 1의 `Terminal 2` 안내 아래에 나온 **cd 명령**을 복사한다. 준비 스크립트를 다시 실행하면 다른 폴더가 만들어진다.

```bash
cd -- /path/to/FileGuard/.run-demo.ABC123
```

아래에서 사용할 파일 경로를 지정하고 같은 감시 세션에 연결됐는지 확인한다.

```bash
ssh_file=sandbox/etc/ssh/sshd_config
bait=sandbox/private/admin_credentials.txt
../fileguard status
```

`WATCHING`, `events=0`, `Baseline`과 `Observed`의 `[LOW] SSH-00`을 확인한다. OFFLINE이면 두 터미널의 실습 경로와 감시 시작 여부를 확인한다.

## 2. 터미널 2에서 주석만 추가하기

이후에는 **각 조작을 한 번씩 실행하고 터미널 1에서 결과를 본 다음** 진행한다. 연속으로 붙여 넣으면 여러 변경이 한 번의 검사로 합쳐질 수 있다.

```bash
printf '\n# manual demo\n' >> "$ssh_file"
```

터미널 1에 `[LOW] SSH policy unchanged`와 `Settings unchanged · No new risk`가 표시된다. 바뀌지 않은 네 설정의 전후 값은 생략된다.

## 3. 터미널 2에서 root 로그인 허용하기

```bash
sed 's/^PermitRootLogin no$/PermitRootLogin yes/' "$ssh_file" > staged && mv staged "$ssh_file"
```

sed로 바꾼 내용을 감시 대상 밖의 staged에 쓰고 mv로 원본을 교체한다. 중간 파일에 대한 경고 없이 터미널 1에 `[HIGH] SSH configuration change increased risk`, `Change: File replaced`, `PermitRootLogin: no -> yes`, `SSH-10`이 표시된다.

## 4. 터미널 2에서 비밀번호 인증도 허용하기

```bash
sed 's/^PasswordAuthentication no$/PasswordAuthentication yes/' "$ssh_file" > staged && mv staged "$ssh_file"
```

두 항목이 모두 yes가 된다. 터미널 1에서 `PasswordAuthentication: no -> yes`와 `[CRITICAL]`, `SSH-11`을 확인한다. **이 SSH 이벤트의 ID를 기억한다.** 아래 순서에서는 일반적으로 EVT-0003이다.

## 5. 터미널 2에서 미끼 직접 읽기·수정·삭제하기

먼저 가상 문자열을 읽는다. 터미널 2에는 `FICTIONAL DEMO MARKER ONLY`, 터미널 1에는 `[HIGH] Decoy file read`가 나타난다.

```bash
cat "$bait"
```

테스트 문구를 한 줄 추가한다. `[HIGH] Decoy file modified`를 확인한다.

```bash
printf 'manual test\n' >> "$bait"
```

이제 실습용 미끼만 삭제한다. `[HIGH] Decoy file deleted`가 나타난다.

```bash
rm -- "$bait"
```

SSH 변경 후 10초 안에 삭제하면 `PAT-SSH-DECOY` 상관 경고가 추가될 수 있다. 천천히 진행할 때 이 추가 경고가 없어도 정상이다.

## 6. 터미널 2에서 SSH 변경 검토·승인하기

```bash
../fileguard review | grep '^EVT-'
```

이벤트 요약에서 `[CRITICAL]`, `etc/ssh/sshd_config`, `PENDING`이 함께 표시된 행을 찾는다. 앞서 변경했던 이전 버전이 STALE인 것은 정상이다. **아래 ID를 실제 목록에 맞춰 지정한다.**

```bash
id=EVT-0003
../fileguard show "$id"
```

설정 전후 값, SHA-256 및 SSH-11 규칙을 확인한다. 검토한 SSH 파일만 새 기준으로 승인한다.

```bash
../fileguard approve "$id" --reason "Authorized manual demo change"
```

`APPROVED`와 `Decision reason: Authorized manual demo change`가 출력된다. 다시 수정해 STALE이 됐다면 최신 PENDING 항목을 다시 검토한다. 미끼 삭제는 별도 이벤트로 남는다.

## 7. 터미널 2에서 승인 후 정책 상태 확인하기

```bash
../fileguard status
```

승인은 기준 버전을 갱신한다. 두 설정은 여전히 yes여서 아래와 같이 위험도가 유지된다.

```text
Baseline etc/ssh/sshd_config [CRITICAL] SSH-11
Observed etc/ssh/sshd_config [CRITICAL] SSH-11
```

## 8. 터미널 2에서 보고서 저장하고 읽기

```bash
../fileguard report --output report.md
grep -E 'CRITICAL|APPROVED|Authorized manual demo change|DECOY' report.md
```

첫 명령은 실습 폴더에 보고서를 만든다. 두 번째 명령으로 정책 위반, 승인 사유, 미끼 이력을 확인한다. 전체 보고서는 `cat report.md`로 읽는다. 기존 파일을 덮어쓰지 않으므로 다시 저장할 때는 출력 이름을 바꾼다.

## 9. 터미널 1에서 종료하고 터미널 2에서 정리 확인하기

터미널 1에서 **Ctrl+C**를 한 번 누른다. `FileGuard STOP scans=... events=...`가 출력되고 셸로 돌아오면 터미널 2에서 실행한다.

```bash
../fileguard status
test ! -e .fileguard/control && echo 'Control FIFO removed'
find .fileguard -type p
```

첫 명령은 `OFFLINE`, 두 번째는 `Control FIFO removed`를 표시한다. 마지막 명령에 출력이 없으면 남은 FIFO가 없다. 기준과 이력, 보고서는 보존된다.

## 선택 실습 — 상세 로그와 비교하기

터미널 2에서 아래 명령으로 임시 파일까지 포함한 전체 이력과 검토한 SSH 이벤트의 네 설정값을 확인할 수 있다. 감시 중에도 사용할 수 있다.

```bash
../fileguard review --verbose
../fileguard show "$id" --verbose
```

기본 감시 화면에서는 대괄호가 현재 정책 등급이고 제목은 직전 관측과 비교한 결과다. 두 설정이 모두 yes인 상태에서 주석만 추가하면 `[CRITICAL] Existing SSH policy violation persists`로 표시된다. 이 추가 실습은 승인 후에 한다. 승인 전에 파일을 수정하면 기존 ID가 STALE이 된다.

실시간으로 세부 이벤트와 매 검사 건수까지 보려면 터미널 1에서 Ctrl+C로 일반 감시를 종료한 뒤 같은 폴더에서 다음 명령으로 재시작한다.

```bash
../fileguard watch sandbox --verbose
```

## 처음부터 다시 시연하기

터미널 1이 실습 폴더에 있는 상태에서 다음 명령을 실행한다.

```bash
cd .. && ./scripts/setup_manual_demo.sh
```

새 기준과 미끼가 만들어지고 이벤트 번호가 처음부터 시작된다. 두 터미널 모두 새로 출력된 경로를 사용해 1단계부터 진행한다. 지난 보고서와 이력을 보존하기 위해 이전 폴더는 자동 삭제하지 않는다. 기존 자동 시연은 프로젝트 루트에서 `./scripts/demo.sh`로 실행한다.
