# FileGuard

Linux에서 파일 변경을 감지하고 SSH 설정 네 항목의 의미와 조합을 평가하는 C 학부 프로젝트입니다. 승인한 변경이 위험한 경우에도 정책 경고를 유지합니다. 실제 서버 설정을 수정하거나 데몬에 적용하지 않습니다.

## 구조와 실행 환경

감시 자식이 Linux inotify 알림을 익명 pipe로 보냅니다. 분석 부모는 변경을 SHA-256과 SSH 정책으로 해석해 상태 파일에 남깁니다. 별도 관리자 CLI는 감시 중 Named FIFO를 통해 검토 명령을 실행합니다. Baseline은 승인된 상태이고 Observed는 최근 성공한 검사에서 관측한 상태입니다.

```text
sandbox → inotify → 감시 자식 → 익명 pipe → 분석 부모 → .fileguard/state
                                                ↕
                                           Named FIFO
                                                ↕
                                            관리자 CLI
```

```text
src/ · include/    C11 구현과 공용 구조체
config/           SSH 정책과 미끼·패턴 설정
sandbox/          가상 SSH 설정 및 미끼 파일
scripts/ · tests/ 시연, 성능 측정, 자동 회귀 테스트
docs/ · slides/   제출 문서, UML, 검증 결과와 발표자료
```

최종 검증 환경은 WSL2 Ubuntu 24.04.1 LTS, Linux 5.15.167.4, GCC 13.3.0, OpenSSL 3.0.13입니다.

## 빠른 시작

Linux 5.6 이상, /proc, GCC 또는 호환 C 컴파일러, Make, OpenSSL 개발 헤더가 필요합니다. Ubuntu에서는 필요할 때 아래 패키지를 설치합니다. Python 3는 성능 측정용입니다. 실행과 테스트에는 일반 계정을 권장합니다.

```bash
sudo apt install build-essential libssl-dev python3
make
make test
scripts/demo.sh
```

직접 파일을 변경하며 경고를 확인하려면 터미널 두 개를 열고 `./scripts/setup_manual_demo.sh`를 실행하세요. [수동 시연 안내](MANUAL_DEMO.md)에 각 터미널의 명령과 예상 결과가 있습니다.

발표 시 `PAUSE=1 scripts/demo.sh`로 단계마다 Enter를 기다립니다. 매번 프로젝트 안에 새 `.run-demo.*` 폴더를 만들고 보고서와 watch.log를 남깁니다. 초기 파일만 준비하려면 `scripts/setup_demo.sh`를 실행하세요. 시연용 데이터에는 가상 문자열만 들어 있습니다.

## 두 터미널 실습

일반 사용자로 두 터미널을 엽니다. 실제 /etc 경로와 SSH 서비스는 그대로 두고, 준비 스크립트가 만든 sandbox의 파일만 바꿉니다.

**터미널 A**에서 프로젝트 루트 기준 `./scripts/setup_manual_demo.sh`를 실행합니다. 이 스크립트가 두 파일의 기준을 만들고 `files=2 changes=0`을 확인합니다. 출력된 Terminal 1 명령으로 실습 폴더에 들어가 `../fileguard watch sandbox`를 시작합니다. `FileGuard WATCHING`을 확인합니다.

**터미널 B**에서 스크립트의 Terminal 2 안내에 나온 cd 명령을 실행합니다. 각 변경 명령을 한 줄씩 실행하고 터미널 A에서 해당 알림을 확인한 다음 진행합니다.

```bash
ssh=sandbox/etc/ssh/sshd_config
bait=sandbox/private/admin_credentials.txt
../fileguard status
printf '\n# Normal maintenance\n' >> "$ssh"
sed -i 's/^PermitRootLogin no$/PermitRootLogin yes/' "$ssh"
sed -i 's/^PasswordAuthentication no$/PasswordAuthentication yes/' "$ssh"
printf '# Existing policy is unchanged\n' >> "$ssh"
cat "$bait"
printf 'demo edit\n' >> "$bait"
rm -- "$bait"
```

주석 변경은 `SSH policy unchanged`, root 로그인 허용은 HIGH, 비밀번호 인증까지 허용하면 CRITICAL이다. CRITICAL 상태에 주석을 덧붙이면 `Existing SSH policy violation persists`와 `Settings unchanged · No new risk`를 확인할 수 있다. 미끼는 읽기·수정·삭제에 각각 HIGH가 출력된다.

```bash
../fileguard review
read -r -p 'Latest pending SSH event ID: ' id
../fileguard show "$id"
../fileguard approve "$id" --reason 'Authorized training change'
../fileguard status
../fileguard report --output report.md
cat report.md
```

실제 출력에서 `etc/ssh/sshd_config`의 최신 PENDING ID를 확인해 입력한다. Baseline은 승인한 버전으로 갱신되고 두 SSH 위험도는 CRITICAL로 유지된다. 미끼 등의 별도 미결 이벤트는 `reject`와 사유로 검토할 수 있다. 보고서는 감시 폴더 밖에 생성되며 기존 출력 파일을 덮어쓰지 않는다.

**설정 복구**는 실습용 SSH 파일에서 다음 순서로 실행한다. 중간에 터미널 A의 HIGH를 확인한 뒤 두 번째 명령을 실행한다.

```bash
sed -i 's/^PasswordAuthentication yes$/PasswordAuthentication no/' "$ssh"
sed -i 's/^PermitRootLogin yes$/PermitRootLogin no/' "$ssh"
../fileguard status
```

복구 직후 Observed는 LOW다. Baseline을 복구된 버전으로 옮기려면 `review`에서 새 PENDING 이벤트를 확인해 다시 승인한다. 터미널 A에서 Ctrl+C를 누른 후 터미널 B에서 아래를 확인한다.

```bash
../fileguard status
test ! -e .fileguard/control && echo 'Control FIFO removed'
```

`FileGuard STOP`, `OFFLINE`, FIFO 정리 메시지가 정상 결과다. 새 실습은 프로젝트 루트에서 준비 스크립트를 다시 실행한다. 세부 절차는 [수동 시연 가이드](MANUAL_DEMO.md)에 있다.

## 예외 상황 재현

- 프로젝트 루트에서 `./fileguard bogus`로 사용법 오류를, `./fileguard check ./missing-fileguard-sandbox`로 경로 오류를 확인한다.
- 승인 전 SSH 파일을 한 번 더 바꾸면 이전 이벤트에 대한 승인 시 STALE이 확인된다. 최신 PENDING ID를 다시 검토한다.
- `make test`는 읽기 도중 교체·이동·삭제, 권한 오류, inotify 오버플로, 연속 `sed -i`, 자식·FIFO 정리를 독립 폴더에서 재현한다. 상세 로그는 [테스트 출력](docs/test-output.txt)에 있다.

## 기본 화면과 상세 로그

CLI와 시연 스크립트, 감사 보고서의 안내 문구는 영어로 표시됩니다. 경로와 사용자가 입력한 승인·거부 사유는 원문을 보존합니다.

SSH 경고의 대괄호는 현재 정책 위험도입니다. 제목은 직전 관측과 비교해 위험이 증가했는지, 개선됐는지, 그대로인지 알려줍니다. 예를 들어 이미 CRITICAL인 파일에서 주석만 수정하면 기존 위반은 유지되지만 새 위험은 없다고 표시합니다. 해석이 어려운 경우에는 비교를 보류합니다.

```text
[CRITICAL] Existing SSH policy violation persists
  Target: etc/ssh/sshd_config  ·  Change: File modified
  Settings unchanged · No new risk
  Current policy: root login allowed, password authentication allowed
  Action: Review the affected SSH settings against your access policy.
```

```bash
./fileguard watch ./sandbox --verbose   # 일반 감시 대신 실행
./fileguard review --verbose            # 감시 중 다른 터미널에서도 사용 가능
./fileguard show EVT-0001 --verbose     # 네 설정의 전체 전후 값
./fileguard check ./sandbox --verbose   # 감시 종료 후 한 번 검사
```

기본 watch는 매번 검사 건수를 출력하지 않습니다. review는 이벤트별 한 줄 요약을 제공합니다. 기준에 없던 일반 파일 중 sed 뒤 여섯 글자가 붙은 이름, *.tmp, *.tmp.??????, 숨김 .swp/.swo 파일, ~로 끝나는 이름은 임시 파일로 추정합니다. 이 이름의 INFO 이벤트도 저장하며 상세 모드와 보고서에 포함합니다. 파일명 추정이므로 실제 파일이 숨겨질 수도 있습니다. 기준에 등록된 파일과 SSH·미끼·연속 변경 경고는 항상 표시합니다.

## 범위와 검증

이름이 sshd_config인 일반 파일에서 PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, PubkeyAuthentication의 명시적인 전역 yes/no만 분석합니다. 주석과 공백을 무시하고 Include, Match, 중복, 값 부족 등은 UNKNOWN으로 보냅니다. 정책은 수업용 예시이며 실제 sshd 적용 상태나 침해 여부를 확정할 수 없습니다. 미끼의 외부 mmap 접근과 순간적인 변경은 누락될 수 있습니다.

```bash
make clean && make
make test         # 독립 임시 폴더에서 통합 회귀 테스트
make asan         # AddressSanitizer, UndefinedBehaviorSanitizer
make bench        # CPU, RSS, 지연, 확장성, 정책 비교
```

## 최종 검증 결과

2026-12-19에 `make clean`, `make`, `make test`, `scripts/demo.sh`, `make asan`을 실행했습니다. TC-01~14와 경합·미끼·IPC·영어 출력 회귀 테스트와 저장 도중 강제 종료 테스트, 자동 시연 7단계가 통과했습니다.

| 최종 측정 | 결과 |
|---|---:|
| 원자적 교체 감지 50회 중앙값 / p95 | 4.370 / 6.694 ms |
| SSH 파싱·평가 100,000회 평균 | 546.6 ns/회 |
| 1 KiB 일반 파일 1,000개 검사 중앙값 | 9.094 ms |

측정 방법, CPU·RSS, 검증 범위와 미실행 항목은 [실험 결과](docs/results.md)에 기록했습니다.

## 제출 자료

- [사용자 시나리오](docs/FileGuard_user-scenario.md)와 [명세서](docs/FileGuard_spec.xlsx)
- [최종 보고서 PDF](docs/FileGuard_report.pdf)와 [LaTeX 원본](docs/FileGuard_report.tex)
- [최종 발표자료 PDF](slides/FileGuard_발표자료.pdf)
- [설계와 시스템 호출](docs/design.md), [발표 순서](docs/demo.md), [제출 검증 및 보고서 재현](docs/submission.md)
- 영상은 터미널 출력이 한국어였던 버전에서 촬영했습니다. 현재 `main`의 CLI, 시연 스크립트, 감사 보고서 출력은 영어입니다. [시연 동영상 (YouTube)](https://www.youtube.com/shorts/-Eb_RxlV_Ho)

## 연속 변경 탐지

config/fileguard.conf에서 window_seconds(1~86400초), distinct_files(2~1000개)를 순서대로 지정합니다. 기본값으로 10초 안에 서로 다른 경로 20개가 바뀌거나, SSH 값 변경을 관측한 뒤 10초 안에 미끼가 삭제되면 추가 HIGH 경고를 남깁니다. 승인한 상관 경고는 검토 확인으로만 기록합니다.

### 편집 도중 재검사

sed -i 등으로 파일이 교체되는 중에는 불완전한 검사 목록을 버리고 최대 네 번 다시 읽습니다. `watch --verbose ./sandbox`로 일시적인 충돌과 재시도 경로를 볼 수 있습니다. 재시도 한도를 넘기면 오류를 기록하고 감시 중에는 500 ms 후 추가 검사를 한 번 예약합니다. 반복적으로 실패하면 `.fileguard/errors.log`의 경로와 권한을 확인하세요. [재검사 설계](docs/design.md)와 [회귀 검증](docs/results.md)에 자세한 동작을 정리했습니다.
