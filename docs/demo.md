# 발표용 진행표

일반 사용자로 프로젝트 루트에서 `make && PAUSE=1 scripts/demo.sh`를 실행한다. `Press Enter to continue`가 표시될 때마다 Enter를 누른다. 전체 자동 진행은 `scripts/demo.sh`를 사용한다.

1. 파일 두 개, 변경 0건, WATCHING과 LOW를 확인한다. 감시 자식과 분석 부모가 분리돼 있다.
2. PermitRootLogin이 no에서 yes로 변했다. SSH-10과 HIGH를 가리킨다.
3. PasswordAuthentication도 yes가 됐다. 같은 파일에서 직전값과 비교하고 SSH-11이 CRITICAL을 부여한다.
4. 가상 미끼 파일을 읽고 수정하고 삭제한다. 세 종류의 HIGH는 조사 단서다.
5. 검토 목록에서 이전 버전의 STALE과 최신 PENDING을 비교한다. 승인 뒤 Baseline과 Observed가 모두 CRITICAL인 이유를 설명한다.
6. 출력된 경로의 report.md에서 UID, 사유, 승인 버전 해시를 보여준다.
7. SIGINT 후 STOP 통계와 `PASS Watcher stopped and control FIFO removed`를 확인한다.

주석만 변경하면 `Settings unchanged · No new risk`가 표시되고 위험도는 기존 수준을 유지한다. 상세 로그에는 SSH-SAME이 붙는다. 지원하지 않는 Match를 추가하면 UNKNOWN이다. 이 사례들은 make test로 재현할 수 있다.

자동 진행 시 기본 10초 안에 3~4단계가 끝나면 CORRELATION 경고가 한 건 더 보인다. 보고서에서 PAT-SSH-DECOY와 관련 ID를 확인한다. 발표 중 오래 멈춰 시간 창을 넘기면 이 추가 경고는 발생하지 않는다.
