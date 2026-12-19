#!/usr/bin/env bash
set -euo pipefail
fg=${FG:-$PWD/fileguard}
driver=$PWD/.run-race-driver
tmp=$(mktemp -d "$PWD/.run-test.XXXXXX")
trap 'cd /; rm -rf -- "$tmp"' EXIT
cd "$tmp"
mkdir -p box/sub
echo abc > box/sub/a
"$fg" init box
"$fg" check box | grep 'changes=0'
echo def > box/sub/a
"$fg" check box --verbose | grep 'MODIFY sub/a'
echo "PASS TC-01 and integrity"
waitfor() {
    for i in {1..150}; do
        if grep -q "$1" "$2"; then return; fi
        sleep .02
    done
    cat "$2"; exit 1
}
start() {
    "$fg" watch box "$@" >watch.log 2>&1 &
    pid=$!
    trap 'kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; cd /; rm -rf -- "$tmp"' EXIT
    waitfor WATCHING watch.log
    child=$(cat "/proc/$pid/task/$pid/children" | tr -d ' ')
    test -n "$child"
}
stop() {
    kill -INT "$pid"
    wait "$pid"
    test ! -e "/proc/$child"
    test ! -e .fileguard/control
    grep STOP watch.log
    trap 'cd /; rm -rf -- "$tmp"' EXIT
}
start --verbose
"$fg" status | grep WATCHING
if "$fg" watch box; then exit 1; fi
mkdir -p box/new/sub
echo test > box/new/sub/b
waitfor 'CREATE new/sub/b' watch.log
stop
echo "PASS TC-10 TC-11 IPC"
ssh=box/sshd_config
config() {
    printf 'PermitRootLogin %s\nPasswordAuthentication %s\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n' "$1" "$2" > "$ssh"
}
config no no
"$fg" check box | grep LOW
config yes no
"$fg" check box > result
grep 'PermitRootLogin: no -> yes' result
grep HIGH result
grep SSH-10 result
echo '# demo' >> "$ssh"
"$fg" check box --verbose | grep 'no policy change'
config yes yes
"$fg" check box | grep CRITICAL
config no no
"$fg" check box --verbose | grep IMPROVED
for unsupported in 'Include extra' 'Match User joe' 'PermitRootLogin no'; do
    config no no
    echo "$unsupported" >> "$ssh"
    "$fg" check box | grep UNKNOWN
done
echo "PASS TC-02..05 TC-14"
latest() {
    "$fg" review > events
    awk -v p="$1" '/^EVT-/ && $5==p {id=$1} END {if(!id) exit 1; print id}' events
}
config yes yes
"$fg" check box >result
id=$(latest sshd_config)
"$fg" approve "$id" --reason "demo approval" | grep APPROVED
"$fg" show "$id" --verbose | grep 'reason=demo approval'
"$fg" show "$id" | grep 'Decision reason: demo approval'
"$fg" status | grep 'Baseline sshd_config .*CRITICAL'
config no no
"$fg" check box >result
id=$(latest sshd_config)
config yes no
if "$fg" approve "$id" --reason outdated; then exit 1; fi
"$fg" show "$id" | grep STALE
"$fg" check box >result
"$fg" reject "$(latest sshd_config)" --reason unexpected | grep REJECTED
"$fg" status | grep 'Baseline sshd_config .*CRITICAL'
start --verbose
config no no
waitfor IMPROVED watch.log
"$fg" approve "$(latest sshd_config)" --reason maintenance | grep APPROVED
"$fg" status | grep 'Baseline sshd_config .*LOW'
stop
echo "PASS TC-06 TC-07 rejection and live approval"
mkdir -p box/private
bait=box/private/admin_credentials.txt
echo FICTIONAL > "$bait"
"$fg" check box --verbose | grep 'DECOY MODIFIED'
start --verbose
echo another > box/new/other
waitfor 'CREATE new/other' watch.log
sleep .1
if grep -q 'DECOY READ' watch.log; then exit 1; fi
cat "$bait" >/dev/null
waitfor 'DECOY READ' watch.log
echo MARKER >> "$bait"
waitfor 'DECOY MODIFIED' watch.log
rm "$bait"
waitfor 'DECOY DELETED' watch.log
grep 'HIGH.*DECOY' watch.log
stop
echo "PASS TC-08 decoy self-read/read/write/delete"
"$fg" report --output report.md
grep 'demo approval' report.md
grep 'DECOY DELETED' report.md
grep -F '# FileGuard audit report' report.md
grep -F '## Event history' report.md
grep -F 'Decoy file read' report.md
grep -F 'Decoy file modified' report.md
grep -F 'Decoy file deleted' report.md
grep -Fq 'Reason: Activity detected on a protected decoy file.' report.md
grep -Fq 'Action: Investigate the users and processes involved.' report.md
grep -Fq 'Decision: REJECTED' report.md
grep -Fq 'Decision: APPROVED' report.md
grep -Fq 'Current policy: root login allowed, password authentication allowed' report.md
"$fg" help | grep -F 'Show temporary files, all settings, and detailed scan results.'
grep 'sha256=' report.md >/dev/null
if "$fg" report --output report.md; then exit 1; fi
echo 'PASS report'
if "$fg" bogus 2>err; then exit 1; fi
grep Usage err
if "$fg" check missing; then exit 1; fi
if "$fg" approve EVT-0001 --reason ' '; then exit 1; fi
ln -s ../report.md box/link
"$fg" check box --verbose >result
if grep -q 'CREATE link' result; then exit 1; fi
unlink box/link
chmod 000 box/sub/a
if (( UID != 0 )); then
    if "$fg" check box --verbose >result 2>err; then exit 1; fi
    grep 'Permission denied' .fileguard/errors.log
    if grep 'DELETE sub/a' result; then exit 1; fi
    echo 'PASS TC-09'
else
    echo 'SKIP TC-09 root'
fi
chmod 640 box/sub/a
"$fg" check box --verbose | grep 'CHMOD sub/a'
mv box/sub/a box/sub/renamed
"$fg" check box --verbose > result
grep 'MOVE_FROM sub/a' result
grep 'MOVE_TO sub/renamed' result
start --verbose
printf 'PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords no\nPubkeyAuthentication yes\n' > replacement
mv replacement "$ssh"
waitfor 'CRITICAL.*REPLACE sshd_config' watch.log
echo '# comment' >> "$ssh"
waitfor 'no policy change' watch.log
"$fg" report --output live.md
grep 'REPLACE sshd_config' live.md
kill -TERM "$pid"
wait "$pid"
test ! -e .fileguard/control
test ! -e "/proc/$child"
trap 'cd /; rm -rf -- "$tmp"' EXIT
cp .fileguard/state backup
truncate -s 20 .fileguard/state
if "$fg" status; then exit 1; fi
mv backup .fileguard/state
"$fg" status
echo 'PASS TC-12 TC-13 corruption symlink chmod rename SIGTERM'
# 기준과 승인 결과가 정확히 일치하는지 분리된 상태에서 검증한다.
mkdir fresh
cd fresh
mkdir box
config no no
"$fg" init box
config no yes
"$fg" check box | grep 'SSH-01'
"$fg" show EVT-0001 | grep "$(sha256sum "$ssh" | cut -d' ' -f1)"
"$fg" approve EVT-0001 --reason 'test'
"$fg" check box | grep 'changes=0'
"$fg" status | grep 'Baseline .*HIGH'
echo '# PRIVATE_TEST_SENTINEL' >> "$ssh"
"$fg" check box --verbose | grep 'no policy change'
if grep -a -q PRIVATE_TEST_SENTINEL .fileguard/state; then exit 1; fi
config no no
sed -i 's/PubkeyAuthentication yes/PubkeyAuthentication no/' "$ssh"
"$fg" check box | grep MEDIUM
sed -i 's/PermitEmptyPasswords no/PermitEmptyPasswords yes/' "$ssh"
"$fg" check box | grep 'SSH-EMPTY+SSH-KEY'
config no no
sed -i 's/RootLogin no/RootLogin==no/' "$ssh"
"$fg" check box | grep UNKNOWN
start --verbose
for x in {1..12}; do "$fg" status > "status$x" & clients[x]=$!; done
for x in {1..12}; do wait "${clients[x]}"; grep -q WATCHING "status$x"; done
test -z "$(find .fileguard -name 'reply-*' -print -quit)"
kill -KILL "$child"
if wait "$pid"; then exit 1; fi
test ! -e .fileguard/control
trap 'cd /; rm -rf -- "$tmp"' EXIT
echo 'PASS exact approval, policy extensions, privacy, concurrent FIFO, watcher failure'
mkdir pattern
cd pattern
mkdir -p box/private
config no no
echo MARKER > "$bait"
"$fg" init box
config yes no
"$fg" check box >result
rm "$bait"
"$fg" check box | grep PAT-SSH-DECOY
for i in {1..21}; do
    echo "$i" >box/repeated
    "$fg" check box >result
done
"$fg" review --verbose >events
if grep -q PAT-BURST events; then exit 1; fi
for i in {1..20}; do echo demo > "box/file$i"; done
"$fg" check box --verbose | grep 'PAT-BURST.*20 distinct paths'
"$fg" review > events
id=$(awk '/CORRELATION/ {id=$1} END {print id}' events)
"$fg" approve "$id" --reason acknowledged | grep APPROVED
"$fg" status | grep 'Baseline sshd_config .*LOW'
echo 'PASS pattern distinct paths, order and acknowledgment'
# 커널 설정은 읽기만 한다. 서로 다른 MODIFY와 CLOSE_WRITE를 번갈아 큐에 쌓는다.
limit=$(cat /proc/sys/fs/inotify/max_queued_events)
if (( limit <= 65536 )); then
    start --verbose
    kill -STOP "$child"
    trap 'kill -CONT "$child" 2>/dev/null || true; kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; cd /; rm -rf -- "$tmp"' EXIT
    for ((k=0; k<limit+1; k++)); do echo x >>box/load; done
    echo final >box/last
    kill -CONT "$child"
    waitfor IN_Q_OVERFLOW watch.log
    waitfor 'CREATE last' watch.log
    grep IN_Q_OVERFLOW .fileguard/errors.log
    echo again >box/after
    waitfor 'CREATE after' watch.log
    stop
    echo "PASS real IN_Q_OVERFLOW (limit=$limit), rescan and recovery"
else
    echo "SKIP large queue $limit"
fi
# 체크섬 오류와 경로 교체는 신뢰하지 않는다.
cp .fileguard/state pristine
printf '\001' | dd of=.fileguard/state bs=1 seek=128 conv=notrunc status=none
if "$fg" status; then exit 1; fi
mv .fileguard/state corrupted
ln -s ../pristine .fileguard/state
if "$fg" status; then exit 1; fi
unlink .fileguard/state
mv pristine .fileguard/state
"$fg" status | grep OFFLINE
echo 'PASS checksum and state symlink'

# 기본 화면과 상세 로그의 차이는 출력에만 있어야 한다.
mkdir ui
cd ui
mkdir box
config yes yes
echo tracked > box/important.tmp
"$fg" init box
start
echo staged >box/sedzCCxQ7
echo visible >>box/important.tmp
waitfor 'Target: important.tmp' watch.log
mv box/sedzCCxQ7 box/ordinary
waitfor 'Target: ordinary' watch.log
echo '# comment only' >> "$ssh"
waitfor 'Existing SSH policy violation persists' watch.log
waitfor 'Settings unchanged · No new risk' watch.log
grep 'root login allowed, password authentication allowed' watch.log
if grep -E 'sedzCCxQ7|files=| -> |increased risk' watch.log; then exit 1; fi
"$fg" review >compact
if grep 'sedzCCxQ7' compact; then exit 1; fi
"$fg" review --verbose >detail
grep 'CREATE sedzCCxQ7' detail
grep 'MOVE_FROM sedzCCxQ7' detail
grep 'PermitRootLogin: yes -> yes' detail
"$fg" report --output history.md
grep 'MOVE_FROM sedzCCxQ7' history.md
id=$(latest sshd_config)
"$fg" show "$id" | grep 'No new risk'
"$fg" --verbose show "$id" | grep 'PubkeyAuthentication: yes -> yes'
stop
"$fg" --verbose review >offline
cmp detail offline
config no yes
"$fg" check box >safer
grep 'HIGH.*SSH security improved · Risk remains' safer
grep 'PermitRootLogin: yes -> no' safer
if grep 'PasswordAuthentication:' safer; then exit 1; fi
config yes yes
"$fg" check box >worse
grep 'CRITICAL.*increased risk' worse
grep -F 'SSH configuration change increased risk' worse
grep 'Action: Review the affected SSH settings against your access policy.' worse
config yes no
"$fg" check box >/dev/null
config no yes
"$fg" check box | grep 'SSH security improved in some areas · Risk increased in others'
echo 'Include extra' >> "$ssh"
"$fg" check box >unknown
grep 'UNKNOWN.*SSH policy assessment inconclusive' unknown
grep 'Settings comparison unavailable' unknown
grep -F 'Reason: Missing values, duplicate directives, or unsupported syntax.' unknown
grep -F 'Action: Review the configuration file and its change history.' unknown
echo 'PASS English summary, verbose IPC, retained temp events and risk direction'

# 읽는 도중 실제 rename/unlink/쓰기. 실패한 목록의 일부가 이력에 섞이면 안 된다.
mkdir "$tmp/race"
cd "$tmp/race"
mkdir box
config no no
victim=box/sedCx24Nn
echo original >"$victim"
"$fg" init box
cp .fileguard/state before
config yes yes
if FG_TEST_RACE=busy "$driver" check box --verbose >result 2>errors; then exit 1; fi
test "$(grep -c '^Scan retry ' errors)" -eq 4
test "$(grep -c 'scan incomplete' errors)" -eq 1
grep 'scan incomplete (sedCx24Nn, attempt 5)' errors
cmp .fileguard/state before
test ! -s result
"$fg" status | grep 'events=0'
echo replacement >replacement
FG_TEST_RACE=replace "$driver" check box --verbose >result 2>errors
grep '^Scan retry 1/4' errors
grep 'REPLACE sedCx24Nn' result
grep 'CRITICAL.*sshd_config' result
if grep -E '(DELETE|MOVE_FROM) ' result; then exit 1; fi
"$fg" status | grep 'Baseline sshd_config .*LOW'
"$fg" status | grep 'Observed sshd_config .*CRITICAL'
FG_TEST_RACE=move "$driver" check box --verbose >result 2>errors
grep '^Scan retry 1/4' errors
grep 'MOVE_FROM sedCx24Nn' result
grep 'MOVE_TO moved' result
if grep 'DELETE ' result; then exit 1; fi
mv box/moved "$victim"
"$fg" check box >/dev/null
FG_TEST_RACE=remove "$driver" check box --verbose >result 2>errors
grep '^Scan retry 1/4' errors
test "$(grep -c 'DELETE sedCx24Nn' result)" -eq 1
"$fg" check box --verbose >result
if grep '^EVT-' result; then exit 1; fi
echo 'PASS bounded retry, unchanged state on failure, replace/move/delete during read'

echo restored >"$victim"
config no no
FG_TEST_RACE=delayed "$driver" watch box --verbose >watch.log 2>&1 &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; cd /; rm -rf -- "$tmp"' EXIT
waitfor WATCHING watch.log
child=$(tr -d ' ' <"/proc/$pid/task/$pid/children")
test -n "$child"
test "$(grep -c 'scan incomplete' watch.log)" -eq 1
grep 'LOW.*sshd_config' watch.log
stop
grep 'STOP scans=2 ' watch.log
echo 'PASS scheduled recovery without another filesystem notification'

# 매 교체가 관측될 때까지 기다리는 경우와 빠르게 연속 실행하는 경우를 구분한다.
mkdir "$tmp/sed"
cd "$tmp/sed"
mkdir -p box/etc/ssh
ssh=box/etc/ssh/sshd_config
config no no
"$fg" init box
start
for i in {1..20}; do
    if (( i%2 )); then value=yes; else value=no; fi
    sed -i "s/^PermitRootLogin .*/PermitRootLogin $value/" "$ssh"
    for k in {1..150}; do
        if [[ $(grep -c 'PermitRootLogin: .* -> ' watch.log) == "$i" ]]; then break; fi
        sleep .02
    done
    test "$(grep -c 'PermitRootLogin: .* -> ' watch.log)" -eq "$i"
    grep 'PermitRootLogin: .* -> ' watch.log | tail -1 | grep -q -- "-> $value$"
done
# 먼저 실제 연속 편집에서 최종 해시를 확인한다. 검사 사이에 여러 교체가
# 합쳐지면 inode가 재사용될 수 있으므로 아래 별도 구간에서 REPLACE도 검증한다.
for i in {1..100}; do
    sed -i 's/PermitRootLogin no/PermitRootLogin yes/' "$ssh"
    sed -i 's/PermitRootLogin yes/PermitRootLogin no/' "$ssh"
done
sed -i 's/PermitEmptyPasswords no/PermitEmptyPasswords yes/' "$ssh"
waitfor 'PermitEmptyPasswords: no -> yes' watch.log
id=$(latest etc/ssh/sshd_config)
"$fg" show "$id" | grep 'Reviewed:' | grep "$(sha256sum "$ssh" | cut -d' ' -f1)"
# 직전 버전이 관측된 후 다시 교체하면 기존 inode를 재사용할 수 없다.
sed -i -e 's/PermitEmptyPasswords yes/PermitEmptyPasswords no/' \
    -e 's/PermitRootLogin no/PermitRootLogin yes/' \
    -e 's/PasswordAuthentication no/PasswordAuthentication yes/' "$ssh"
waitfor 'PasswordAuthentication: no -> yes' watch.log
"$fg" status | grep 'Observed etc/ssh/sshd_config .*CRITICAL'
"$fg" status | grep 'Baseline etc/ssh/sshd_config .*LOW'
"$fg" review --verbose >history
grep 'CRITICAL.*REPLACE etc/ssh/sshd_config' history
id=$(latest etc/ssh/sshd_config)
"$fg" show "$id" | grep 'Reviewed:' | grep "$(sha256sum "$ssh" | cut -d' ' -f1)"
if grep -E '(DELETE|MOVE_FROM) etc/ssh/sshd_config' history; then exit 1; fi
stop
if grep -E 'scan incomplete|Resource temporarily unavailable|No such file|etc/ssh/sed' watch.log; then exit 1; fi
"$fg" check box --verbose >result
if grep '^EVT-' result; then exit 1; fi
grep 'files=1 changes=1' result
echo 'PASS sed -i (20 individually observed, 201 rapid), final SSH risk and baseline'
