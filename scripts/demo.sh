#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
make -s -C "$root" fileguard
fg=$root/fileguard
dir=$("$root/scripts/setup_demo.sh")
cd "$dir"
ssh=sandbox/etc/ssh/sshd_config
bait=sandbox/private/admin_credentials.txt
step() {
    printf '\n=== %s ===\n' "$1"
    if [[ ${PAUSE:-0} == 1 ]]; then read -rp 'Press Enter to continue ' _; fi
}
await_event() {
    for i in {1..250}; do
        if grep -q "$1" watch.log; then return; fi
        sleep .02
    done
    cat watch.log
    exit 1
}
show_latest() {
    "$fg" review > list.txt
    id=$(awk -v pattern="$1" '/^EVT-/ && $0 ~ pattern {id=$1} END{print id}' list.txt)
    "$fg" show "$id"
}
step '1. Create the sandbox baseline and start monitoring'
"$fg" init sandbox
"$fg" check sandbox
# 자동 시연의 이벤트 대기는 상세 로그를 사용하고 화면에는 요약만 표시한다.
"$fg" watch sandbox --verbose >watch.log 2>&1 &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
await_event WATCHING
child=$(tr -d ' ' <"/proc/$pid/task/$pid/children")
test -n "$child"
"$fg" status
step '2. Allow root login'
sed 's/PermitRootLogin no/PermitRootLogin yes/' "$ssh" > staged
mv staged "$ssh"
await_event 'HIGH.*sshd_config'
show_latest 'HIGH.*sshd_config'
step '3. Enable password authentication'
sed 's/PasswordAuthentication no/PasswordAuthentication yes/' "$ssh" > staged
mv staged "$ssh"
await_event 'CRITICAL.*sshd_config'
show_latest 'CRITICAL.*sshd_config'
critical=$id
step '4. Read, modify, and delete the decoy file'
cat "$bait" >/dev/null
await_event 'DECOY READ'
echo 'simulated edit' >> "$bait"
await_event 'DECOY MODIFIED'
rm "$bait"
await_event 'DECOY DELETED'
show_latest 'DECOY DELETED'
step '5. Approve the change and verify that the risk remains CRITICAL'
"$fg" review | grep '^EVT-'
"$fg" approve "$critical" --reason 'Authorized demo change'
"$fg" status | tee status.txt
grep -q 'Baseline .*CRITICAL' status.txt
step '6. Save the audit report'
"$fg" report --output report.md
grep -q 'Authorized demo change' report.md
echo "$dir/report.md"
step '7. Send SIGINT (Ctrl+C) and verify cleanup'
kill -INT "$pid"
wait "$pid"
trap - EXIT
test ! -e .fileguard/control
test ! -e "/proc/$child"
grep STOP watch.log
echo 'PASS Watcher stopped and control FIFO removed'
