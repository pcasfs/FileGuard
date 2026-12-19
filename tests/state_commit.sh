#!/usr/bin/env bash
set -euo pipefail
root=$PWD
fg=$root/fileguard
driver=$root/.run-state-driver
work=$(mktemp -d "$root/.run-state-test.XXXXXX")
pid=
cleanup_state_test() {
    if [[ -n $pid ]]; then
        kill -KILL "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    cd "$root"
    rm -rf -- "$work"
}
trap cleanup_state_test EXIT
cd "$work"
mkdir box
printf 'old\n' >box/settings
"$fg" init box
printf 'new\n' >box/settings
"$fg" check box --verbose >changed.log
id=$(awk '/^EVT-[0-9]+ / && /PENDING$/ {print $1}' changed.log)
test -n "$id"
cp .fileguard/state state.before

"$driver" approve "$id" --reason "Interrupted test approval" >interrupted.log 2>&1 &
pid=$!
for ((n=0;n<150;n++)); do
    if awk '/^State:/ && $2 == "T" {found=1} END {exit !found}' "/proc/$pid/status"; then
        break
    fi
    kill -0 "$pid" 2>/dev/null || { cat interrupted.log; exit 1; }
    sleep .02
done
test "$n" -lt 150
shopt -s nullglob
temporary=(.fileguard/state.??????)
test "${#temporary[@]}" -eq 1
test -s "${temporary[0]}"
cmp .fileguard/state state.before

kill -KILL "$pid"
status=0
wait "$pid" 2>/dev/null || status=$?
pid=
test "$status" -eq 137
cmp .fileguard/state state.before
"$fg" show "$id" | grep 'PENDING'
"$fg" check box | grep 'changes=1'
"$fg" approve "$id" --reason "Retried test approval" | grep 'APPROVED'
"$fg" check box | grep 'changes=0'
printf 'PASS TEST-08 interrupted approval preserves state before rename\n'
