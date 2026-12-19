#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
make -s -C "$root" fileguard

# 자동 시연과 같은 초기 데이터만 재사용한다. 매회 기준과 이력은 별도 폴더에 둔다.
dir=$("$root/scripts/setup_demo.sh")
cd -- "$dir"
../fileguard init sandbox
../fileguard check sandbox

printf '\nTerminal 1: Start monitoring.\n'
printf 'cd -- %q && ../fileguard watch sandbox\n' "$dir"
printf '\nTerminal 2: Once you see WATCHING, switch to the same directory.\n'
printf 'cd -- %q\n' "$dir"
printf '\nFollow the steps in MANUAL_DEMO.md in the project root.\n'
