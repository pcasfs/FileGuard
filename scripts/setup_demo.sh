#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
dir=$(mktemp -d "$root/.run-demo.XXXXXX")
mkdir -p "$dir/sandbox/etc/ssh" "$dir/sandbox/private"
cat > "$dir/sandbox/etc/ssh/sshd_config" <<'CONFIG'
# FileGuard demo
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
CONFIG
echo 'FICTIONAL DEMO MARKER ONLY' > "$dir/sandbox/private/admin_credentials.txt"
echo "$dir"
