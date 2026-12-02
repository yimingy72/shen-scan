#!/bin/bash
set -uo pipefail
root=$(git rev-parse --show-toplevel)
out="${VALIDATION_LOG_DIR:-$root/docs/validation/obscura-integration/logs}"
name=$1; shift
mkdir -p "$out"
printf '%q ' "$@" > "$out/$name.command"
printf '\n' >> "$out/$name.command"
flock /tmp/shen-scan-heavy-build.lock "$@" > "$out/$name.txt" 2>&1
rc=$?
printf '%s\n' "$rc" > "$out/$name.exit"
tail -30 "$out/$name.txt"
exit "$rc"
