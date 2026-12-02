#!/bin/bash
set -uo pipefail
name=$1; shift
out=/var/lib/orca/orca/workspaces/shen-scan/http-nuclei-integration/docs/validation/http-nuclei-integration
mkdir -p "$out/logs"
printf '%q ' "$@" > "$out/logs/$name.command"
printf '\n' >> "$out/logs/$name.command"
flock /tmp/shen-scan-heavy-build.lock "$@" > "$out/logs/$name.log" 2>&1
rc=$?
printf '%s\n' "$rc" > "$out/logs/$name.exit"
tail -25 "$out/logs/$name.log"
exit "$rc"
