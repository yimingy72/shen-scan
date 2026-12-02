#!/bin/sh
# Input must be a trusted build output or authenticated release bundle.
set -eu
scripts=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
binary_dir=${1:?usage: verify.sh BINARY_DIRECTORY}
cmp "$scripts/runtime.json" "$binary_dir/runtime.json"
expected=$(awk 'NR==1 {print $1}' "$binary_dir/obscura.sha256")
test "${#expected}" -eq 64
test "$(sha256sum "$binary_dir/obscura" | awk '{print $1}')" = "$expected"
test "$("$binary_dir/obscura" --version)" = 'obscura 0.2.8-shen.2'
