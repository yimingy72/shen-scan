#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# No production service is launched and no control credentials reach helpers.
# This switch authorizes only benchmark-owned loopback listeners and adapters.
export SHEN_BENCH_OWNED_LOCAL=1
export SHEN_GO_BIN="$(command -v "${SHEN_GO_BIN:-go}")"
export SHEN_WEB_GO_BIN="$(command -v "${SHEN_WEB_GO_BIN:-$SHEN_GO_BIN}")"
export SHEN_CHROME_BIN="$(command -v "${SHEN_CHROME_BIN:-google-chrome}")"
export SHEN_NUCLEI_BIN="$(command -v "${SHEN_NUCLEI_BIN:-nuclei}")"
if [[ -z "$SHEN_GO_BIN" || -z "$SHEN_WEB_GO_BIN" || -z "$SHEN_CHROME_BIN" || -z "$SHEN_NUCLEI_BIN" ]]; then
  echo 'Go, web-module Go, Chrome and Nuclei must be available via PATH or SHEN_*_BIN.' >&2
  exit 1
fi
mkdir -p bench/.cache/bin
"$SHEN_GO_BIN" run ./bench/prepare
export PATH="$PWD/bench/.cache/bin:$PATH"
export WEB_PROBE_BINARY="$PWD/bench/.cache/bin/owned-local-web"
export FINGERPRINT_WORKER_BINARY="$PWD/bench/.cache/bin/fingerprint-worker"
export SHEN_BENCH_SERVICE_BIN="$PWD/bench/.cache/bin/nmap"
export TEST_WEB_PROBE_BINARY="$PWD/bench/.cache/bin/web-probe-worker"
export TEST_FINGERPRINT_BINARY="$FINGERPRINT_WORKER_BINARY"

case "${1-}" in
  --race-tests)
    exec bench/.cache/bin/harness --owned-local --race-tests
    ;;
  --golden|'') ;;
  *) echo 'Usage: bench/run_benchmark.sh [--golden|--race-tests]' >&2; exit 2 ;;
esac
unshare --user --map-current-user --net --keep-caps bash -c 'set -e; ip link set lo up; export SHEN_BENCH_NETNS=1; exec "$@"' sh bench/.cache/bin/harness --owned-local --report bench/report.json
if [[ "${1-}" == '--golden' ]]; then
  # Run all absolute safety/coverage checks BEFORE replacing a golden file.
  "$SHEN_GO_BIN" run ./bench/diff_baseline.go --baseline bench/report.json --report bench/report.json
  cp bench/report.json bench/golden_baseline.json
  echo 'Golden baseline written: bench/golden_baseline.json'
elif [[ -f bench/golden_baseline.json ]]; then
  "$SHEN_GO_BIN" run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json
else
  echo 'No golden baseline: validate and create it with bench/run_benchmark.sh --golden' >&2
  exit 1
fi
