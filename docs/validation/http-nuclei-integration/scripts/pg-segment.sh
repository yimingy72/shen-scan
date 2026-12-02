#!/bin/bash
set -euo pipefail
work=/tmp/shen-http-nuclei-integration
pgbin=/tmp/wbvenv/lib/python3.12/site-packages/pgserver/pginstall/bin
export GOMAXPROCS=2
export TEST_FINGERPRINT_BINARY="$work/fingerprint-worker"
export FINGERPRINT_CHECKER_BINARY="$TEST_FINGERPRINT_BINARY"
export TEST_WEB_PROBE_BINARY="$work/web-probe-worker"
export NUCLEI_TEST_BINARY=/tmp/shen-nuclei-review-bin/nuclei
export INTEGRATION_EVIDENCE_DIR="$PWD/docs/validation/http-nuclei-integration/artifacts"
export HTTP_FROZEN_RULES_OUTPUT="$INTEGRATION_EVIDENCE_DIR/frozen-http-rules.json"
export CONTROL_TEST_DATABASE_URL='postgres://orca@127.0.0.1:45873/postgres?sslmode=disable'
mkdir -p "$INTEGRATION_EVIDENCE_DIR" "$work/pgsocket"
if [[ ! -f "$work/pgdata/PG_VERSION" ]]; then
 "$pgbin/initdb" -D "$work/pgdata" -A trust --no-locale > "$work/pg-init.log" 2>&1
fi
"$pgbin/pg_ctl" -D "$work/pgdata" -l "$work/pg-server.log" -o "-h 127.0.0.1 -p 45873 -k $work/pgsocket -c max_connections=30 -c shared_buffers=32MB" -w start > "$work/pg-start.log" 2>&1
trap '"$pgbin/pg_ctl" -D "$work/pgdata" -m fast -w stop >> "$work/pg-stop.log" 2>&1' EXIT
/tmp/shen-go-toolchain/go/bin/go test -p=1 -count=1 -timeout=6m -v ./internal/control -run "$1"
