#!/bin/bash
set -euo pipefail
. docs/validation/obscura-integration/scripts/env.sh
pgbin=/tmp/wbvenv/lib/python3.12/site-packages/pgserver/pginstall/bin
pgdir=$(mktemp -d /tmp/shen-obscura-integration-pg.XXXXXX)
cleanup() {
 if [ -f "$pgdir/data/postmaster.pid" ]; then "$pgbin/pg_ctl" -D "$pgdir/data" -m fast -w stop; fi
 test ! -f "$pgdir/data/postmaster.pid"
 printf 'PG stopped: %s\n' "$pgdir"
}
trap cleanup EXIT
"$pgbin/initdb" -D "$pgdir/data" --auth=trust --username=integration --no-locale --encoding=UTF8 > "$pgdir/init.txt"
"$pgbin/pg_ctl" -D "$pgdir/data" -l "$pgdir/server.txt" -o "-k $pgdir -p 25489 -c listen_addresses='' -c shared_buffers=32MB -c max_connections=30" -w start
export CONTROL_TEST_DATABASE_URL="postgres://integration@localhost/postgres?host=$pgdir&port=25489&sslmode=disable"
go test -p=1 -count=1 -timeout=5m -v ./internal/control "$@"
