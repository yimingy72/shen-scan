#!/bin/bash
set -eu
export PATH=/tmp/shen-tools/go/bin:$PATH GOMAXPROCS=2 GOMEMLIMIT=1500MiB
project=/var/lib/orca/orca/workspaces/shen-scan/obscura
pgbin=/tmp/wbvenv/lib/python3.12/site-packages/pgserver/pginstall/bin
pgdir=$(mktemp -d /tmp/shen-obscura-pg.XXXXXX)
cleanup() { "$pgbin/pg_ctl" -D "$pgdir/data" -m fast -w stop >/dev/null 2>&1 || true; }
trap cleanup EXIT
"$pgbin/initdb" -D "$pgdir/data" --auth=trust --username=obscura --no-locale > "$pgdir/init.log"
pgport=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
"$pgbin/pg_ctl" -D "$pgdir/data" -l "$pgdir/server.log" -o "-h 127.0.0.1 -p $pgport -k $pgdir" -w start
export CONTROL_TEST_DATABASE_URL="postgres://obscura@127.0.0.1:$pgport/postgres?sslmode=disable"
cd "$project"
go test -p=1 ./internal/control -run '^(TestPostgresRuntimeCapabilityHeartbeat)$' -count=1 -v
