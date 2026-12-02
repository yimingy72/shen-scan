#!/bin/bash
set -eu
project=/var/lib/orca/orca/workspaces/shen-scan/obscura
pgbin=/tmp/wbvenv/lib/python3.12/site-packages/pgserver/pginstall/bin
pgdir=$(mktemp -d /tmp/shen-obscura-r2-fixes-pg.XXXXXX)
cleanup() {
    if [ -f "$pgdir/data/postmaster.pid" ]; then
        "$pgbin/pg_ctl" -D "$pgdir/data" -m fast -w stop
    fi
}
trap cleanup EXIT
"$pgbin/initdb" -D "$pgdir/data" --auth=trust --username=obscura_r2 --no-locale > "$pgdir/init.log"
# No TCP listener: the unique private Unix socket isolates this test cluster.
"$pgbin/pg_ctl" -D "$pgdir/data" -l "$pgdir/server.log" -o "-k $pgdir -p 25483 -c listen_addresses='' -c shared_buffers=32MB -c max_connections=20" -w start
export CONTROL_TEST_DATABASE_URL="postgres://obscura_r2@localhost/postgres?host=$pgdir&port=25483&sslmode=disable"
export PATH=/tmp/shen-tools/go/bin:/usr/bin:/bin
export GOMAXPROCS=2 GOMEMLIMIT=1500MiB
cd "$project"
go test -p=1 ./internal/control "$@"
