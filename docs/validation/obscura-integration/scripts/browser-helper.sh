#!/bin/sh
set -eu
# Invoked through Agent's sanitized environment, with no cloud credentials.
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
if [ "$1" = --capabilities ]; then
 exec "$root/bin/web-probe-worker" --capabilities
fi
test "$1" = --browser-worker
export OBSCURA_INTEGRATION_IPC=owned-local-fixture
export OBSCURA_TEST_LAUNCHER="$root/bin/obscura/launch.py"
exec "$root/bin/browser-integration.test" -test.run '^TestIntegrationBrowserIPC$'
