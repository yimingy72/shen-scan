#!/bin/bash
# Re-run from the repository with the fixed native runtime in bin/obscura,
# cached Go/Node dependencies, and Playwright-core in .cache/ui-check.
set -euo pipefail
cd "$(dirname "$0")/../../../.."
export VALIDATION_OUTPUT_DIR=$(mktemp -d "$PWD/.cache/obscura-integration-rerun.XXXXXX")
export VALIDATION_LOG_DIR="$VALIDATION_OUTPUT_DIR/logs"
export INTEGRATION_EVIDENCE_DIR="$VALIDATION_OUTPUT_DIR/artifacts"
mkdir -p "$INTEGRATION_EVIDENCE_DIR" bin
. docs/validation/obscura-integration/scripts/env.sh
segment() { bash docs/validation/obscura-integration/scripts/segment.sh "$@"; }
segment build-server go build -p=1 -o bin/server ./cmd/server
segment build-agent go build -p=1 -o bin/agent ./cmd/agent
segment build-web-probe go -C cmd/web-probe-worker build -p=1 -o "$PWD/bin/web-probe-worker" .
segment build-fingerprint go -C cmd/fingerprint-worker build -p=1 -o "$PWD/bin/fingerprint-worker" .
segment root-compile go test -p=1 ./... -run '^$'
segment web-probe-compile go -C cmd/web-probe-worker test -p=1 ./... -run '^$'
segment fingerprint-compile go -C cmd/fingerprint-worker test -p=1 ./... -run '^$'
segment pg-capability-chain bash docs/validation/obscura-integration/scripts/pg-segment.sh -run '^(TestPostgresRuntimeCapabilityHeartbeat|TestIntegrationHTTPToNucleiClosure|TestPostgresHTTPFullCheckpointClaimBudgetAndFence|TestPostgresScreenshotArtifactServing|TestPostgresWebScanOptionsDefaultsAndScreenshotIsolation)$'
python3 docs/validation/obscura-integration/scripts/chain-summary.py
segment agent go test -p=1 ./internal/agent ./internal/webevidence -run 'Test(RuntimeCapability|ChromeTasks|LegacyHelper|ScreenshotEngine|BrowserEvidence|BrowserSlot|FrozenNucleiRealHelperSwitches)' -count=1 -v
python3 - <<'PY'
import json,os
from pathlib import Path
r=Path.cwd();o=Path(os.environ['VALIDATION_OUTPUT_DIR'])
for name,target,source in [('helper','cmd/web-probe-worker/review_integration_cancel_test.go','docs/validation/obscura/round2-fixes/helper-review_test.go.txt'),('control','internal/control/review_round3_contract_test.go','docs/validation/obscura-integration/probes/control-contract_test.go.txt')]:
 (o/(name+'-overlay.json')).write_text(json.dumps({'Replace':{str(r/target):str(r/source)}}))
PY
segment pg-replacement-contract bash docs/validation/obscura-integration/scripts/pg-segment.sh -overlay="$VALIDATION_OUTPUT_DIR/control-overlay.json" -run '^TestReviewRound3CapabilityReplacementContract$'
export SCREENSHOT_TRACE=1
segment browser-key-pages go -C cmd/web-probe-worker test -p=1 -count=1 -v -run '^TestObscuraLocalScreenshot$/(chrome|obscura)/^$/(static|css-redirect)$'
segment browser-modules go -C cmd/web-probe-worker test -p=1 -count=1 -v -run '^TestObscuraModuleGate$/(chrome|obscura)/dynamic=(false|true)/(ready|budget)$'
segment browser-exception go -C cmd/web-probe-worker test -p=1 -count=1 -v -run '^TestBrowserScriptExceptionLifecycle$/(chrome|obscura)/(inline|inline-recovery)$'
segment browser-cancel go -C cmd/web-probe-worker test -p=1 -overlay="$VALIDATION_OUTPUT_DIR/helper-overlay.json" -count=1 -v -run '^(TestReviewCancelledModuleNoLateRequests|TestScreenshotQueuedCancellation|TestRendererCapabilityMatrix)$'
unset SCREENSHOT_TRACE
segment web-install npm --prefix web ci --offline
segment web-build npm --prefix web run build
segment ui-login node docs/validation/aliyun-login/ui-check.mjs
segment build-browser-harness go -C cmd/web-probe-worker test -p=1 -c -o "$PWD/bin/browser-integration.test"
export TEST_BROWSER_FIXTURE_HELPER="$PWD/docs/validation/obscura-integration/scripts/browser-helper.sh"
export INTEGRATION_UI_NODE=$(command -v node)
segment screenshot-chain bash docs/validation/obscura-integration/scripts/pg-segment.sh -run '^TestIntegrationRendererAgentControl$'
segment resources python3 docs/validation/obscura-integration/scripts/check-resources.py
python3 docs/validation/obscura-integration/scripts/source-audit.py
printf 'Evidence: %s\n' "$VALIDATION_OUTPUT_DIR"
