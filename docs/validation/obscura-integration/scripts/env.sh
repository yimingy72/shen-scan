export PATH=/var/lib/orca/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/bin:/var/lib/orca/.local/share/pi-node/node-v22.23.5-linux-x64/bin:/usr/bin:/bin
export GOMAXPROCS=2 GOMEMLIMIT=1500MiB
export OBSCURA_TEST_LAUNCHER="$PWD/bin/obscura/launch.py"
export TEST_WEB_PROBE_BINARY="$PWD/bin/web-probe-worker"
export TEST_FINGERPRINT_BINARY="$PWD/bin/fingerprint-worker"
export FINGERPRINT_CHECKER_BINARY="$TEST_FINGERPRINT_BINARY"
export NUCLEI_TEST_BINARY=/tmp/shen-nuclei-review-bin/nuclei
export INTEGRATION_EVIDENCE_DIR="${INTEGRATION_EVIDENCE_DIR:-$PWD/docs/validation/obscura-integration/artifacts}"
export HTTP_FROZEN_RULES_OUTPUT="$INTEGRATION_EVIDENCE_DIR/frozen-http-rules.json"
