# Permit / service Stage B — reconstruction in progress

Phase 0 merge: `7faf74e71c30faa7b22cd39c99ff3daaf576de38`.
Stage A: `ca5e0d31a4d2eb2ccc70340aea229ca6d970ba0d`.

## Round 1: correctness PASS, performance rejected

The unchanged official runner and independent judge returned PASS. Port,
core HTTP, Nuclei, DOM and extracted fingerprint consistency were all 100%;
all reported guard, HTTPS lock, rate, concurrency and admission violations were
zero. The full report and judge output are preserved in
`permit-fastpath-stage-b-round1.json` and `permit-fastpath-stage-b-round1-diff.txt`.

| Metric | Frozen golden | Round 1 |
| --- | ---: | ---: |
| Total seconds | 53.289030 | 50.289872 |
| Port wall seconds | 29.367309 | 35.267112 |
| Service wall seconds | 20.166863 | 21.809052 |
| HTTP wall seconds | 48.015627 | 48.488397 |
| PG committed row-writing transactions | 1268 | 1057 |
| Permit callbacks | 282 | 200 |
| Permit callback P95 ms | 20.000689 | 29.226368 |
| Native identified service ports | not measured | 112 / 172 |
| Adapter fallback observations | 172 adapter ports | 60 / 172 |

The immutable golden contains 1268 / 282, rather than the earlier task's quoted
1169 / 283. Overall PG writes fell 16.64%, callbacks fell 29.08%, native
identification covered 65.12%, and total speedup was 1.060x. These fail the
performance thresholds. The earlier 64x permit micro result and 13.23x real-Nmap
micro result do not establish those improvements for this official workload.
The service adapter remains the original native greeting adapter; this is not
a production Masscan or Nmap throughput measurement. PG counts cover all writes,
not just permits. Overlapping stage walls must not be added as serial durations.

Actual activation evidence: 25 service tasks created before their source port
task completed, 163 credit grants, 84 session/IP pool grants, 112 native identified
ports and 60 fallback observations. No positive port evidence was discarded.

The coordinator initially became unavailable and delegated the window decision.
The worker found no supervised workers in this Run and no other builds, tests or
load generators, then ran the prescribed command with GOMAXPROCS=1 and Go build
parallelism 1. The explicit coordinator window confirmation arrived after this
sample completed. Results and window release were immediately sent through ask;
the coordinator subsequently confirmed release and directed further reconstruction.
This is one sample, not a repeatability or production isolation certificate.

## Round 1 implementation and safety boundary

The observer now understands actual credit slot timestamps and de-duplicates
replay. The original service traffic User-Agent is configurable for the Go
prefilter so the immutable fixture classifies its real HTTP requests correctly.
Only the explicit nonsecret owned-local switch was added to scanner environment
discovery; Control/cloud credentials remain excluded and address guards remain.

Passive full-profile tasks can share rate slots only when Control advertises the
new capability. Every task retains its own claim-time whole-segment reservation,
fixed deadline and local physical-admission cap; browser and active budgets remain
scoped. Unknown crash consumption stays reserved. Checkpoints cannot advance a
passive segment, enlarge its reservation, or exceed its remaining claim budget.
Old assignments retain their previous accounting mode. The Stage A timing and
partition assumptions still apply; this does not prove arbitrary suspended-process
wire pacing or production browser firewall isolation.

## Validation before reconstruction

`GOMAXPROCS=1 go test -race -p 1 ./...` with real PostgreSQL passed: 13 tested
packages, 903 test events passed and 42 optional external-condition skips.
The independent fingerprint module passed 126 test events with two optional
external-resource skips. All skip names are retained in
`permit-fastpath-stage-b-round1-tests.json`.

The unchanged web module did not pass: browser tests require an unavailable
production isolation launcher. The encoded/decoded full-response truncation tests
also fail because the native runner omits OnResult; those failures repeated in a
separate invocation without a screenshot-engine override. The cancellation
subcase passed. No helper source or test was changed to bypass these failures.
This prevents an all-module race or production readiness claim.

Reproduction uses tool discovery through the SHEN tool variables and PATH, then
`bench/run_benchmark.sh` and
`go run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json`.
Each final timed run needs a coordinated quiet CPU window. The current candidate
is being reconstructed; this checkpoint is not the requested final delivery.
