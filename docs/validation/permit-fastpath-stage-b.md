# Permit / service Stage B — official paired verification

Phase 0 merge: `7faf74e71c30faa7b22cd39c99ff3daaf576de38`.
Stage A: `ca5e0d31a4d2eb2ccc70340aea229ca6d970ba0d`.

## Final result and limits

Both final official runner executions and both independent judge executions
returned **PASS**. Each recalled 100% of ports, core HTTP and Nuclei positives,
100% DOM plus extracted fingerprints, and all three identical screenshot hashes.
A-05, B-vulnerable and the Nuclei positive passed in both configurations; each
exercised the HTTPS downgrade negative. All recorded guard, HTTPS lock, rate,
concurrency and unadmitted-request violations were zero. Actual per-IP observed
wire rate and grant rate peaked at 9/s, with one HTTP request in flight per IP.

| Metric | Frozen golden | Fixed GOMAXPROCS=1 | Default, measured 2 |
| --- | ---: | ---: | ---: |
| Total seconds | 53.289030 | 46.422147 | 41.798638 |
| Port wall seconds | 29.367309 | 6.903799 | 5.953262 |
| Service wall seconds | 20.166863 | 3.504843 | 6.786464 |
| Port/service combined span seconds | 34.479228 | 10.586027 | 11.039731 |
| HTTP wall seconds | 48.015627 | 44.413651 | 39.825618 |
| PG committed writing transactions | 1268 | 656 | 645 |
| Permit callbacks | 282 | 211 | 212 |
| Permit callback P95 ms | 20.000689 | 51.823210 | 45.217055 |
| Native service identified ports | not measured | 124 / 172 | 120 / 172 |
| Adapter fallback ports | 172 | 48 | 52 |
| Actual HTTP requests | 234 | 234 | 234 |
| Judge | PASS | PASS | PASS |

The combined span is max(port/service end) minus min(port/service start), not
the sum of overlapping stages. Its improvements are 3.257x and 3.123x; total
improvements are 1.148x and 1.275x. Overall PG writes fell 48.26% and 49.13%,
while P95 increased. Native interception/fallback reduction was 72.09% and
69.77%; the extra four fallback ports in the default sample were conservatively
handled, with 172 final service observations and complete port recall. No result
was selected away.

**The isolated branch has not met the original 10x end-to-end, 5x combined-stage
or 75% official fallback-reduction goals; official observations do not establish
a 50x permit-write reduction.**
The Stage A single-IP 64x permit micro and complete-protocol 13.23x real-Nmap
micro remain measurements of that earlier commit and workload. They are not
claims about these official samples or all PG writes. This is an evidence-backed
candidate for the independent Kill Gate and Phase 5 integration, not a production
readiness or all-module race certificate. PR #27 is intentionally still absent
from this branch; its baseline matcher and slow Web-helper costs remain visible.

Raw reports, independent judge text, task/service timelines and Agent timing
events are retained as `permit-fastpath-stage-b-final-{1,2}` with `.json`,
`-diff.txt`, `-timeline.json` and `-events.jsonl` suffixes. The summarized profile
includes hashes of its raw inputs. All earlier failed candidates remain below
and in `IMPOSSIBLE.md`; two passing samples do not establish arbitrary future
scheduling or network-partition behavior.

The coordinator explicitly authorized the final quiet window before either
runner started, and track 2 independently confirmed its pause. An earlier
delegation to decide the window was followed by a host-process check and a peer
request; formal approval arrived before execution. The worker did not start a
timed sample on inferred silence. Both runs used build parallelism 1 and two
CPUs; the first fixed harness GOMAXPROCS=1 and the second left it unset. Results
and window release were sent through ask immediately after both child-process
trees exited; the peer and coordinator confirmed restoration.

Final activation evidence in both samples: 24 service tasks streamed before
their source port task finished, 109 credit grants and 89 session/IP pool grants.
Port evidence was retained in full and standard-port recall stayed 100%. The
official runner still uses the original complete-range TCP-connect test seam,
native service adapter and owned-local browser overlay; it does not benchmark
production Masscan/Nmap or verify production browser firewall isolation.

## Final validation

`GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=1 -timeout=6m -json ./...`
passed against a fresh owned PostgreSQL cluster: 13 tested packages, 921 passing
test events, zero failures and 43 optional-condition skips. Exact package verdicts
and every skipped test name are in `permit-fastpath-stage-b-final-tests.json`.
Coverage includes concurrent Agents sharing an IP, uncertain disconnects,
suspect/revoking quotas, stale attempts, late lease settlement, transient claim
receipt replay and its nontransactional INSERT-attempt audit. New transport
regressions cover expiry before dial and after TLS, cancellation, fatal admission
errors, one-shot bodies and no retry after HTTP writes.

The unchanged web helper also passed the selected admission-queue/delivery
integration tests with the shared transport rebuilt. This does not erase the
earlier complete independent-module failures recorded below. The fingerprint
module's earlier complete run passed 126 test events with two optional skips;
the earlier complete web run had inherited isolation/truncation failures, and
only selected integration tests were rerun after the shared transport fix.
Those full-module failures have not been cleared in this branch, so an
all-module-green claim is specifically withheld.

The final source contains no changes to `AGENTS.md`, the judge, golden baseline,
fixture definitions or either helper directory. Diagnostic harness changes only
observe actual production paths and committed transactions; deferred empty
receipts are validated independently of the observer. Tool paths are supplied
at runtime through the documented SHEN variables and PATH. Final scratch reports,
cache, owned PostgreSQL data and processes are removed before local commit.

## Final HTTP attribution

With direct active-matcher timing, final sample 1 had 11.238870s of active matcher
call wall and 10.909545s summed passive call wall; their interval union was
20.703584s of the 44.413651s HTTP span. Sample 2 measured 11.675107s active,
9.684791s summed passive and a 20.158875s union within 39.825618s. These are calls
into the unchanged baseline matcher, including its queue/cache/IPC, not engine
CPU time or independently removable serial latency. The original 40.746543s
sample's bounded attribution is preserved later in this report. Further
fingerprint gains require a measured PR #27 integration; actual Web probing,
slow targets, two physical helpers and admission/resource fences also contribute.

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
Each final timed run needs a coordinated quiet CPU window. At that checkpoint
the candidate was being reconstructed; Round 1 was not the final delivery.

## Reconstruction: first paired samples, before waiting-admission repair

Both samples used the unchanged official runner, fixture and judge in one
explicitly coordinated quiet window, with Go build parallelism 1. Sample 1 fixed
GOMAXPROCS=1; sample 2 left it unset and measured runtime GOMAXPROCS=2 on two CPUs.
Reports and independent judge output are retained as
`permit-fastpath-stage-b-reconstruction-{1,2}.json` and matching `-diff.txt` files.
The second sample is a rejected correctness result, not an acceleration claim.

| Metric | Sample 1 | Sample 2 |
| --- | ---: | ---: |
| Judge | PASS | FAIL |
| Total seconds | 46.108551 | 40.510655 |
| Port wall seconds | 7.276239 | 6.061641 |
| Service wall seconds | 8.754465 | 4.127227 |
| HTTP wall seconds | 43.998546 | 38.569179 |
| PG committed row-writing transactions | 714 | 682 |
| Permit callbacks | 213 | 192 |
| Permit callback P95 ms | 40.364833 | 48.101196 |
| Native identified ports / total | 124 / 172 | 124 / 172 |
| Fallback ports / total | 48 / 172 | 48 / 172 |
| Ordinary HTTP task median seconds | 1.743639 | 1.791825 |
| Maximum concurrent ordinary HTTP tasks | 12 | 12 |

Sample 2 missed B-vulnerable and its Nuclei positive. The Agent logged
`local admission returned 429 Too Many Requests` after 1.952987s in that task's
probe. Waiting admission retried expired slots only twice, then exposed normal
credit contention as the nonwaiting `ErrPending` response. The helper treated
that response as terminal. Recorded rate/guard counters being zero does not
erase this missed positive; the judge correctly rejected the sample.

### HTTP timeline attribution

The saved time-series profile is `permit-fastpath-stage-b-http-profile.json`.
In sample 2 there were 83 ordinary HTTP tasks, not just the 67 distinct HTTP
fixture IPs: derived service endpoints also traverse HTTP discovery. Summed probe
wall was 47.206281s and summed passive matcher wall was 16.081462s; those intervals
overlap between tasks and include initialization/IPC, so cannot be added to the
38.569179s stage wall or described as CPU time.

| Sample 2 slowest tasks, owned fixture | Task wall s | Probe s | Passive matcher s | Outside those intervals s |
| --- | ---: | ---: | ---: | ---: |
| E slow response | 12.253881 | 10.297450 | 0.074874 | 1.881558 |
| A final core endpoint | 7.916143 | 0.301667 | 0.145525 | 7.468951 |
| B safe-version endpoint | 7.810855 | 1.609821 | 6.155189 | 0.045845 |
| D HTTPS negative endpoint | 7.715007 | 0.234900 | 0.098672 | 7.381435 |
| C endpoint | 7.547634 | 0.529974 | 0.121945 | 6.895715 |

The outside column includes Agent semaphore queueing, parsing and control RPCs;
it is not an exact measure of any one component. The E response itself and an
additional E probe at 6.274726s dominate network/helper time. The safe-version
matcher includes startup/serialization. In sample 1 the active B task took
15.875144s, with only 3.145447s in Web probing; source inspection showed that it
retained a physical Web helper token throughout active fingerprint matching,
although that matching has its own process token. That unnecessarily starved
other IPs. The repair returns the Web token after its IPC, retaining actual-IP
exclusion and the active endpoint token until matching finishes. These data do
not support attributing the whole remaining HTTP span to fingerprint-worker.

### Reconstruction repairs implemented before final verification

Waiting admission now burns expired credit and renews within the caller's
deadline and the existing 90s entry admission bound. Nonwaiting callers still
receive pending and can close an unsent TLS socket before retrying. The 110ms
spacing, 90ms slot, 15s maximum lease, clock-discontinuity check, identity fences
and original central reservation high-water marks are unchanged. No rate slot is
recycled. A concurrent local-callback regression injects four unusable leases
before recovery and verifies waiting callbacks and logical-operation renewal
return usable success instead of 429.

Sparse PoC tasks now start with one scoped credit, growing to at most eight only
after repeated grants. They no longer speculatively reserve 128 slots for a
single request. An additional delayed-reply regression retains the central rate
high-water mark and verifies that an unusable cold reservation cannot create a
14s queue for such a probe. The high-volume session HTTP pool is unchanged.

Native port/service admission bypasses only the heavy-helper startup fence,
keeping CPU, memory, upload and drain gates. Explicit connect work has bounded
parallel tasks and bounded nonblocking Linux connects; every assigned port is
still attempted, including all standard ports. Legacy clients retain one port
task, old claim decoding and persisted empty receipts. New clients negotiate
transient empty polls and the concurrent pipeline; successful claim replay and
all task/quota fences remain durable.

The first-relation diagnostic partition of sample 2's 682 committed writes was:
claim receipts 137, worker summaries 73, batches 140, quota allocation 136,
endpoint bindings 98, credit leases 84, task transitions 5, run creation 6,
screenshots 3. Empty claim calls still occur, but no longer commit receipts.
The final candidate also eliminates their speculative receipt INSERT rather
than relying on rollback: under the existing worker advisory lock it reads the
receipt, then inserts only a successful assignment in the task-lease transaction.
A PostgreSQL sequence in a test trigger survives rollback and verifies zero
INSERT attempts for an empty poll and exactly one for success plus replay.
Deferring that INSERT changes which table appears first in the diagnostic
partition; a smaller `claim_requests` label does not mean successful receipts
disappeared. Transaction counts remain the original committed-writing measure.
The new completion/release summary retains a representative live task rather
than always clearing a concurrently busy worker; it reuses the existing writing
transaction and fences the worker session, including a replacement session.

### Protocol recall boundary

The twelve HTTP fallbacks in the first diagnostic are eliminated by sharing the
actual-IP permit pool with service probes and starting read deadlines after
permission. Native recognition now covers 124/172 (72.09%). Remaining fallback
is 16 Redis hints without a successful standard PING response and 32 MySQL /
PostgreSQL greetings whose advertised frame length exceeds bytes sent before
the peer closes. The parser does not classify those truncated frames as complete
protocol handshakes. No fixture, golden or judge change hides this boundary;
the Stage A 80% complete-protocol micro sample has a different denominator.

## Post-429 paired samples: one additional transport boundary

The next explicitly coordinated paired run is preserved as
`permit-fastpath-stage-b-expiry-{1,2}.json` and corresponding `-diff.txt` files.
Both configurations recalled A-05, B-vulnerable and the Nuclei positive, exercised
one HTTPS downgrade rejection and recorded zero guard/rate/concurrency/unadmitted
violations. This supersedes the observed 429 failure, not the missing-IP gate.

| Metric | GOMAXPROCS=1 | Default, measured 2 |
| --- | ---: | ---: |
| Total seconds | 47.575481 | 43.585243 |
| Port wall seconds | 6.744459 | 5.636017 |
| Service wall seconds | 9.538289 | 5.179513 |
| HTTP wall seconds | 44.794429 | 40.746543 |
| PG writing transactions | 651 | 646 |
| Permit callbacks | 213 | 207 |
| Permit P95 ms | 54.831514 | 24.052538 |
| Judge | FAIL: missing one C IP | PASS |

The single-core sample rejected a permission consumed by local IPC delivery
before target dial. The immutable judge correctly failed missing baseline-IP
connection evidence. The shared transport now renews only such unsent permission
failures under the existing entry deadline, including the older local adapter's
exact expiry error. It preserves terminal identity/guard errors, sends nothing
while waiting, and retains the existing rejection of non-replayable bodies after
a target connection has been opened. The TLS post-handshake recheck has the same
expiry treatment, closing the unsent socket before re-entering admission.
Tests inject three expired permissions before recovery, verify a single-use body
and exactly one target request, and separately retain cancellation, fatal-error
and post-write no-retry behavior. No helper file was changed.

### Attribution of the 40.746543s HTTP span

The unchanged baseline fingerprint worker from before PR #27 is still the binary
in this branch; PR #27 was not merged into this candidate or silently substituted
during measurement. The default sample had 83 HTTP tasks, median 1.843990s and
maximum 12 leased tasks in flight. Measured Web-probe call wall summed to
46.144168s. Passive fingerprint-matcher calls summed to 10.514291s, whose actual
time-interval union was 9.421059s. They include initialization, IPC and serialized
matcher queueing, not just engine CPU.

For active B, the raw timestamp interval from probe-finished to task-completed
was 13.091725s. This is an upper envelope for the active matching/cache/control
path, including housekeeping. The earlier total task minus probe estimate also
contained about 0.19s before the probe and must not be called exact matcher time.
The passive-call union plus this disjoint active envelope covers 22.512784s,
55.25% of HTTP wall; it establishes where the old matcher path is present but
does not prove 22.51s of removable engine CPU or serial end-to-end saving. New
Agent timing events measure the active matcher call directly for the final run.

The two slow E probes themselves took 10.381752s and 6.288698s in the helper
path. Several other tasks spent roughly 7s outside their short probe/matcher
calls while waiting on the two physical Web helpers. Heavy HTTP admission still
retains the first-successful-IPC and fresh-memory fence; native port/service can
proceed during it. Remaining HTTP time therefore also includes Web-helper
capacity, real slow responses and control/queueing. It cannot all be assigned to
fingerprint-worker. PR #27 integration must be measured separately in Phase 5.
