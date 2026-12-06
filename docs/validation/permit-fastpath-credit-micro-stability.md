# Credit micro stability — Round-2 P2 repair

Parent: `142fcd051405117e8d01562c9556dca3de84eb87`.
Only `internal/agent/http_credit_pg_test.go` and
`internal/agent/http_credit_test.go` change executable Go content; both are test
files. Production code, P1 ownership/lifetime/pinning, rate limits, 90ms windows,
5ms safety margin, 110ms spacing and 15s TTL are unchanged. No official benchmark
was run for this repair. The independent reviewer decides whether the parent's
two official PASS samples can be reused for Round 3.

## Evidence and cause

The independent Round-2 review ran fresh full-root race on the fixed parent and
reported 957 passing test events, one failure and 43 named optional skips, with
zero data races and zero missing-PG skips. The sole failure was:

```text
TestPostgresSessionCreditHTTPArrivals
http_credit_pg_test.go:143: session micro 128 128 4 4
```

A separate fresh private-PG recheck of that same commit passed once:

```text
actual_arrivals=128 permit_callbacks=2 permit_write_tx=2 inflight_write_tx=2
permit_reduction=64.0x zero_overspeed=true elapsed=14.059306576s
```

Both outcomes remain evidence; the isolated pass does not replace the full-run
failure. The original logs did not record slot loss, so they cannot identify a
specific historical GC pause or prove its duration.

The incorrect invariant was that 128 physical-time requests necessarily use
exactly one 128-slot lease. `localHTTPCredit.take` skips only expired windows or
windows made unusable by conservative send/receive bounds, and renews only after
examining all slots. This fixture does not start background maintenance, so its
100ms retirement threshold is not involved. No unnecessary early renewal was
found. A lease's span is 127*110ms+90ms = 14.06s; each local usable window is at
most 85ms minus delivery uncertainty. Even one missed unissued slot can require
a second lease. There is no universal aggregate scheduling-pause allowance.

A new controlled physical-time pause, after a closed response and before the
next unissued slot expires, reproduced the additional-lease path with actual
wire requests: 128 arrivals, 128 consumed, peak concurrency 1, one expired slot,
127 unused final-tail slots, two grants and two settlements, hence real callbacks
and committed permit-writing transactions both 4. Safety windows were not
expanded, and the extra transactions were counted rather than suppressed.

## Test contract

The real-wire test retains each actual allocator record before it is removed
from the single-IP pool and cross-checks it against each persisted lease:

- Exactly 128 target arrivals and 128 settled consumed credits; no missing or
  unobserved leases, NULL consumption, changed grant sizes or inconsistent usage.
- Every prior lease is exhausted before renewal; no unused earlier lease can be
  hidden by the final aggregate.
- `expired_slots = sum(next - consumed)`, distinct from the unused final tail.
- With E expired slots and U unused tail slots, `128 + E + U = 128 * leases`,
  `0 <= U < 128`, and `leases = ceil((128 + E) / 128)`.
- Actual callbacks and audited committed permit-writing transactions each equal
  `2 * leases`, accounting for every grant and settlement; ownership still uses
  its separately audited two writes for the burst.
- Real peak HTTP concurrency equals 1, and no eleventh arrival occurs within a
  rolling second. Read and Body.Close errors are terminal test failures.

The base wire test has no injected pause. The separate expired-slot wire case
forces a window miss and must observe a renewal, so the revised assertions are
exercised on the previously failing 4/4 path as well as the 2/2 path.

`TestHTTPCreditDeterministicSlotAccounting` uses Go's standard `testing/synctest`
clock with the unchanged production allocator and wait/deadline functions. It
uses no network I/O or production clock hooks: zero loss serves exactly 128
allocations from one lease, while deterministic 250ms and 450ms pauses lose one
and three slots respectively and require a second lease. Virtual rolling-second
spacing remains checked.

Separately, the unchanged real-PG
`TestPostgresHTTPCreditMicroWriteTransactions` strictly audits 128 legacy grant
transactions versus one 128-credit grant and one settlement, totaling two
transactions (64x). Its pacing-reset fixture writes are explicitly excluded
from that count. This is the deterministic DB-cost proof; the clock test proves
the zero-loss allocation premise. Neither is an end-to-end performance claim.

## Validation

All runs use Go 1.25.3, GOMAXPROCS=1, package parallelism 1, `-race`, and an owned
private PostgreSQL 16.2 instance with isolated schemas. The directed wire test
uses `-count=3`; all three runs passed, with 128 arrivals/consumed, peak 1,
expired_slots=0, and 2/2 callbacks/writes (14.060057s, 14.056075s, 14.057420s).
The forced-loss run passed with expired_slots=1 and 4/4 (14.252113s).
The controlled-clock cases passed with virtual elapsed 13.98s, 14.18s and 14.4s.
The real-PG transaction micro passed three times with exactly 128 versus 2
transactions each time. Fresh full-root race exited 0: 13 tested packages,
963 passing test events (432 top-level and 531 subtest events), zero failures,
zero data races, 43 optional test skips and zero missing-PG skips. The full run
also exercised the base wire case at 2/2 and the forced-loss case at 4/4 with
expired_slots=1, so its pass did not depend on missing the renewal branch.

| Run | Passing test events | Failing events | Optional skipped events |
| --- | ---: | ---: | ---: |
| Base wire, count=3 | 3 | 0 | 0 |
| Controlled clock plus forced wire loss | 5 | 0 | 0 |
| Real-PG transaction micro, count=3 | 3 | 0 | 0 |
| Fresh full root | 963 | 0 | 43 |

All package verdicts, micro output, original Round-2 evidence hashes and every
optional skip's name/reason are in `permit-fastpath-credit-micro-tests.json`.
Root optional skips are Agent 25, Control 14, PoC policy 1 and rule source 3;
they remain skips rather than passes. No independent helper module was rerun.

```sh
GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=3 -run '^TestPostgresSessionCreditHTTPArrivals$' ./internal/agent
GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=3 -run '^TestPostgresHTTPCreditMicroWriteTransactions$' ./internal/control
GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=1 -json ./...
```

These changes do not weaken the golden judge, address guards, per-IP limits,
HTTPS locks, attempt/session/nonce isolation or quota recovery. The parent's
independent web-module/isolation and fingerprint internal-concurrency boundaries
remain as previously documented; no claim about unrerun independent modules or
new official benchmark results is made.

Final hygiene: the owned PostgreSQL process was stopped, its data and temporary
output/cache removed, and no workspace build/test/PG process remained. Protected
paths have zero diff; added content has no machine absolute paths, real secrets
or binaries; whitespace checks and tested-source hashes pass. No push or PR.
