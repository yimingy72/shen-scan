# Track 3: merge with the accepted fingerprint and renderer tracks

Date: 2026-12-06. This local merge joins the accepted Track 3 commit
`9988a77be896cc602b0498d1a0d85db09cc663d1` with main commit
`ccfcc2f47c7e2b9d49ac653d784f81e534eab741` (PRs 26, 27 and 28).
The first parent retains the Round-3 independent `KEEP & MERGE` decision.
The merged source has fresh integration verification below; its public PR
remains subject to the coordinator's merge review.

## Conflict resolution

The compatible three-tree `git merge-tree` preflight returned exit code 0 but
contained conflict markers. The subsequent local merge confirmed exactly two
conflicted files:

| File | Resolution |
| --- | --- |
| `IMPOSSIBLE.md` | Retain main's complete document verbatim, then append the complete Track 3 sections. All six `FP-*` records, `RENDER-CSS-001`, and `T3-B1` through `T3-B5` remain. |
| `internal/control/agent.go` | Retain the Nuclei cluster capability gate alongside bounded port capacity and concurrent service/HTTP admission. Give the cluster profile its own SQL argument in both candidate queries. Retain the HTTP credit import; use main's moved product-policy implementation. |

The run candidate query uses arguments 17/18/19 for port capacity,
service/HTTP concurrency capability, and the Nuclei cluster profile respectively.
The task candidate query uses arguments 24/25/26 for those same values.
Capability checks on receipt replay also remain intact.

Automatic merges retain browser RPC multiplexing, screenshot references,
read-only Nuclei source-response reuse, and the Track 3 helper execution locks.
`cmd/fingerprint-worker` and `cmd/web-probe-worker` are byte-for-byte identical
to the main parent. The ownership implementations in `internal/control`,
`internal/agent`, and `internal/httpadmission/lifetime.go`, together with the
Round-3 credit regression tests, are unchanged from the Track 3 parent.

## Fresh verification

All commands ran serially with `GOMAXPROCS=1` and `GOFLAGS=-p=1`.
Root and fingerprint toolchains were Go 1.25.3; the web helper toolchain was
Go 1.26.0, all on Linux amd64.

| Module | `go build ./...` | `go vet ./...` |
| --- | --- | --- |
| Root | PASS | PASS |
| `cmd/fingerprint-worker` | PASS | PASS |
| `cmd/web-probe-worker` | PASS | PASS |

With `CONTROL_TEST_DATABASE_URL` pointing to an owned private PostgreSQL:

```sh
GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=1 -json ./...
```

Result: **15 test packages PASS; 1014 passing test events, 0 failures,
46 optional skips, 0 data races, and 0 missing-PostgreSQL skips**.
The pass count includes 457 top-level tests and 557 subtests. Six additional
packages have no test files. The full run took 348.246 seconds.

All 46 skipped test names and their exact opt-in reasons, package counts,
source manifest hash, command records, and raw-output hashes are preserved in
[the machine-readable record](permit-fastpath-main-merge-tests.json).
Optional skips require external helpers, external tool fixtures, live rule
sources, a UI fixture, or an explicit microbenchmark opt-in; none represents
a missing database. Both normal and deliberately expired-slot real-wire
credit tests ran successfully, as did the ownership and combined claim gates.

## Boundaries and hygiene

This merge verification establishes compilation and tested integration
correctness. Official performance measurements still refer to the previously
reviewed isolated branch; no new merged-tree speedup is claimed here. Official
benchmarks and independent helper-module race runs were outside this merge
validation step.

The inherited fingerprint helper's four-worker active URL execution remains
unchanged; its separate per-IP concurrency work belongs to Phase 5. Helper
pinning fences other Agents and native requests while that helper can execute.
The accepted raw-SYN/test-adapter and OS firewall isolation boundaries remain
as documented in the earlier validation records.

`AGENTS.md`, `bench/judge`, and `bench/golden_baseline.json` match main exactly.
The complete added diff contains no machine-specific absolute paths, binary
additions, credentials, or production resource identifiers. `git diff --check`
passes. The private database, generated executable, preflight output, and test
cache have been cleaned; no benchmark report was generated in this step.
No branch push, PR creation, or public merge was performed.
