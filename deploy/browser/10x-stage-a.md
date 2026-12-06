# Render pipeline: source checkpoint (Stage A validation pending)

This is a local source-and-test checkpoint on `exp/10x-render-screenshot`, based
on `d6e0c76e0ee0aff3c233464bccf566c703364a32`. It is **not a validated 10x result**
or a production Keep decision. The coordinator explicitly requested this commit
while reserving this two-vCPU host for Phase 0 golden and stability measurements.

## Implemented source

- Complete-response Layer 0 rejection of non-HTML content, empty documents and
  small plain-text 403/404 responses, before browser startup and task derivation.
  Unknown/truncated HTML and redirects remain eligible.
- Layer 1 structural SimHash indexing with conservative proof for reuse: exact
  HTML bytes and headers, self-contained static content, the same accepted parent
  completion, frozen fingerprint input, mode and selected renderer. Scripts,
  external resources, forms and refreshes cannot reuse results. A bounded
  singleflight cache (64 entries, 8 MiB, two-minute lifetime) preserves the source
  result ID, lease identity, parent observation digest and body digest. Control
  checks the immutable source observation. IPC still carries reused image bytes;
  this checkpoint does not claim database blob deduplication or universal reuse
  of dynamic login/WAF pages.
- Layer 2 JS/DOM mode aborts images/fonts without invalidating intentional DOM
  coverage. CSS is retained by default because layout affects `innerText` and
  scripts; `WEB_DOM_DISABLE_STYLES=1` is an explicit experimental option.
- One owned renderer process with bounded fresh incognito contexts, cancellable
  queueing, close-page-before-close-context cleanup, count/RSS retirement and
  timeout process-group termination. Chrome context concurrency is bounded to
  1–4 by available memory and explicit configuration. Pinned Obscura stays serial.
- Agent/helper request-ID multiplexing with generation fencing, serialized pipe
  writes, per-entry reply channels, timeout teardown and pending-work-aware idle
  reclamation. Credentials do not cross the existing helper environment boundary.
- DOMContentLoaded plus bounded settle windows instead of screenshot load/idle
  waits; fixed 1280x720 viewport; low-memory Chrome flags; native WebP75 capture;
  bounded full-container/pixel validation and dHash before persistence. Legacy PNG
  ingestion remains supported; image MIME and dHash are stored and served.

The existing explicit `WEB_SCREENSHOT_ENGINE=chrome|obscura` contract and
root-owned UID/firewall preflight remain mandatory. There is no production
fallback to a different renderer and no added production isolation bypass.

## Validation status

Before the final source edits, this focused helper check passed using Go 1.26.0:

```text
GOMAXPROCS=1 go test -p 1 -run 'Test(RenderCluster|RenderCache|CapturedScreenshotBounds)' .
ok scanplatform/webprobe 0.320s
```

That result is limited to the focused cases at that intermediate revision.
Final compilation, all-module race tests, database migration/serving checks,
real-browser lifecycle checks and performance acceptance are **pending**.

New test sources cover conservative filter decisions, static reuse proof and
mutation isolation, cache singleflight/failure/bounds, WebP/PNG/dHash validation,
out-of-order IPC/cancellation/restart, context concurrency/storage isolation,
queue cancellation, infinite JavaScript termination, page-count retirement and
RSS retirement. Non-root production integration tests now explicitly skip;
fail-closed preflight tests remain independent. The existing owned-local fixture
harness is used for experiments and is not production isolation evidence.

The controlled 100-response D+C experiment contains 30 JSON APIs, 30 empty 404s,
36 identical static default pages and four CSS/SPA pages. The experiment records
per-item latency/completeness, total/P95 time, sampled process-tree RSS, selected
DOM matches, screenshot bytes and admitted requests. Interrupted or contested
runs have no accepted measurements and are excluded from this checkpoint.

| Candidate | Time/P95 | Peak tree RSS | DOM consistency | Image bytes | Current decision |
| --- | --- | --- | --- | --- | --- |
| Baseline full Chrome/PNG | Pending clean run | Pending | Pending | Pending | Reference only |
| A: bounded Chrome/WebP75 | Pending | Pending | Pending | Pending | Existing Chrome default retained; no Keep claim |
| B: pinned Obscura | Pending | Pending | Pending | Pending | Explicit option only; WebP/CDP/CSS/SPA compatibility must be checked |
| C: Chrome JS/DOM, optional CSS suppression | Pending | Pending | Pending | No screenshot | Explicit experiment; do not infer equivalence |
| chrome-headless-shell | Not found on PATH | Not measured | Not measured | Not measured | No invented results or download |
| Lightpanda | Not found on PATH | Not measured | Not measured | Not applicable | No integration/dependency added |

The host is non-root and production wrappers are not installed. Owned-local
engine measurements cannot establish UID/firewall enforcement or successful
production restart. The 10x time, 70% RSS, 70% per-image size and 98% fidelity gates
are all undecided until actual measurements pass.

## Scheduling and next validation

The first CPU-pause instruction stopped the experiment. After an automated
coordinator-unavailable notice, an idle-host check led to a brief single-thread
resume; a later golden process was detected and work paused again. The
coordinator then confirmed a new clean golden/stability run and requested this
source checkpoint with no further compilation or rendering until release.

When explicitly resumed, compile serially, repair any failures, compare all
available candidates on identical fixtures, run lifecycle/compatibility and
database tests, then run `go test -race ./...` in both the root module and
`cmd/web-probe-worker`. Record actual pass/skip/failure counts, clean temporary
artifacts and update the table with results and Keep/Kill conclusions.

待 Phase 0 合入 `main` 后接入官方 `bench/diff_baseline.go` 验收；Stage B also
requires `bench/run_benchmark.sh` and preparation for the independent Prompt 4
Kill Gate. `AGENTS.md`, `IMPOSSIBLE.md`, `bench/`, permit lease schemas,
fingerprint/Nuclei/PoC code and port/service scheduling are unchanged.
