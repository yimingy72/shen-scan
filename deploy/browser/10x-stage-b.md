# Track 2 Stage B: official referee PASS, independent Kill Gate pending

The unchanged official benchmark and standalone referee both **PASS**.
Accepted screenshot bytes fall **93.84%, from 255,805 to 15,750 bytes**.
Ports, core HTTP, Nuclei, DOM and extracted fingerprint consistency remain 100%;
all measured safety violations are zero. These are retained contributions for
combined review. This branch alone does **not** meet 10x time or 70% RSS reduction,
and the independent Prompt 4 decision remains pending.

## Source and execution

- Baseline source: d6e0c76e0ee0aff3c233464bccf566c703364a32.
- Stage A commit: 425c15480ebc1c1c9efc83c3c93c8ea0a22f29e8.
  Tree: 0bf1143c926120e9434c371bea9986e3d6693be1.
- Phase 0 main: 7faf74e71c30faa7b22cd39c99ff3daaf576de38.
- Source actually benchmarked after merge:
  988f7e1f03504febe8b7a2faa2ac933bb4cf523a.
  Tree: 2404ed6c4fe97190bf110f652d0abb4538922b34.
- The merge preserves main's nil-by-default read-only screenshot observer and
  this branch's explicit backend parameter. No judge, golden, fixture or
  production isolation rule was weakened.
- Linux, two vCPU, about 3.8 GiB RAM; GOMAXPROCS=1, GOFLAGS=-p=1,
  WEB_BROWSER_CONTEXTS=1 and WEB_SCREENSHOT_ENGINE=chrome.
- Root Go 1.25.3, web Go 1.26.0, Chrome 158.0.8127.107, Nuclei 3.11.1.
  The golden used root Go 1.27.4; web Go, Chrome, font and frozen fingerprint
  bundle are unchanged. A single timing comparison is not a controlled estimate
  of every stage's causal improvement.
- Tools were discovered/configured through PATH and SHEN_* variables. Native PG
  was created inside the benchmark's loopback-only network namespace. No
  production service, account, target or Control credential entered a helper.

The quiet window was requested before execution. An automated coordinator
unavailability response instructed an autonomous decision; execution waited
until the other Control/Agent tests naturally finished and the host was idle.
An explicit coordinated window confirmation then arrived during the run.
After both commands and all child processes exited, the measured result and
window release were immediately reported using ask, and receipt/release was
confirmed before documentation and cleanup resumed.

## Official measured result

| Metric | Golden | This branch | Interpretation |
| --- | ---: | ---: | --- |
| End-to-end seconds | 53.289 | 49.836941 | 1.069×; not 10× |
| browser_screenshot wall seconds | 11.950800 | 11.485907 | 1.040×; not 10× |
| browser_screenshot work seconds | 5.986163 | 5.275955 | 1.135× |
| Capture/validation seconds, three images | 0.576985 | 0.841509 | 45.85% slower; not an encoder-only measurement |
| Sampled renderer-tree RSS KiB | 906,648 | 923,084 | 1.81% higher; RSS gate not met |
| Accepted screenshot bytes | 255,805 | **15,750** | **93.84% lower** |
| PG committed row-writing transactions | 1,268 | 1,205 | 4.97% fewer; single-run measurement |
| Actual HTTP messages | 234 | 234 | Unchanged |
| Central permit callbacks | 282 | 284 | Includes retries/denials |
| Permit callback P95 ms | 20.001 | 27.008 | No lower-latency claim |
| Actual DOM matches | 3/3 | 3/3 | 100% |
| DOM + product/version consistency | 100% | 100% | >=98% gate PASS |
| Screenshot hashes identical | Reference | 0/3 | Expected format change; diagnostic, not DOM failure |

The renderer stage starts at 15.889468 s and ends at 27.375375 s, spans
11.485907 s, covers three tasks and accounts for 23.047% of total wall time.
Work is summed task lifetime, including admission/queueing, not CPU time.
Capture includes native encoding, bounded pixel/container validation and dHash,
excluding the read-only observer. Stage spans overlap and must not be added.

The new capture path takes more measured time in these three scenes even though
the accepted bytes are much smaller. The branch keeps bounded waiting, pooling
and encoding gains without presenting the capture regression as a speedup.

### Five-stage panorama

| Stage | Start s | End s | Wall s | Work s | Tasks |
| --- | ---: | ---: | ---: | ---: | ---: |
| port | 1.221372 | 34.869184 | 33.647812 | 25.191347 | 5 |
| service | 15.317394 | 39.375489 | 24.058095 | 10.216669 | 44 |
| http | 1.300075 | 49.772225 | 48.472150 | 65.108558 | 83 |
| browser_screenshot | 15.889468 | 27.375375 | 11.485907 | 5.275955 | 3 |
| nuclei | 15.227443 | 16.539677 | 1.312234 | 1.172429 | 2 |

Setup is 2.052216 s after compilation and outside scan time. The actual message
split is fingerprints 210, browser 6, Nuclei 2 and service probes 16.

### Correctness and safety

The referee preserves 1,133 port records, 172 services, 75 product/version
identities, 22 core HTTP endpoints and one true Nuclei positive. Port/core HTTP/
Nuclei recall is 100%; DOM is 3/3 and DOM+fingerprint consistency is 100%.
Safe-version probes remain one and false positives zero. No pruning or
fingerprint/Nuclei/port/service change is attributed to this branch.

Eight target-guard checks and one HTTPS lock check pass. Guard, HTTPS downgrade,
rate, concurrency and unadmitted-request violations are all zero; report errors
is empty. Peak measured grant rate is 10/s, wire arrival rate 11/s and concurrency
one. The existing 500 ms grant validity permits bunching; this is not a claim
of a strict wire arrival cap of 10/s.

The exact terminal output from both official invocations is:

    PASS: all Slop Meter gates satisfied

The commands, with tools configured using standard variables, were:

    GOMAXPROCS=1 GOFLAGS=-p=1 WEB_BROWSER_CONTEXTS=1 \
      WEB_SCREENSHOT_ENGINE=chrome bash bench/run_benchmark.sh
    GOMAXPROCS=1 GOFLAGS=-p=1 go run ./bench/diff_baseline.go \
      --baseline bench/golden_baseline.json --report bench/report.json

## Why the three-engine matrix is retained separately

The official workload renders three distinct D pages with its existing Chrome
test overlay. C's homogeneous/API/error pages are exercised by HTTP, with no
large browser-selected clone batch. The unchanged overlay launches ordinary
Chrome with its original flags; it does not select this branch's shell launcher.
It therefore validates correctness and accepted image bytes, rather than the
bulk zero-render/shell improvement measured in Stage A.

The 100-response controlled matrix uses the original renderer with the same
harness/sampler. Its RSS excludes IPC, unlike the official measurement. Both
matrix profiles are warm process measurements and exclude Agent/DB persistence;
they cannot replace the official end-to-end result.

| Profile / engine | Wall s | Speedup | Peak native tree MiB | DOM / JS checks | Image bytes | Decision |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| DOM / original Chrome | 76.164 | 1× | 861.21 | 42/42 | 2,772,716 | Reference |
| DOM / bounded Chrome | 4.493 | 16.95× | 849.18 | 42/42 | 308,772 | Retain default path |
| DOM / shell | 3.503 | 21.74× | 306.39 | 42/42 | 308,772 | Explicit option; RSS −64.42% |
| DOM / upstream Obscura | 2.783 | 27.36× | 56.32 | 42/42 | 426,884 | Reject default: admission/visual failure |
| Full JS / original Chrome | 82.066 | 1× | 862.99 | 44/44 | 2,772,716 | Reference |
| Full JS / bounded Chrome | 24.069 | 3.41× | 854.00 | 44/44 | 308,772 | Retain verified changes; not 10× |
| Full JS / shell | 17.521 | 4.68× | 304.84 | 44/44 | 308,772 | Explicit option; RSS −64.68% |
| Full JS / upstream Obscura | 12.103 | 6.78× | 56.34 | 44/44 | 426,884 | Reject default: admission/visual failure |

DOM rules allow 60 skips and 35 exact reuses, leaving five renders; full JS
correctly allows only 60 skips and requires 40 renders. No JS-global or
origin-dependent DOM-property copying is used to inflate speedup.

Chrome/shell's four CSS/SPA frames have 99.384% mean normalized RGB agreement
with baseline PNG; upstream Obscura has 46.629% and makes four unadmitted CSS
requests. This is not SSIM or general browser conformance. The patched production
Obscura derivative is unavailable; it was not falsely represented as tested.
Lightpanda is absent. Shell is the actual verified official 158 binary.
Chrome remains the default and failed engines never fall back implicitly.

Static clone WebP75 is 5,128 versus 12,110 PNG bytes, only 57.655% lower: the
universal per-image 70% gate is not claimed. Matrix CSS/SPA images shrink about
94%, and the official three images shrink 93.84% in aggregate. DOM-only Chrome
omits capture/images/fonts while retaining CSS. Round-1 review subsequently found
that resource omissions could falsely claim complete JS/DOM coverage; the
[Round-2 fix and real-browser regressions](10x-round-2.md) restore blocked/partial
semantics. These benchmark numbers describe the earlier source identified above,
not a fresh acceptance run of the fix. The slower CSS-disable experiment remains
removed and recorded in [IMPOSSIBLE.md](../../IMPOSSIBLE.md).

Full corpus, P95, per-image, protocol and provenance details are in the
[Stage A report](10x-stage-a.md). Effective filtering, bounded fresh contexts,
timeout/reaping, explicit shell support and WebP/dHash are retained for the
coordinator's combined-value review.

## Validation and independent-review boundary

| Actual check | Result |
| --- | --- |
| Root full race with real PG, final storage refinement | PASS; Agent 73.646 s, Control 121.691 s |
| Web full race | FAIL 74.847 s; browserfp PASS 3.115 s; 138 pass / 17 failed actions / 14 opt-in skips; no race warning |
| New owned-local cluster/lifecycle race | PASS 21.391 s; two isolated contexts, eight jobs, cancellation, 2.548 s infinite-JS kill, active-drain count/RSS retirement |
| Helper group kill | PASS; twelve Chrome and six shell PIDs reaped, including zombie checks |
| Unmodified fingerprint module full race after merge | PASS 143.612 s; 123 pass / zero fail / three opt-in skips |
| Newly merged bench unit race | harness PASS 1.327 s; judge PASS 1.450 s |
| Official script and separate referee | Both PASS |

The web failures are the original seven privileged-launcher groups listed in
Stage A, with no added non-root skip or production bypass. The 14 opt-in skips
and separately executed lifecycle/matrix groups are disclosed there.
Fingerprint skips: TestNucleiCorpusInventory, TestPerformanceRealBundle and
TestFrozenBaselinePackagesAndManifestGuard. They are not represented as tested.
Root optional live-tool cases are not a production tool certification.

The official flags remain os_firewall_isolation_verified=false,
network_namespace_isolated=true, masscan_pcap_benchmarked=false,
port_executor=connect_test_seam and version_pruning_supported=false.
Production UID/firewall acceptance and positive production wrapper restart need
a suitable privileged host. Local fixture recovery/retirement does not prove them.

The independent Prompt 4 reviewer should evaluate:

1. Frozen source/run/task/attempt/worker/session authority, exact static reuse
   proof and completion-acknowledged image references.
2. Fresh context cleanup, bounded queues, generation-safe timeout/restart and
   process-group reaping without any isolation bypass.
3. MIME/container/pixel/dHash validation and preservation of the existing accepted
   screenshot byte storage and protected serving interface.
4. The official correctness PASS and 93.84% image-byte reduction together with
   the disclosed timing/RSS/capture regressions and privileged-test boundary.
5. Combined workload value of zero-render/pooling/shell, while refusing a
   standalone 10x/70% RSS or universal per-image claim.

This is an audit packet, not an independent approval or production deployment.
The removed CSS option is KILL; functional, measured improvements remain for
combined review. Overall independent Keep status remains **not established**.

Round-3 subsequently restricts both static reuse and reduced settle to a proven
text/html UTF-8 subset after a namespaced XHTML script bypass was found. Missing
charset without a UTF-8 BOM now falls back, even for ASCII-looking bytes. The
historical matrix above must not be presented as a fresh measurement under that
stricter eligibility rule; [the Round-3 repair record](10x-round-3.md) describes
the format/encoding gate and the real two-origin regression.

## Cleanup and public-tree audit

The original generated report, screenshot sidecars and raw logs were read before
cleanup. All measured summaries and the relevant terminal verdict are preserved
here and in Stage A. Per the coordinator's request, bench/report.json,
bench/.cache, the ignored experiment outputs, owned browser profiles, temporary
test binaries, downloaded shell archive/extraction, reference source checkout
and private PG data were removed. Test/renderer/PG children from this work exited;
shared installed tools and other tracks' files were not removed.

No source in AGENTS.md, bench/, its judge/golden or fingerprint/Nuclei/port/service
pipelines was edited. IMPOSSIBLE.md receives only the explicitly authorized
sanitized CSS experiment record. No machine-specific path, real target/account/
resource ID, credential, committed binary or generated screenshot is included.
No push or PR was performed.
