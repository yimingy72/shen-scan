# Rendering Stage A: measured candidate, no production Keep

The simultaneous **10x time / 70% renderer RSS / 70% per-image size** gates are
**NOT MET**. Static DOM workloads benefit from filtering and exact reuse, but
full JS does not reach 10x; safe headless-shell reduces peak RSS by about 65%.
Upstream Obscura fails network admission and visual fidelity. Chrome remains
the default, with no automatic promotion or fallback and no production 10x claim.

Base: d6e0c76e0ee0aff3c233464bccf566c703364a32. The earlier
349a8408a28458b7201e74decc82953b3ab5e06f commit was a source checkpoint requested
during the coordinator's CPU reservation. This report replaces its pending table.

## Implementation and safety

- Layer 0 rejects proven complete non-HTML responses, empty bodies with matching
  length/hash, and small plain-text 403/404 pages before browser startup. Control
  also avoids creating unnecessary child tasks. Missing/truncated bodies and
  redirects retain the guarded path; missing metadata is not an empty response.
- Layer 1 indexes structural SimHash, but reuse additionally requires **exact
  HTML bytes and headers**, frozen CFF/selection/manifest, engine, mode, run and
  attempt. The subsequent Round-3 proof also requires strict text/html, complete
  body/hash evidence and proven UTF-8 decoding; XML/XHTML, unknown encodings and
  conflicting declarations use the ordinary path. Both reuse and reduced settle
  share that proof. Date is ignored. Cookies, refresh/preload headers, scripts, external
  rendering dependencies and stateful CSS are excluded. Simple default-page CSS
  and external navigation links can qualify. JS globals, DOM properties and
  interaction-state selectors disable reuse; dynamic WAF/login/SPA similarity
  alone never authorizes evidence copying.
- The singleflight cache is bounded to 64 entries, 8 MiB and two minutes.
  Provenance retains source result ID, execution identity, parent observation
  digest, body digest and structural signature. Control verifies source run,
  attempt, worker/session, accepted/live renderer lease and frozen HTTP parent.
  Failed or network-dependent renders are never cached.
- Layer 2 omits capture and intentionally aborts images/fonts for JS/DOM-only
  work. Any omitted Image/Font/Other request now explicitly marks blocked/partial
  JS/DOM coverage: resource callbacks or layout can initialize selected evidence.
  This corrects the silent-complete defect in the measured Stage A revision;
  [Round-2 regression evidence](10x-round-2.md) records the fix. CSS remains
  enabled. The slower CSS-disable experiment was removed from production code
  and the helper environment allowlist.
- One resident process serves fresh bounded incognito contexts: memory-based
  concurrency 1–4 plus an explicit ceiling; Obscura stays serial. Cleanup closes
  page before context. Cancellable queues, generation fencing and a joined hard
  timeout watchdog prevent stale callbacks from killing replacement processes.
  Count/RSS retirement drains leases; hard timeouts kill the renderer group.
  Defaults: 64 pages, 768 MiB RSS, 15 seconds idle. These are not hard in-flight
  native-memory limits. Linux RSS uses one procfs snapshot rather than repeatedly
  traversing all host processes for every descendant.
- DOMContentLoaded and bounded settling replace screenshot load/idle waits:
  75 ms quiet window, static minimum 75 ms, other pages 400 ms, 2.5 s settle cap,
  fixed 1280×720 viewport. Fixed-IP Go transport, origin/Host/SNI checks, actual-IP
  permits and HTTPS lock remain. Renderer startup retains genuine UID/firewall
  preflight; production sandbox flags are not weakened.
- Chrome and explicit headless-shell capture native WebP75. Explicit Obscura
  uses native lossless WebP because its encoder rejects a quality parameter;
  no retry changes engines. Full PNG/WebP containers, nested allocation-bearing
  frame headers, pixels, dimensions, SHA256 and dHash are validated. VP8
  limited-range conversion is corrected before hashing and PNG thumbnails.
- Agent IPC multiplexes IDs with serialized writes and generation fences.
  Helpers receive the existing sanitized environment and bounded renderer
  options, without Control credentials. Image bytes become upload references
  only after a Control completion acknowledgement for that run/task/attempt.
  Control resolves only accepted same-run images with still accepted parents;
  missing references become partial. Each asset keeps independent bytes and
  task/attempt/parent authority in the existing screenshot table. **Database
  image-blob deduplication is not claimed**: the additional blob table was
  removed to retain legacy readers, accounting and the unchanged official judge.

## Measurement boundary

Linux, two vCPU, about 3.8 GiB RAM, non-root; root Go 1.25.3, web Go 1.26.0.
GOMAXPROCS=1, serial -p 1 compilation, benchmark context ceiling one.

The corpus has 100 complete seed responses: 30 JSON APIs, 30 empty 404s, 36
byte-identical static default pages, two CSS grid/gradient/shadow pages using
system serif fonts, and two dynamic SPA pages. The SPA must set a ready
attribute; full JS additionally requires Matrix.version=7.2. Both profiles
use the same corpus. Expected positive checks: DOM profile 42 (40 text + two
SPA), full JS 44 (plus two runtime checks).

The original d6e0c76 renderer and candidates use the same harness and 50 ms
procfs sampler. Native browser-tree RSS excludes the Go test/IPC controller,
can double-count shared pages and miss brief peaks. This differs from Phase 0's
IPC-inclusive metric. Both use already-started finite local browsers; count
retirement is reset only in this experiment and tested separately. Time
includes filters, seed handling, DOM, encoding and validation, but excludes
startup, Agent/Control upload and persistence: **not production end-to-end**.
P95 all is nearest-rank over 100; fresh P95 excludes skipped/reused entries.

Actual engines: Chrome 158.0.8127.107; official CfT headless-shell
158.0.8127.107; upstream obscura 0.2.8. The production-pinned 0.2.8-shen.2
derivative and Lightpanda are unavailable. No Lightpanda run or AGPL integration
is invented. The verified official shell archive is 132 MB, SHA256
a471489f6d63a8bf235009d2a74f4465e9adff3c79eb8620602775a284b999af.
The optional installer accepts that supplied archive and requires root-owned
files and the genuine existing UID/firewall setup; it never downloads or enables
an engine automatically.

## Engine matrix: DOM rules with screenshots

| Engine | Seconds / speedup | P95 all / fresh ms | Peak RSS MiB | Image bytes | DOM checks | RGB agreement | Decision |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Original Chrome / PNG | 76.164 / 1× | 1184.763 / 1184.763 | 861.21 | 2,772,716 | 42/42 | Reference | Baseline |
| Bounded Chrome / WebP75 | 4.493 / 16.95× | 0.871 / 981.435 | 849.18 | 308,772 | 42/42 | 99.384% | Existing default; RSS gate fails |
| Shell / WebP75 | 3.503 / 21.74× | 0.726 / 785.180 | 306.39 | 308,772 | 42/42 | 99.384% | Explicit option; RSS −64.42%, not Keep |
| Upstream Obscura / lossless WebP | 2.783 / 27.36× | 0.529 / 631.575 | 56.32 | 426,884 | 42/42 | 46.629% | KILL: four unadmitted CSS requests |

Optimized DOM runs skip 60, reuse 35, render five: **95% zero-render only for
this corpus and static rule selection**. The original renders 100, with 70
complete outcomes; empty 404s are incomplete. Candidates report 100 complete,
but Obscura's apparent completeness is vetoed by independent admission failures.
Chrome/shell have zero unadmitted requests and six permits; baseline seven.
No rate cap changes.

## Engine matrix: full JS rules with screenshots

| Engine | Seconds / speedup | P95 all / fresh ms | Peak RSS MiB | Image bytes | DOM/JS checks | RGB agreement | Decision |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Original Chrome / PNG | 82.066 / 1× | 1176.503 / 1176.503 | 862.99 | 2,772,716 | 44/44 | Reference | Baseline |
| Bounded Chrome / WebP75 | 24.069 / 3.41× | 649.084 / 927.277 | 854.00 | 308,772 | 44/44 | 99.384% | Time/RSS gates fail |
| Shell / WebP75 | 17.521 / 4.68× | 577.250 / 791.026 | 304.84 | 308,772 | 44/44 | 99.384% | RSS −64.68%; time/RSS gates fail |
| Upstream Obscura / lossless WebP | 12.103 / 6.78× | 325.060 / 635.785 | 56.34 | 426,884 | 44/44 | 46.629% | KILL: admission/visual gates fail |

Full JS correctly prevents global-value copying: 60 skip, 40 render, none reuse.
Identical HTML cannot prove location-dependent JS equivalence. Obscura makes four
direct stylesheet attempts outside Go admission; the owned origin rejects them.
The production installer already rejects that upstream binary. These results
do not certify the unavailable derivative.

RGB agreement is 100 × (1 − mean absolute RGB error / 255), using Pillow against
four baseline CSS/SPA PNGs. It is **not SSIM or browser conformance**. Worst frame:
Chrome/shell 99.383%, Obscura 46.626%. Positive checks on this small corpus cannot
establish arbitrary SPA/CSS compatibility or universal 98% recall.

## Encoding and JS-only funnel

| Image class | Original PNG bytes | Chrome/shell WebP75 bytes | Reduction |
| --- | ---: | ---: | ---: |
| One static clone | 12,110 | 5,128 | **57.655%: per-image gate fails** |
| One CSS page | 531,262 | 30,994 | 94.166% |
| One SPA page | 531,231 | 31,088 | 94.148% |
| All 40 HTML images | 2,560,946 | 308,772 | 87.943% |
| All images including skipped APIs | 2,772,716 | 308,772 | 88.864% |

A separate actual Agent executeAndReport wire test receives eight completion
acknowledgements and uploads one image plus seven zero-byte references:
**87.5% fewer image bytes**, excluding envelopes. Real PG cases separately check
PNG/WebP references, MIME/thumbnail serving, idempotence and run/parent fences.
Image rows remain independent byte stores.

Full JS without screenshots: Chrome 16.167 s, fresh P95 673.254 ms, peak
832.38 MiB, zero image bytes, 44/44 checks: 32.83% faster than screenshot-bearing
Chrome on this corpus, not a lightweight DOM engine. CSS disabled took 17.660 s,
fresh P95 684.643 ms, 833.72 MiB: **9.24% slower**. That production option was
removed. No unused alternative encoder or Lightpanda adapter remains.

An earlier repeating-gradient stress corpus exceeded the original PNG 768 KiB
limit on all four CSS/SPA images. New WebP captures them, but dropped baseline
images cannot be used as a size-reduction comparison; those raw results stay
separate from the bounded-gradient matrix above.

## Tests and lifecycle

- Root full race PASS after the storage-compatibility refinement: Agent
  73.646 s, Control 121.691 s; real private PG, all root packages PASS, including
  PNG/WebP storage, protected serving, cross-run and stale-parent references.
- Final web full race after removing the CSS experiment: main package FAIL in
  74.847 s, browserfp PASS in 3.115 s; 138 passing actions, 17 failing actions
  including parents, 14 opt-in skips, no race warning. Seven original groups
  require the absent production launcher:
  TestBrowserScreenshotOtherFavicon, TestBrowserScreenshotModes,
  TestBrowserControlledExecution, TestBrowserDenyProxyWithoutFetch,
  TestBrowserProtocolRecollection, TestBrowserWholeSelectedCFF,
  TestBrowserCanonicalNavigationURL. No non-root skip was retained. The skipped
  groups are script-exception fixtures, three owned-local lifecycle groups,
  local IPC entry, Obscura module gate, screenshot revision/comparison fixtures,
  Obscura screenshot/request/concurrency/protocol fixtures, the production
  proxy-boundary opt-in and the matrix. The lifecycle and matrix groups were
  separately executed as described here; the skipped remainder is not claimed
  validated against the unavailable pinned derivative or production wrapper.
- New owned-local cluster/lifecycle race PASS, 21.391 s: eight jobs reach two
  contexts with cookie/localStorage isolation; queued work cancels. Infinite JS
  is killed in 2.548 s, ten captured PIDs reaped, profile removed, local recovery
  succeeds. Count and RSS retirement preserve active leases, drain them and
  reap old processes/profiles. Subsequent production start fails genuine
  preflight rather than bypassing it or choosing another engine.
- Actual helper-group SIGKILL reaps twelve Chrome-tree PIDs in 86.316 ms and six
  shell-tree PIDs in 35.431 ms, including zombie checks and the leakless owner.
- A real IPC generation/start race was found and fixed; old-reader failure and
  startup now share a lock. Focused race cases cover out-of-order replies,
  cancellation/restart, source lease fences, cache singleflight/mutation/failure,
  bounded frame decoding and reference acceptance.

**Production isolation remains unverified:** non-root, absent production
launcher, no usable privilege escalation. Positive install/UID/firewall/restart
acceptance requires a suitable privileged host. Local fixture success does not
replace that evidence. Root tests do not recurse into independent modules.
Fingerprint source is unchanged; Phase 0 records its full race separately.

## Reproduction and handoff

Harness: cmd/web-probe-worker/render_matrix_test.go. Discover tools on PATH,
supply the existing local fixture launcher with OBSCURA_TEST_LAUNCHER, and create
an ignored output directory. From the independent web module:

    GOMAXPROCS=1 WEB_BROWSER_CONTEXTS=1 WEB_SCREENSHOT_ENGINE=chrome \
      RENDER_MATRIX_FULL_JS=1 RENDER_MATRIX_OUTPUT="$MATRIX_OUTPUT" \
      go test -p 1 -count=1 -run '^TestRenderEngineMatrix$' -v .

Select WEB_SCREENSHOT_ENGINE=headless-shell or obscura explicitly; shell requires
chrome-headless-shell on PATH.
Omit RENDER_MATRIX_FULL_JS for DOM rules; RENDER_MATRIX_DOM_ONLY=1 omits capture.
The killed CSS-disable measurement predates removal. The reference was built
separately from d6e0c76 with the same matrix and sampler. Native local fixtures
do not prove production isolation.

Raw JSON, images and logs were held under ignored .cache/render-stage-a/ during
validation and removed after Stage B at the coordinator's request; the measured
tables and verdicts remain in these reports. No binary or runtime artifact is
committed. Measured candidate binary SHA256:
edff05b7a9b3c674bf396e7fe28dc9d4759184df163062f16dbd513dd688cd71;
reference: 1814b56fa0f8b9fb504246d45f2ee4e954aeb80b441bb05beee6f349761dd305.

Stage A at commit 425c154 was delivered with “待 Phase 0 合入 main 后接入官方
bench/diff_baseline.go 验收”. Phase 0 is now merged and the unchanged official
script/referee both PASS; actual wall/work/capture, RSS and accepted image bytes
are in [the Stage B audit packet](10x-stage-b.md), prepared for independent
Prompt 4 review. That correctness PASS does not establish the failed standalone
performance gates or production OS isolation.

The Stage A source commit did not modify AGENTS.md, IMPOSSIBLE.md, bench/, HTTP
permit lease schemas, fingerprint/Nuclei/PoC pipelines or port/service scheduling.
The coordinator subsequently authorized the Stage B append of the sanitized CSS
failure to IMPOSSIBLE.md; the other file boundaries remain unchanged. No sensitive host path,
production IP/account/resource ID or credential is included. No push or PR.

Primary sources: [official CfT manifest](https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json),
[pinned official shell archive](https://storage.googleapis.com/chrome-for-testing-public/158.0.8127.107/linux64/chrome-headless-shell-linux64.zip),
[Go WebP range issue](https://github.com/golang/go/issues/40173).
