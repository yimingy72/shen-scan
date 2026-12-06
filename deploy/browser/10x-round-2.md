# Track 2 Round-2: honest resource coverage repair

Round-1 reviewed source dbeef0b03a4397c41d64b7da7da01da5ed2134b3
(tree 9ac0616e71682419a489582885dd9af18b3bbfee) and found one P1:
JS/DOM-only rendering aborted Image/Font/Other without recording incomplete
coverage. An absent initialization callback could therefore become a complete
negative. This patch restores the existing blocked/partial path. Independent
Round-2 acceptance is pending.

## Production change

When Screenshot=false omits Image, Font or Other, it now calls the existing
fail(e, "resource_type_blocked: ...") helper. That helper records the blocked
URL/method/reason, increments BlockedCount, sets output.Partial and sends CDP
FetchFailRequest. Existing protocol propagation makes JSDOM.state=partial,
Complete=false and stop_reason=browser-network-partial. Unaffected positive
matches remain available; omission is no longer treated as proof of absence.

Screenshot=true still loads permitted resources through the existing fixed-IP
Go transport and ordinary admission. This repair does not change SSRF/final-IP,
Host/SNI, UID/firewall, HTTPS-lock, per-IP permit or engine-selection logic.
It adds no production test-bypass switch or alternate renderer.

The original privileged screenshot-mode test also now requires partial coverage
when its JS-only case omits image/font resources. Its launcher requirement is
unchanged.

## Actual Chrome red/green regression

The new TestBrowserJSDOMResourceCallbacksOwnedLocal uses the existing owned-local
Chrome harness with a complete seeded HTML response, an owned asset server and
an owned sequenced admission endpoint. It discovers Chrome through PATH and a
real font through SHEN_BENCH_FONT or fontconfig. No binary/font fixture is added
to the repository. The actual engine was Chrome 158.0.8127.107, web Go 1.26.0;
root package checks used Go 1.25.3.

- Image: a legal same-origin small PNG initializes LoadedProduct.version and a
  body attribute only in the image's onload callback.
- Font: document.fonts.load and document.fonts.ready initialize a separate JS
  object and body attribute. Rejections are caught, so an unrelated script-error
  detector cannot make the test pass by masking missing resource coverage.
- Separate frozen JS and DOM rules must observe both initializations.
  A static positive DOM rule must survive partial coverage.
- Every dynamic case must actually execute rather than reuse cached evidence.
- Actual HTTP, sequenced permits and reported request counts must agree.
  The server rejects requests lacking the fixed logical Host and Go User-Agent.

Before the production fix, the new tests actually failed on the reviewed code:
both omitted resources produced complete=true, js=complete, callback matches
false/false, blocked=0 and zero HTTP/permits. Both screenshot-enabled positive
controls passed. The failing race command exited one in 7.052 seconds.

After the fix, the identical focused race command exits zero in 7.324 seconds:

| Resource | Screenshot | Complete / JS state | JS / DOM callback match | Actual HTTP / permits | Blocked |
| --- | --- | --- | --- | ---: | ---: |
| Image | false | false / partial | false / false | 0 / 0 | 1 |
| Image | true | true / complete | true / true | 1 / 1 | 0 |
| Font | false | false / partial | false / false | 0 / 0 | 1 |
| Font | true | true / complete | true / true | 1 / 1 | 0 |

The omitted requests carry the explicit Image or Font block reason and a
nonempty partial diagnostic. They never become complete negatives. The
screenshot-bearing controls prove that the initialization works through the
admitted transport. These owned-local tests do not certify production OS
isolation.

## Required race checks

All commands use GOMAXPROCS=1 and -p 1; packages are executed serially.
The root tests receive a real private native PostgreSQL, not skipped PG checks.

- Focused new real-browser race: PASS as above.
- First entire web-module race: FAIL, 77.754 seconds; browserfp PASS,
  3.283 seconds. New callback tests pass. Besides the seven original privileged
  launcher groups, the unchanged TestFullRunnerTruncationAndCancellation/decoded
  returned "httpx runner completed without OnResult" after 5.09 seconds during
  another track's root race. This original failure is preserved.
- Unchanged truncation/cancellation group rerun alone: PASS, 23.112 seconds;
  encoded 10.55 seconds, decoded 10.33 seconds, canceled 0.30 seconds. The HTTP
  pipeline, budgets and test assertions were not modified.
- Requested root package race with real PostgreSQL: PASS; 639 passing test
  actions, zero failures, 37 opt-in skips. Agent 75.035 seconds, Control 122.369
  seconds, bench/harness 1.318 seconds and bench/judge 1.448 seconds.
- Final entire web-module race recheck: main package FAIL in 81.863 seconds,
  browserfp PASS in 3.266 seconds; 145 passing actions, 17 failing actions
  including parents, 14 opt-in skips and no race warning. All new callbacks and
  the unchanged truncation/cancellation group pass. The remaining failures are
  exactly the seven original missing-launcher groups, not a full-green claim.

The original privileged web groups are TestBrowserScreenshotOtherFavicon,
TestBrowserScreenshotModes, TestBrowserControlledExecution,
TestBrowserDenyProxyWithoutFetch, TestBrowserProtocolRecollection,
TestBrowserWholeSelectedCFF and TestBrowserCanonicalNavigationURL. Missing
shen-browser-chrome on this non-root host remains an explicit failure; it is
not skipped or described as green.

The 14 web opt-in skips were:

    TestBrowserScriptExceptionLifecycle
    TestRenderPoolOwnedLocalIsolationAndTimeout
    TestRenderPoolOwnedLocalRecycleAndCanceledQueue
    TestRenderHelperGroupKillOwnedLocal
    TestIntegrationBrowserIPC
    TestObscuraModuleGate
    TestScreenshotRevisionComparison
    TestObscuraLocalScreenshot
    TestScreenshotEngineComparison
    TestObscuraLocalRequestBoundary
    TestObscuraResourceConcurrency
    TestObscuraProductionProxyBoundary
    TestObscuraLocalScreenshotProtocol
    TestRenderEngineMatrix

The new callback test has no fixture opt-in requirement and actually ran in the
complete suite. Chrome/font prerequisites were present; it did not skip.

Root opt-in skips are listed explicitly below. They require separate helper,
live-tool, corpus or integration configuration and are not claimed executed.
The real PostgreSQL-backed component tests did run.

Agent:

    TestFrozenNucleiRealHelperSwitches
    TestFingerprintHelperManifestAndErrorIsolation
    TestHelperMemoryPressureRealWarmCycles
    TestWebProbeSharedIPContention
    TestRealHTTPXCFFDiscovery
    TestNmapLoopbackHTTP
    TestNmapRealSilentDeadline
    TestRealNucleiBatchSingleResponseAndCancelResume
    TestRealNucleiBatchProxy502CannotBecomeTargetEvidence
    TestRealNucleiPoC
    TestRealNucleiRootPoC
    TestNucleiOriginalExecutionStates
    TestServiceThroughputRealNmapCoverage
    TestP2AgentEnrichmentRealHelper
    TestP2SlowTLSSupplementRefreshesOneLogicalRequest
    TestP2ClaimAdvertisesOnlyExactEnrichmentCapability
    TestP2RealEightRequestAndCrossOriginBoundary
    TestFullWebInlinePNGUsesVerifiedNavigationSource
    TestFullWebRealNavigationEvidence
    TestWebProbePoolParallelReuseAndCancelIsolation
    TestRealWebProbeHelpers
    TestWebProbeProcessReuseCancellationAndIdentity
    TestWebProbePermitsTLSPageAndIcons

Control:

    TestFingerprintCheckerBuildsAndValidates
    TestFingerprintExportFrozenNuclei
    TestFingerprintReimportBaselineManifest
    TestFingerprintReimportChangedPublicSemantics
    TestFingerprintNewTaskDoesNotTrustStaleDerivedManifest
    TestFingerprintTaskSnapshotAndLeaseDownload
    TestFullHTTPRealNavigationEvidence
    TestIntegrationHTTPToNucleiClosure/explicit_unknown
    TestIntegrationHTTPToNucleiClosure/automatic_exposure
    TestIntegrationHTTPToNucleiClosure/no_product_no_dispatch
    TestIntegrationBrowserAPI
    TestIntegrationRendererAgentControl
    TestServiceThroughputAcceptRealNmap
    TestLiveRuleSourcesAndClaimCapacity

Reproduction, with toolchains discovered/configured by the caller:

    cd cmd/web-probe-worker
    GOMAXPROCS=1 "$WEB_GO_BIN" test -race -p 1 -count=1 \
      -run '^TestBrowserJSDOMResourceCallbacksOwnedLocal$' -v .
    GOMAXPROCS=1 "$WEB_GO_BIN" test -race -p 1 -count=1 ./...
    cd ../..
    CONTROL_TEST_DATABASE_URL="$TEST_DB_URL" GOMAXPROCS=1 \
      "$ROOT_GO_BIN" test -race -p 1 \
      ./internal/agent/... ./internal/control/... ./bench/...

No official benchmark was run in this repair round, as requested. The Stage A/B
performance tables and official PASS refer to their documented earlier source;
they are not asserted as a new acceptance result for this fix. The independent
Round-2 reviewer owns the quiet-window full race and official benchmark rerun.

## Scope and hygiene

Production modification is limited to restoring the resource-omission call in
browser.go. The new test and the original screenshot-mode assertion cover the
honest coverage contract. Stage A/B documentation now states that omission makes
coverage partial and links this record.

AGENTS.md, bench/, fingerprint/Nuclei/port/service/http_permit source and schemas
are unchanged. No guard is relaxed, test is hidden or existing failure erased.
No machine-specific path, real target/account ID, credential or binary is added.
Owned PG/browser/test artifacts are cleaned before delivery; no push or PR.
