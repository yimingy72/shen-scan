# Track 2 Round-4: HTTP Refresh remains eligible for guarded rendering

Reviewed base: a6505428e7ddbb56786da8cd8d450cd83d5f69f6,
tree 7800e9b482d54b97aa4b57ffd601d828525733d6.
Round-3 found that the shared render filter could discard an empty response or
small error page carrying an HTTP Refresh navigation. This repair leaves those
responses eligible for the existing guarded browser path. Independent Round-4
acceptance is pending.

## Shared filter change

RenderSkipReason examines every response header name case-insensitively before
the empty-body, content-type and plain-error shortcuts. Any nonempty Refresh
value returns no skip reason, including a later value after an empty first
field. The filter does not parse or follow the destination. Missing, empty or
whitespace-only values retain the ordinary proven-empty-response behavior.

This is the only production change. The Agent, Control and browser use the same
predicate; no caller-specific navigation implementation is introduced. Existing
same-origin document interception, redirect budgets, fixed-IP Go transport,
HTTPS monotonicity, sequenced admission and source/lease checks remain in place.
UID/firewall, SSRF, per-IP permits and explicit renderer selection are unchanged.

## Regression coverage

TestRenderSkipRefreshRemainsEligible covers three header-name spellings across
empty 200 HTML, plain 403 HTML, plain 404 HTML, non-HTML text and JSON responses.
Every one of the 15 combinations remains eligible. Missing/empty/whitespace-only
Refresh controls still permit the proven-empty-response skip.

TestBrowserHTTPRefreshOwnedLocal uses the existing owned-local Chrome harness,
an actual HTTP parent collection and the ordinary sequenced admission endpoint.
It discovers Chrome through PATH and adds no binary or production bypass.
Each of the following is exercised with Screenshot=false and Screenshot=true:

- An empty 200 root response with Content-Length: 0 and Refresh: 0; url=/ready.
- A small plain 403 or 404 HTML body with the same Refresh response header.
- An empty 200 with Refresh pointing to a different owned origin.

The allowed destination exposes separate positive frozen JS and DOM rules and
a green background. Positive cases must match both rules, capture destination
pixels only when requested, and report the destination as its own fixed-IP HTTP
attempt. Screenshot-enabled cases require complete JS/DOM and screenshot
coverage unless navigation cancels the old document's favicon after its Go
fetch; that exact Invalid InterceptionId diagnostic must remain Partial. Other
block reasons fail the regression. The immutable seed and the child
and parent execution identities must remain unchanged; RenderSource must be
absent.

Each same-origin case requires one parent entry collection and one browser
destination request. The seeded entry is not recollected. Chrome can also
request the empty entry's default favicon before navigation: the screenshot
path admits and accounts for at most one such request; JS/DOM-only explicitly
blocks Other and preserves Partial while retaining both positive rule matches.
The regression verifies that only this exact favicon omission can cause partial
positive coverage; it never converts a blocked resource into complete evidence.

Every actual HTTP request must have its own sequenced permit and matching
reported attempt. Cross-origin cases require no destination HTTP attempt and
zero outside-origin traffic, plus an explicit outside_fixed_origin block and
incomplete coverage. Only the original parent and an optional admitted same-origin
favicon may make HTTP requests in those cases. A filter not_applicable result
cannot satisfy the cross-origin regression.

These owned-local tests exercise the production collection/interception code;
they do not certify the privileged production OS firewall boundary.

## Validation record

All compilations and tests use GOMAXPROCS=1, -p 1 and bounded browser contexts.
The coordinator's quiet CPU pause was honored; testing began after release.

The 15 new predicate subcases fail on the actual reviewed render.go through an
ignored Go overlay: empty-response, plain-error-page and non-html-content-type
reproduce the erroneous skip. The red package exits one in 0.026 seconds.
Fixed-source internal/webevidence full race passes in 1.023 seconds with 18
passing test actions, zero failures and zero skips.

Affected root package race against a private native PostgreSQL passes with 597
passing test actions, zero failures and 37 existing opt-in integration skips.
Agent passes in 73.376 seconds and Control in 108.624 seconds. The PostgreSQL
component tests actually run; they are not skipped. The 37 optional helper,
external-tool and integration skips are the same named Agent/Control cases
listed in [the Round-2 record](10x-round-2.md#required-race-checks). No race warning
is present. The owned PostgreSQL is stopped before browser testing.

The real Chrome regression against the reviewed production predicate also fails
through the same Go overlay in 2.896 seconds (2.463 seconds when rerun with the
final fixture): all eight cases incorrectly return
Complete=true and JSDOM.state=not_applicable, with empty-response or
plain-error-page. They make only the parent HTTP request/permit, produce no
destination matches and never reach navigation interception. The real browser
is present; this red result is not a missing-engine skip.

The first fixed-source browser run exposed an overly narrow test assumption:
the empty entry initiates its default favicon before Refresh. JS/DOM signals
already matched, but the existing omission policy honestly made coverage Partial;
the screenshot control also needed a separately admitted favicon. The fixture now
serves an in-memory generated one-pixel PNG and verifies those actual attempts,
permits and explicit omission diagnostics. No production behavior is changed to
make that control pass.

The initial focused real Chrome race passes in 11.131 seconds with nine passing
actions (eight subcases and their parent), zero failures and zero skips:

| Initial path | Screenshot | JS / DOM rule matches | Actual HTTP / permits | Browser HTTP attempts | Result |
| --- | --- | --- | ---: | ---: | --- |
| Empty 200 root | false | both | 2 / 2 | 1 | partial: default favicon explicitly omitted |
| Plain 403 | false | both | 2 / 2 | 1 | partial: default favicon explicitly omitted |
| Plain 404 | false | both | 2 / 2 | 1 | partial: default favicon explicitly omitted |
| Empty 200 root | true | both | 3 / 3 | 2 | complete; destination pixels |
| Plain 403 | true | both | 3 / 3 | 2 | complete; destination pixels |
| Plain 404 | true | both | 3 / 3 | 2 | complete; destination pixels |
| Cross-origin Refresh | false | neither | 1 / 1 | 0 | incomplete; outside origin and favicon blocked |
| Cross-origin Refresh | true | neither | 2 / 2 | 1 | incomplete; outside origin blocked; own favicon admitted |

Every original parent and child identity check passes. Cross-origin HTTP hits
are zero in both modes. All screenshot-enabled positive controls verify the
destination background pixel; no JS/DOM-only case captures a screenshot.

The first complete helper race has 206 passing actions, 19 failed actions and
14 existing opt-in skips: main package 106.511 seconds, browserfp PASS in 3.168
seconds. Besides the 17 actions belonging to the seven existing privileged
launcher groups, one new screenshot control and its parent fail because a
favicon receives the navigation cancellation described above. A three-run
diagnostic reproduces its exact resource_fulfill_failed / Invalid InterceptionId
reason on the old document's favicon; destination JS/DOM signals and separately
admitted HTTP requests remain correct. The final regression requires honest
partial coverage for this exact resource condition and still verifies decoded
destination pixels, source identity and every request/permit. No production
exception or successful-completion exemption is added.

After that assertion repair, three consecutive full real-browser regressions
pass in 28.335 seconds: 27 passing actions (24 browser subcases and three
parents), zero failures and zero skips. Each run verifies all six same-origin
JS/DOM positive cases, three screenshot pixel controls and both cross-origin
guards. Screenshot controls were complete in this repeated sample; the exact
navigation-canceled favicon remains covered by the explicit Partial assertion.

After the next explicit CPU release, the final complete helper race has 208
passing actions, 17 failed actions and 14 existing opt-in skips: main package
FAIL in 102.873 seconds, browserfp PASS in 3.134 seconds, no race warning. All
new Refresh regressions and the previous resource-callback, XHTML and UTF-8
regressions pass. The Refresh rows have the same counts/states as the table
above; all three screenshot controls are complete in this final full run.

The remaining failures belong exclusively to the seven unchanged groups that
require the unavailable privileged shen-browser-chrome launcher on this non-root
host; they are preserved as failures, not skipped or called green:

    TestBrowserScreenshotOtherFavicon
    TestBrowserScreenshotModes
    TestBrowserControlledExecution
    TestBrowserDenyProxyWithoutFetch
    TestBrowserProtocolRecollection
    TestBrowserWholeSelectedCFF
    TestBrowserCanonicalNavigationURL

The 14 optional skips are:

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

Reproduction with caller-configured toolchains and an owned test PostgreSQL:

    GOMAXPROCS=1 "$ROOT_GO_BIN" test -race -p 1 -count=1 ./internal/webevidence
    CONTROL_TEST_DATABASE_URL="$TEST_DB_URL" GOMAXPROCS=1 \
      "$ROOT_GO_BIN" test -race -p 1 -count=1 \
      ./internal/agent/... ./internal/control/...
    cd cmd/web-probe-worker
    GOMAXPROCS=1 "$WEB_GO_BIN" test -race -p 1 -count=1 \
      -run '^TestBrowserHTTPRefreshOwnedLocal$' -v .
    GOMAXPROCS=1 "$WEB_GO_BIN" test -race -p 1 -count=1 ./...

No official benchmark is run in this repair round, as requested. Historical
Stage A/B performance measurements are not a fresh acceptance result for this
source. The independent Round-4 reviewer owns the final benchmark rerun.

## Scope and hygiene

AGENTS.md, bench/, fingerprint/Nuclei/port/service/http_permit sources and schemas
are unchanged. The resource-omission Partial repair and strict HTML/UTF-8 proof
are retained. No local absolute path, production identity, credential or binary
is added. Owned test/browser/PostgreSQL artifacts are cleaned before delivery;
no push or PR.
