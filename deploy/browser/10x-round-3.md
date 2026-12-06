# Track 2 Round-3: MIME/UTF-8 proof and XHTML origin isolation

Base under review: b53512a9df46fe1843adfeaaf50f6c49882b84b1,
tree 7a561b681aba9a0dcb77294349a78780e8509df0.
Round-2 found that treating XML/XHTML bytes as HTML tokenizer input could admit
a namespaced script to static reuse. This repair binds both optimization paths
to the response's actual format and proven decoding. Independent Round-3 review
is pending.

## Shared conservative proof

staticStructure/staticStructureAt now accept the complete response, not bare
body bytes. Before tokenization they require:

- Complete body, matching decoded length/SHA256 and valid UTF-8 bytes.
- Exactly one Content-Type field, counted case-insensitively, whose parsed
  media type is strictly text/html. XML, XHTML, SVG, other/missing MIME types and
  ambiguous duplicate fields cannot enter the proof.
- An explicit canonical UTF-8 HTTP charset, or a UTF-8 BOM when no charset is
  declared. Byte validity or a meta-only declaration is insufficient evidence
  of Chrome's selected decoding. Unknown/non-UTF-8 charsets, extended charset*
  forms, invalid bytes, NUL/UTF-16/32 encodings and UTF-7 BOM-like prefixes reject
  the shortcut. An explicit non-UTF-8 charset is rejected even with a UTF-8 BOM.
- No conflicting/unknown meta charset, duplicate charset attributes or
  http-equiv declaration. The existing conservative rule rejects even a UTF-8
  http-equiv pragma. Namespace-prefixed tags/attributes, xmlns declarations,
  foreign MathML and special select/template/frameset tree-builder contexts also
  refuse structural proof; a context-free tokenizer alone cannot establish them.

The BOM is removed only from tokenizer input. Original response bytes, digest,
headers and provenance are unchanged. The cache still requires exact bytes and
headers, static selected rules, frozen identities, run/attempt scope and the
existing source/lease checks.

Both renderClusterKey and the two reduced-settle call sites use this same
response-level proof. Proven static HTML may use 75 ms; every failed proof uses
the ordinary 400 ms minimum and existing bounded browser path. It does not gain
a special successful skip outcome. Existing content-applicability and target
guards remain unchanged; XHTML still uses Chrome's real XML parser.

No SSRF/final-IP, Host/SNI, UID/firewall, HTTPS lock, per-IP permit or engine
selection code is loosened. No production test bypass is introduced.

## Real two-origin Chrome regression

TestXHTMLOriginIsolationOwnedLocal has two distinct allowed logical origins
serving byte-identical application/xhtml+xml. Both contain the supplied XHTML
namespace alias and h:script assigning location.hostname to #ready.

The parent responses are actually collected through the existing fixed-IP Go
collector and sequenced admission: two HTTP requests, two permits. The browser
then uses those immutable seeds without additional target traffic. A single
frozen DOM rule matches only the second hostname.

Each origin is independently observed through uncached runBrowser, then exercised
through probeBrowser's real cache path in the same run scope. Tests cover both
Screenshot=false and Screenshot=true. The oracle verifies each origin's actual
DOM text; screenshot controls compare decoded RGBA pixels against the independent
own-origin frame and require different first/second frames.

The new regression was run against the actual reviewed source using an ignored
Go overlay of its original browser/cluster files, without changing production
guards. It failed in 10.703 seconds and reproduced:

| Reviewed source | First origin | Second origin |
| --- | --- | --- |
| JS/DOM only | own hostname, no second-host match | wrong cached result, matched=false, RenderSource set |
| With screenshot | own hostname and pixels | wrong cached result and first-origin pixels |

The independent uncached oracle saw the correct second hostname in both cases,
so missing JavaScript support is not mistaken for a cache regression.

Fixed-source focused race: PASS in 16.455 seconds, including all 47 encoding
boundary subcases and both real-browser screenshot modes. Both origins observe
their own hostname; the second alone matches the frozen DOM rule, neither has
RenderSource, and both images equal their own uncached pixels while differing
from each other. The actual XHTML browser group passes in 14.58 seconds.

An initial focused run exposed that the HTML tokenizer removes duplicate
attributes before returning tokens. The proof now also conservatively rejects
extra raw charset occurrences on charset meta elements, even when an occurrence
is in another attribute value; the duplicate-conflict case is included above.

The first full web-module race had 196 passing actions, 17 failures including
parents and 14 opt-in skips: main package 102.778 seconds, browserfp PASS in
3.291 seconds. Only the seven original privileged-launcher groups failed, with
no data race. Final recheck after the additional conservative tree-context cases
has 199 passing actions, 17 failures including parents and 14 opt-in skips:
main package 101.712 seconds, browserfp PASS in 3.126 seconds, no race warning.
All 50 format/encoding/tree-context boundary cases and the real XHTML tests pass.
The remaining failures are exclusively the original seven launcher groups; the
complete module is not described as green.

## Encoding boundary regression matrix

TestStaticDocumentFormatAndEncodingProof checks cache admission and settle
selection together. Positive controls include explicit/quoted UTF-8, valid
non-ASCII UTF-8, a matching UTF-8 meta and UTF-8 BOM cases.

Negative controls include XHTML, XML, text/xml, SVG, text/plain, missing MIME
even with BOM, missing charset, early/late meta-only declarations, UTF-16 labels
and UTF-16/32 BOMs, UTF-7 prefixes, NUL encodings, GBK, Shift_JIS, unknown/empty
charset, RFC 2231 charset*, conflicting HTTP parameters, invalid/overlong UTF-8,
encoded/conflicting/duplicate meta charsets, reordered/mixed-case http-equiv,
namespace markup, MathML and select/template/frameset contexts.
Duplicate/mixed-case Content-Type fields and
unproven/truncated bodies also reject both shortcuts.

The earlier static-proof tests now explicitly declare UTF-8 for positive
fixtures; missing charset has its own negative coverage. This narrows eligible
pages rather than silently asserting equivalence for sniffed decodings.
Historical Stage A performance on non-declared encodings must not be reused as
a fresh measurement for this stricter policy.

## Validation, scope and handoff

Only helper source/tests and the rendering reports change. No AGENTS.md, bench/,
fingerprint/Nuclei/port/service/http_permit code, schema, immutable observation
fence or production launcher is modified.

The initial coordinator CPU reservation was honored with read/edit-only work.
After release the old-source browser regression ran; a subsequent reserved
window paused all new builds/tests/Chrome work again until explicit release.
This repair does not run the official benchmark; the independent reviewer owns
that quiet-window rerun.

With toolchains and Chrome supplied through PATH/configuration, run from
cmd/web-probe-worker:

    GOMAXPROCS=1 "$WEB_GO_BIN" test -race -p 1 -count=1 \
      -run 'TestStaticDocumentFormatAndEncodingProof|TestXHTMLOriginIsolationOwnedLocal' -v .
    GOMAXPROCS=1 "$WEB_GO_BIN" test -race -p 1 -count=1 ./...

The seven existing privileged-launcher failures on this non-root host remain a
separate boundary; no non-root skip is added. The full result and opt-in skips
are recorded here. The failing groups are:

    TestBrowserScreenshotOtherFavicon
    TestBrowserScreenshotModes
    TestBrowserControlledExecution
    TestBrowserDenyProxyWithoutFetch
    TestBrowserProtocolRecollection
    TestBrowserWholeSelectedCFF
    TestBrowserCanonicalNavigationURL

The 14 existing opt-in skips are:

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

None of the new regressions skipped. Owned-local Chrome does not establish
production UID/firewall acceptance. This helper-only change does not modify root
interfaces; this repair round ran the requested full helper race, not a new root
suite or an official benchmark.

No machine-specific path, credential, real target/account ID or binary is added.
Ignored overlays, logs and owned test profiles are cleaned before local commit.
No push or PR.
