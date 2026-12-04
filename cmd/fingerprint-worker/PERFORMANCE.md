# Worker memory and active HTTP performance

Base: `c0a2ee64251b14c03f78aa9fa5189f0146221ad4` (`origin/main`, verified before edits).
Branch: `yimingy72/fp-web-perf-arch`. All changes are confined to `cmd/fingerprint-worker/` and `cmd/web-probe-worker/`; no push or PR.

## Implementation

- Runtime package loading verifies canonical JSON, schema, size limits and all raw, decompressed and effective SHA256 digests through `fb.Decode`/`fb.Validate`, then builds engines once. Preparation and `--check-bundle` retain full semantic regeneration. A subprocess test counts one runtime hub compilation and rejects rehashed effective-payload tampering through `--check-bundle`.
- The hub retains lightweight metadata for strict stateless root templates, reuses its compiled passive operators and Aho-Corasick index for batch matching, and uses an ID map for active lookup. Original template IDs, order, names, request counts and hashes remain unchanged. Negative, short-word and regex index fallbacks avoid false negatives; parity tests cover neutron results and active `MatchDetail`, including charset/compressed-header evidence.
- Simple root units use one admitted GET, or zero requests with complete retained GET evidence. Independent genuine active units use four workers, identical source records and concurrent GETs are deduplicated, and stateful chains execute sequentially without response caching. Per-unit errors/cache policy/request accounting stay separate from locked shared transport state. Cookie/private/no-store responses can be reused only by independent probes within the same target execution.
- A worker-local admission gate supports pinned-IP/SNI keep-alive connections and a shared permit client without changing the shared admission package. Request URL/sequence stay local to each permit call; grants are checked before socket acquisition and at `GotConn`. Hidden transport retries are rejected before a second write, preserving request budgets. Three consecutive initial network failures stop dispatch with `target_unreachable`; uncompleted units remain resumable. JSON evidence reservations and response-header bounds limit segment output.
- Fingerprint worker defaults to GC=50 and a 256 MiB soft Go memory limit when `GOMEMLIMIT` is unset, and releases startup garbage. Both immutable manifest projections use one temporary catalog before engine loading. Nuclei compilation is cached by ID+SHA256 with 128-entry/16 MiB source-size bounds.
- Web-probe defaults to GC=50 and a 192 MiB soft Go memory limit when `GOMEMLIMIT` is unset and releases temporary Wappalyzer compilation buffers. Chrome remains the default screenshot engine. Idle browser release defaults to 15 seconds; `BROWSER_IDLE_SECONDS` is clamped to 5–300 seconds.

The real hub corpus contains **3130** strict simple roots and **9** other templates, rather than 3131/8: nginx includes an extractor and has `pr.independent == false`. It remains on the compiled active path. The dynamic-target regression tests the entire simple corpus plus two stateless controls (3132 units), with one fresh GET and zero retained-evidence GETs.

## Measurements

| Measurement (median of 3) | Before (`c0a2ee6`) | After |
| --- | ---: | ---: |
| fingerprint `--bundle-file` startup | 7.596 s | 2.705 s |
| fingerprint idle RSS | 543.79 MiB | 242.27 MiB |
| Active execution, dynamic target | 14.372239 s | 0.024728 s |
| Active target HTTP requests | 3175 | 46 |
| Completed active units | 3192 | 3192 |
| web-probe full-profile RSS, real CFF | 221.02 MiB | 179.87 MiB |

This is about 2.8x faster startup, 55% lower fingerprint RSS, 581x lower local active execution latency, 69x fewer active HTTP requests, and 19% lower web-probe RSS. The root batch alone performs one fresh GET or zero GETs with retained evidence; the 46-request measurement includes all genuinely active native/hub units too.

Individual samples (before / after): startup seconds `[7.595603, 7.603017, 7.523955]` / `[2.828936, 2.705364, 2.689077]`; fingerprint RSS MiB `[505.23, 547.97, 543.79]` / `[241.50, 243.21, 242.27]`; active seconds `[14.372239, 14.531568, 14.022353]` / `[0.024728, 0.029110, 0.023150]`; web RSS MiB `[221.02, 212.57, 222.79]` / `[182.66, 179.32, 179.87]`. The web snapshot warm-up/probe reply latency measured by the RSS driver was 0.915s / 1.122s: explicit collection trades some first-snapshot CPU time for lower retained memory.

Method: Linux 5.15 x86_64, two visible CPUs; non-race binaries built from a clean archive of the base and this implementation. Fingerprint uses Go 1.25.3; web-probe uses its selected Go 1.26.0 toolchain. Report medians of three runs. The shared heavy-build lock serializes the benchmark against other worker builds/tests. These are local measurements, not measurements on the production ECS node.

Fingerprint startup is process execution to its first JSONL reply with `--bundle-file`; RSS is `/proc/PID/status` VmRSS two seconds later while the worker remains alive. Each web sample performs a `web-full-v2` HTTP probe with passive matching and the real 7607-app Wappalyzer snapshot, then measures RSS two seconds after its reply. Browser rendering is disabled for this worker-RSS measurement, so Chrome RSS is excluded. `GOMEMLIMIT` is unset for both versions. Startup is a cold process with a warm filesystem cache.

Active measurements use `TestPerformanceRealBundle` with the real prepared bundle and a local Go `httptest.Server` returning `Set-Cookie: sid=abc` and `Cache-Control: private, no-store`, without admission rate limiting or retained responses. Engine loading is outside the timed active phase. Every run completes all 3192 units. The admission fixture grants each request immediately; production 10-RPS queuing is not simulated.

Inputs:

- Prepared v2 package: SHA256 `8a01e3b419b33a7c0350931d1c90d4a02a6defe7ecdfd6b508db4a523c765363`, 7,475,226 bytes, prepared by the base binary from its real vendored resources.
- Loaded source records: fingers 8727, FingerprintHub 3139, EHole 958, Goby 7084 of 7085, aliases 39; the original malformed Goby record remains rejected with evidence.
- CFF snapshot: wappalyzergo v0.2.96 `fingerprints_data.json`, SHA256 `349c5bd2daf5cb3cbdf96c814bfc8caa14af1ffd81aaaee4f4c6e9361409fdcc`, 3,769,604 bytes, 7607 apps.
- Frozen manifest: `14eb473b7b4f58c30226371590a896d81f84c06a82f2c149e6cd761882f75df1`.
- Frozen indexed manifest: `1d3e2e2fcc1e1cfe1de393f11f00864cf0d0917ffaa827d73c5b94645f4d5fe0`.

Reproduction (run from the fingerprint module for the Go measurement):

```sh
FINGERPRINT_PERF_BUNDLE=/path/to/prepared.json go test -run '^TestPerformanceRealBundle$' -v -count=3
python3 benchmark_workers.py /path/to/fingerprint-worker /path/to/web-probe-worker /path/to/prepared.json /path/to/fingerprints_data.json
```

## Validation

- `FINGERPRINT_PERF_BUNDLE=/tmp/fp-perf-arch/prepared.json go test -race ./...` in fingerprint-worker passed (164.028s), including the entire real active corpus under race instrumentation, frozen manifest assertions, original bundle tests and all new regression tests.
- `go test -race ./...` in web-probe-worker ran and fails seven existing browser integration tests because `/usr/local/libexec/shen-browser-chrome` is absent and this host is nonroot. The clean base reproduces all seven missing-launcher failures; it also had timing failures in two existing truncation subtests during its run. No production isolation bypass or host installation was introduced.
- `go test -race -run TestBrowserIdle -count=1 ./...` passes: webprobe 1.994s, browserfp 1.032s (no selected tests).
- Latest focused fingerprint race validation passed (12.676s) for active batching, concurrency/deduplication, fast-fail/budgets, matcher parity, runtime bundle integrity/CLI compilation, and bounded Nuclei caching.
- `go test -race ./... -skip '^(TestBrowserScreenshotOtherFavicon|TestBrowserScreenshotModes|TestBrowserControlledExecution|TestBrowserDenyProxyWithoutFetch|TestBrowserProtocolRecollection|TestBrowserWholeSelectedCFF|TestBrowserCanonicalNavigationURL)$'` passes in web-probe-worker: webprobe 73.756s, browserfp 3.184s. This excludes exactly the seven top-level tests that require the unavailable production launcher; it does not replace the failed full-suite result.

Commands above use `go` as shorthand for `/var/lib/orca/.local/go/bin/go`, which was outside this session's PATH.

Remaining verification: rerun the full browser integration suite on a host with the production root/UID/firewall launcher installed. Independent coordinator review remains required before any push or PR.

## Changed files

```text
cmd/fingerprint-worker/PERFORMANCE.md
cmd/fingerprint-worker/active.go
cmd/fingerprint-worker/active_admission.go
cmd/fingerprint-worker/active_performance_test.go
cmd/fingerprint-worker/active_transport.go
cmd/fingerprint-worker/benchmark_workers.py
cmd/fingerprint-worker/bundle.go
cmd/fingerprint-worker/bundle_runtime_test.go
cmd/fingerprint-worker/full_bundle_test.go
cmd/fingerprint-worker/hub_batch_test.go
cmd/fingerprint-worker/main.go
cmd/fingerprint-worker/nuclei.go
cmd/fingerprint-worker/nuclei_cache_test.go
cmd/fingerprint-worker/performance_test.go
cmd/fingerprint-worker/third_party/fingers/fingerprinthub/ac_index.go
cmd/fingerprint-worker/third_party/fingers/fingerprinthub/active.go
cmd/fingerprint-worker/third_party/fingers/fingerprinthub/fingerprinthub.go
cmd/fingerprint-worker/third_party/fingers/fingerprinthub/passive_template.go
cmd/web-probe-worker/browser_idle_test.go
cmd/web-probe-worker/browser_protocol.go
cmd/web-probe-worker/main.go
```
