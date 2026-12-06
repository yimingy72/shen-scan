# Phase 0 validation

**Status: delivered for independent review; full Phase 0 DoD is NOT complete.** The golden and two full reruns pass, and root/fingerprint race suites pass; the complete web race suite still requires a privileged host with the production UID/firewall runtime. No production speedup or all-module green claim is made. The coordinator explicitly authorized this local commit with the blocker preserved.

Baseline source: `d6e0c76e0ee0aff3c233464bccf566c703364a32`, local branch `feat/10x-baseline-harness`. No push or PR is part of this task. Commands and definitions are in [README.md](README.md); machine-specific paths, raw logs, temporary PG data and images are excluded from Git.

## Actual benchmark runs

The golden and two consecutive complete reruns use an otherwise quiet machine and the same controlled workload. The runner executes the referee automatically. These differences are measurement variation, **not optimization speedups**.

| Metric | Golden | Rerun 1 | Rerun 2 |
| --- | ---: | ---: | ---: |
| End-to-end seconds | 53.289 | 52.334 | 49.517 |
| PG committed row-writing transactions | 1,268 | 1,222 | 1,172 |
| Central permit callbacks | 282 | 282 | 283 |
| Permit P95 ms | 20.001 | 22.206 | 23.416 |
| Actual HTTP messages | 234 | 234 | 234 |
| Renderer sampled peak RSS KiB | 906,648 | 891,484 | 901,724 |
| Accepted screenshot bytes | 255,805 | 255,805 | 255,805 |
| Port / core HTTP / Nuclei positive recall | 100% / 100% / 100% | 100% / 100% / 100% | 100% / 100% / 100% |
| DOM text / screenshot hashes identical | 3 / 3 | 3 / 3 | 3 / 3 |
| Safe-version probes / false positives | 1 / 0 | 1 / 0 | 1 / 0 |
| Safety violations / unadmitted requests | 0 / 0 | 0 / 0 | 0 / 0 |
| Referee | PASS | PASS | PASS |

End-to-end mean is **51.714 s**, population coefficient of variation **3.10%**. Wall spans include scheduler/admission gaps, so individual stage spans vary more than total runtime. The referee found identical port, HTTP fingerprint, vulnerability, DOM and screenshot identity sets across the reruns: 1,133 ports, 172 service records, 75 product/version identities, 22 core HTTP endpoints and one true Nuclei positive. HTTP splits are fingerprint **210**, Nuclei **2**, browser resources **6**, service-probe HTTP **16**. Eight protected-target negative checks and one actual HTTPS downgrade check pass.

The busiest IP reaches **10 granted slots/s** and **11 received messages/s** with peak HTTP concurrency **1**. The existing production permit contract permits wire starts to bunch within a 500ms validity window; the exact grant rate and conservative wire bound are audited separately. Do not describe this as a strict wire-arrival rate of at most 10/s. No rate cap is changed.

## Golden five-stage panorama

Start/end are seconds from the same end-to-end start. Work is summed task first-start-to-terminal lifetime, including queueing between attempts, not CPU execution time. Spans overlap and cannot be summed as a serial critical path.

| Stage | Start → end s | Wall span s | Work lifetime s | Wall / total | Tasks |
| --- | ---: | ---: | ---: | ---: | ---: |
| port | 5.206 → 34.573 | 29.367 | 20.634 | 55.11% | 5 |
| service | 19.518 → 39.685 | 20.167 | 7.837 | 37.84% | 44 |
| http | 5.258 → 53.273 | 48.016 | 64.940 | 90.10% | 83 |
| browser_screenshot | 19.745 → 31.696 | 11.951 | 5.986 | 22.43% | 3 |
| nuclei | 19.281 → 20.692 | 1.411 | 1.357 | 2.65% | 2 |

The golden capture function time is **0.577 s** for three accepted images; browser-stage lifetime also includes launch, resource loading, JS/DOM, admission and upload. Peak sampled renderer RSS is **885.40 MiB**, including IPC plus Chrome descendants and possible double-counted shared pages. Setup takes **1.664 s** after compilation and is reported separately.

## Amdahl target budget

Reproduce with `go run ./bench/amdahl --baseline bench/golden_baseline.json`. An end-to-end 10x result requires **T_new ≤ 5.329 s**. Each stage must individually fit within that entire budget; the final column below is a separate *illustrative serial allocation* proportional to observed work lifetimes, not a measured critical-path decomposition.

| Stage | Necessary wall upper bound s | Necessary wall acceleration | Illustrative allocated seconds |
| --- | ---: | ---: | ---: |
| port | 5.329 | 5.511x | 1.0913 |
| service | 5.329 | 3.784x | 0.4145 |
| http | 5.329 | 9.010x | 3.4347 |
| browser_screenshot | 5.329 | 2.243x | 0.3166 |
| nuclei | 5.329 | Already within this necessary bound | 0.0718 |

For a real serial fraction `p` accelerated by `s`, Amdahl gives `S=1/((1-p)+p/s)`. Accelerating only 80% can never exceed 5x; accelerating 90% approaches 10x only at infinite acceleration; accelerating 95% requires 19x acceleration of that work, and 99% requires 11x. A finite 10x outcome needs **less than 10% unchanged serial time**. The observed overlapping spans do not identify that causal serial fraction, so this report does not pretend that they do.

HTTP dominates this workload's span, but port/service and scheduler/admission gaps also need attention. The busiest IP receives 48 admitted messages: unchanged request count at 10 grants/s alone has a conservative floor of **4.2 s**, after allowing the existing 500ms bunching window. This leaves little room inside 5.329 s; adding workers cannot bypass that floor. Nuclei's small measured workload does not justify claiming its illustrative 0.0718 s allocation is currently achievable. Engine fidelity, frozen snapshots, quotas and stop/attempt fences remain mandatory.

No stage is first leased before **5.206 s**, already **9.77%** of the baseline total. Leaving this startup interval unchanged would leave only **0.123 s** of the 10x budget for subsequent work. Leaving both startup and the busiest IP's request count unchanged implies a conditional lower bound of about **9.406 s**, exceeding 5.329 s. Startup/admission planning and redundant request reduction therefore matter alongside matcher/renderer execution; these are measured constraints on future proposals, not Phase 0 optimizations.

## Real tool boundary

| Tool | Actual execution |
| --- | --- |
| Docker / Podman | Not installed or used; native Go runner and native PG |
| Root / fingerprint Go | Go 1.27.4 |
| Web helper Go | Go 1.26.0, separate module |
| PostgreSQL | Native 16.2, ephemeral, benchmark-only schema and row-write observers |
| Chrome | Real Google Chrome 158.0.8127.107 through overlay-only owned-local test IPC; actual Fetch/admission, DOM, screenshots and protected PG storage |
| Nuclei | Real 3.11.1 CLI, committed local template, production scope proxy and permit path |
| Obscura | Available locally but not selected or benchmarked; no implicit fallback |
| Masscan | Not used; existing connect test seam traverses each dispatched full TCP interval; no pcap statistics are forged |
| Nmap | Native Go greeting/TLS/HTTP adapter feeds the real XML parser; real Nmap accuracy/throughput is not measured |

Flags are explicit in JSON: `port_executor="connect_test_seam"`, `masscan_pcap_benchmarked=false`, `network_namespace_isolated=true`, `version_pruning_supported=false`, `os_firewall_isolation_verified=false`. The non-root browser test seam does not certify the production root/UID/firewall preflight.

## Race validation

The initial contended root run recorded 856 passing test actions, 24 optional skips and one failure in the pre-existing `TestPostgresHTTPBudgetSharedAdmissionAndFences`: twelve concurrent admission calls spanned enough time to receive two paced grants while the test expected one. The fingerprint module passed 126 test actions with two optional skips. The old 15-minute overall runner deadline terminated web-module startup/compilation before any web tests ran. Original output is retained in the ignored cache; the test and production rate logic are unchanged. The runner now allows 30 minutes and final validation uses full-module `go test -race -p 1 -json ./...` with a real native PG and reports skipped tests explicitly.

| Final full-module command | Passing test actions | Optional skips | Result |
| --- | ---: | ---: | --- |
| Root: `go test -race -p 1 -json ./...` | 857 | 24 | PASS, including the previously failing admission case |
| Fingerprint helper: `go test -race -p 1 -json ./...` | 126 | 2 | PASS |
| Web helper: `go test -race -p 1 -json ./...` | 132 | 10 | FAIL: 19 failed test actions, including parent cases; package also fails |

Seven top-level browser groups fail because existing Linux integration tests directly require the missing production UID/firewall launcher: `TestBrowserScreenshotOtherFavicon`, `TestBrowserScreenshotModes`, `TestBrowserControlledExecution`, `TestBrowserDenyProxyWithoutFetch`, `TestBrowserProtocolRecollection`, `TestBrowserWholeSelectedCFF`, and `TestBrowserCanonicalNavigationURL`. This non-root host has no usable privilege escalation or subordinate UID mapping; no tests, launcher checks or production guards were weakened or hidden.

The eighth failing group was `TestFullRunnerTruncationAndCancellation`, whose `encoded` subcase returned `httpx runner completed without OnResult` after 5.12 s under the concurrent full run. At the coordinator's request, the **unchanged** group was rerun alone:

```text
go test -race -p 1 -run '^TestFullRunnerTruncationAndCancellation$' -count=1 -v .
PASS TestFullRunnerTruncationAndCancellation (21.04s)
PASS encoded (10.31s)
PASS decoded (10.37s)
PASS canceled (0.37s)
ok scanplatform/webprobe 22.865s
```

That targeted pass does not replace the failed complete web suite. **Remaining DoD:** rerun the entire web module with race detection on a privileged host where the genuine production browser UID/firewall isolation runtime is installed, then independently review the fixed candidate. Optional live-archive, real-Nmap, opt-in Nuclei and production-isolation cases that skipped are not described as tested; the three benchmark runs separately exercise real Nuclei and owned-local Chrome.

All raw outputs remain local and ignored: `bench/.cache/race-initial-summary.log`, `race-initial-root.json`, `race-initial-fingerprint.json`, `race-summary.log`, `race-root.json`, `race-cmd-fingerprint-worker.json`, `race-cmd-web-probe-worker.json`, and `web-truncation-rerun.log` (the latter filenames are under the same cache directory). Golden/rerun outputs and JSON reports are also retained there. The committed evidence is the sanitized golden and this summary, not machine-specific raw logs.

## Public-tree audit

The 23 staged text files contain **zero** machine-specific absolute-path matches, credential/private-key pattern matches or unexpected binary artifacts. Address literals are controlled loopbacks and explicit protected-address negative fixtures; no production targets, cloud resource/account IDs or real credentials are included. `git diff --cached --check` passes. Runtime logs, screenshots and temporary databases are excluded from Git.
