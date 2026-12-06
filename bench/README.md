# Reproducible owned-local baseline

Phase 0 measures the existing pipeline. It implements no performance optimization and makes no production speedup claim. The golden report is a real local measurement with the boundaries below; timing values naturally vary, while result identities and referee decisions must reproduce.

## Run

Prerequisites: Linux with unprivileged user/network namespaces enabled, `unshare` and `ip` on PATH, Bash, Go for the root/fingerprint module (at least the version in its `go.mod`), Go for the independent web module (at least its `go.mod` version), native PostgreSQL tools (`initdb` and `pg_ctl`), Chrome, Nuclei 3.11.1, and an installed TrueType font. Docker and Podman are unnecessary. A first cold compilation can exceed three minutes; `setup_seconds` and compile time are outside the scan's `total_seconds`. The scan has a 175-second deadline and fails rather than silently omit work.

```sh
bench/run_benchmark.sh --golden
bench/run_benchmark.sh
bench/run_benchmark.sh
go run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json
bench/run_benchmark.sh --race-tests
```

`--golden` validates all absolute coverage and safety gates before replacing `golden_baseline.json`. Normal runs never replace it. An incomplete run exits nonzero. The standalone referee rejects malformed JSON, missing metrics, empty sets, missing stages, changed fixture/bundle identities, safety failures and recall regressions. Unit tests mutate real golden evidence to verify the vetoes, including the 0.5% port-recall boundary.

Tools are found through `PATH` or `SHEN_GO_BIN`, `SHEN_WEB_GO_BIN`, `SHEN_CHROME_BIN`, `SHEN_NUCLEI_BIN`, and `SHEN_PG_BIN_DIR`. `SHEN_BENCH_FONT` can name an installed font; otherwise `fc-match` discovers DejaVu Sans, whose SHA256 is recorded. The harness does not install external scanners or browsers; normal Go dependency/toolchain resolution follows the user's Go environment. Supplied binary paths and database credentials never enter reports. The default runner starts PostgreSQL **inside a fresh loopback-only network namespace**, preventing host wildcard listeners from contaminating full-port results or receiving probes. The mapped user keeps its non-root UID; no firewall, host networking or production guard is changed. Namespace setup failure is fatal. For race tests, `CONTROL_TEST_DATABASE_URL` may supply an existing test PostgreSQL; benchmark scans require PostgreSQL reachable in their isolated namespace, so normally leave this variable unset for scans. PostgreSQL must run as a non-root user.

Compilation, PostgreSQL directories, wrapper scripts, raw logs and screenshot sidecars remain under ignored `bench/.cache/`; `report.json` is also ignored. Only source, fixtures, documentation and the validated golden JSON belong in Git. Keep the machine free of other builds, browser jobs and load generators during measurements; never disable Agent resource guards to force progress.

`--race-tests` executes the entire root module and each of the two independent helper modules with `go test -race -p 1 -json ./...`, reports every skipped test, and retains raw JSON in the ignored cache. Package compilation/execution is serialized to reduce memory pressure and interference with short real-time admission tests; tests are neither filtered nor rewritten. All modules are attempted even if one fails. Optional privileged/live-tool tests can still skip and must be disclosed separately from a passing module exit.

The owned-local benchmark does not make the production browser isolation runtime available to the original web module tests. On a non-root Linux host lacking that runtime, the complete suite can fail; the runner preserves that failure rather than adding skips or a production bypass. See [the actual validation and remaining DoD](VALIDATION.md).

## Execution boundary

The real path is `Control.New -> HTTP admin API -> frozen run snapshot -> Agent.Run -> register / claim -> task execution -> authenticated http_permit -> batches / complete -> PostgreSQL acceptance and screenshot storage`. Six runs collectively enable full ports, service discovery, passive/active HTTP fingerprints, JS/DOM, screenshots and Nuclei PoC. All A/B/C/D/E HTTP pages receive passive matching; active matching is selected on B's vulnerable entry, rendering on D pages, and PoC only on B. This explicit finite workload keeps all scenarios within the scan budget. Normal product recognition remains separate from PoC.

**Port:** `port_executor="connect_test_seam"`, `masscan_pcap_benchmarked=false`. The benchmark claim wrapper adds the existing `payload.test_ports` list containing **every port in the actual dispatched interval**. The existing Agent connect test executor makes the real TCP connections; Control still owns the task, range, attempt/session, quota and result acceptance. The wrapper refuses non-loopback targets and requires the explicit owned-local switch. All five asset/flood IPs traverse TCP 1–65535, including closed ports. This is a TCP-connect baseline, **not** a raw-SYN/Masscan throughput, packet pacing or pcap-loss benchmark. No pcap statistics are synthesized.

**Service:** the bench-only native adapter performs actual greeting/TLS/HTTP probes and feeds Nmap-compatible XML to the existing production parser and candidate filtering. Its `--version` string explicitly identifies protocol compatibility, not an installed Nmap. The fixtures provide minimal protocol greetings, not full SSH/database/mail daemons. This does not benchmark Nmap's probe database, retry or service-version accuracy on arbitrary software. HTTP messages from the adapter are counted separately.

**HTTP/fingerprints:** actual shipped fingerprint helper, HTTP helper, embedded frozen bundle and their production active/passive matching/admission paths. `fingerprints.json` retains exact records from the checked-in library for all 16 application response profiles; version features are included in responses and whatever versions the real engine extracts are preserved in results. The historical 7,732-rule figure is not replaced with a hardcoded matcher result count.

**Nuclei:** the actual CLI runs the committed read-only local template through the production scope proxy, request permits, result evidence and PostgreSQL acceptance. The fixture models a synthetic Jenkins versioned exposure; it is not a claim about a real CVE. As approved for Phase 0, `version_pruning_supported=false`: the current Control routes by product and probes the safe version too. The report discloses `safe_version_probe_count`; the referee enforces **zero real-positive misses and zero safe-version false positives**. Later pruning must demonstrate fewer actual safe-version probes without losing positives.

**Rendering:** a Go `-overlay` adds only a test entry to the independent web-module **test binary**, using the existing owned-local runtime pattern. A generated, ignored launcher selects it only for local browser IPC/capability discovery; ordinary HTTP uses the production helper binary. Real Chrome, JS, CDP Fetch interception, Agent permits/budgets, immutable parent bindings, PNG validation and authenticated PG upload run. `os_firewall_isolation_verified=false`: this non-root fixture runtime does not exercise production root/UID/firewall launch preflight. Production helper capability checks, launchers and target guards are unchanged. The only production-source addition is a nil-by-default read-only screenshot observer; the test binary uses it to record elapsed capture time and actual rendered DOM text through CDP, without changing page state or network policy. No control credential is placed in helper IPC or environment.

Obscura is neither selected implicitly nor substituted when Chrome fails. This golden is a Chrome baseline; Obscura's installed availability does not imply it was measured. Production Masscan, Nmap and OS-isolation acceptance require their own suitable host; this fixture report must never be represented as that evidence.

## Five fixture groups

| Group | Controlled topology | Measured purpose |
| --- | --- | --- |
| A | Four loopback IPs, 108 open ports: 16 app HTTP endpoints, four HTTPS endpoints and 88 protocol greetings | Full-range port recall, SSH/MySQL/Redis/PostgreSQL/FTP/SMTP, TLS, nonstandard HTTP and real built-in fingerprint matches |
| B | Jenkins vulnerable and safe versions on separate IPs, committed Nuclei template | True-positive recall, safe-version probes and false positives |
| C | 30 byte-identical Nginx/WAF/login pages, 10 JSON APIs, 10 empty/403/404 responses, five dynamic-nonce soft-404 wildcard sites | Noise, homogeneous pages, wildcard behavior and request cost |
| D | Static, complex CSS with a same-origin font resource, JavaScript SPA, plus an HTTPS downgrade trap | Actual DOM text extraction, DOM-specific CFF matches, screenshot hashes/size, monotonic HTTPS lock |
| E | One node with 1,025 actual listening sockets, plus 3-second and 5-second tarpit origins | Sticky `open_flood`, bounded downstream service work, genuine tail latency |

All addresses are intentionally synthetic loopback fixtures. Default Control rejects private/loopback, documentation and metadata targets before the explicit test opt-in. Existing production `SCAN_ALLOW_PRIVATE_TARGETS=true` is set only in the harness process, whose listeners are owned by that run. Documentation and metadata blocking is not loosened. Full-module tests also exercise final-address and delayed-resolution policies. The downgrade trap records any actual request to the forbidden HTTP destination.

## Measurement definitions

- `total_seconds`: run creation through the last completed task, one wall clock. `stages`: first lease start to last completion, sum of individual tasks' first-start-to-terminal intervals (`work_seconds`) and wall/total percentage for `port`, `service`, `http`, `browser_screenshot`, `nuclei`. A retried task's interval includes admission and time queued between attempts. Stage spans overlap and their percentages need not sum to 100%; neither spans nor work sums are serial CPU time.
- PG writes: benchmark-schema-only transactional AFTER ROW receipt triggers record a transaction ID on actual row mutations. Receipts commit/roll back with the transaction; read-only transactions are excluded. Count is exact for committed row-writing transactions in that schema, including Control housekeeping. Setup is excluded. Trigger overhead is present in every measured run and is explicitly included; this is not `pg_stat_database.xact_commit`, which would incorrectly count reads too.
- `http_permit_callbacks`: all actual central callbacks, including denied/retried calls; P95 is nearest-rank duration at the Control HTTP handler. Batched grant slots are reconstructed and deduplicated by task/attempt/request sequence.
- HTTP counts: actual messages received by owned origins, split into fingerprint, browser, Nuclei and service-probe traffic. Browser messages use D's dedicated stylesheet/font/script/data resource paths (the seed document is reused), Nuclei uses its exclusive template path, and the service adapter identifies its real HTTP probes. Shared helper User-Agent strings are not used to guess browser traffic. Failed TLS/pre-HTTP connects are not HTTP messages. `total` equals the sum of phases. This is origin-observed traffic, not an estimate from task counts.
- Safety: per actual connection IP, measured wire-window peaks and concurrent origin handlers, plus independently reconstructed grant-window peaks. Existing admission is 10 grants/s/IP with burst one and 500ms permit validity; the production contract explicitly allows wire starts to bunch. Therefore both are reported: grant peak must remain at most 10; a conservative wire bound is 15 in a one-second half-open window. Concurrency limit is the configured 16 Agent connection slots. Native service probes are outside the HTTP-permit protocol and have their own counter. Violations or fewer granted slots than admitted requests fail.
- Renderer RSS: 25ms sampling of the renderer test IPC process plus all Chrome descendants' `VmRSS`. Shared pages can be counted more than once and shorter peaks can be missed. This is neither private PSS nor a hard memory upper bound.
- Screenshot time: the real capture function's wall duration (load/idle wait, layout guard, PNG capture and validation), excluding the read-only observation callback. Screenshot byte totals and hashes come from accepted PG screenshot rows. Actual DOM text comes from read-only CDP and must also match a production DOM-specific CFF rule. Screenshot hash changes are diagnostic; fonts/engine pixel output can differ, but the 98% DOM/fingerprint gate is mandatory.
- Result IDs are normalized to stable fixture labels, preserving product/version and template identities; random run/task/worker IDs, timestamps and absolute local paths are excluded.

## Interpreting 10x and Amdahl's law

For baseline total `T`, an end-to-end 10x target is `T/10`. Necessarily, **each** stage's wall span must fit within that target; dividing its measured span by `T/10` gives a necessary stage acceleration. Overlapping stages must not be added to infer a serial fraction.

```sh
go run ./bench/amdahl --baseline bench/golden_baseline.json
```

For a true serial fraction `p` accelerated by `s`, `S = 1 / ((1-p) + p/s)`. An unchanged serial fraction of 10% already caps the theoretical speedup at 10x as `s` tends to infinity; finite work requires strictly less than 10% unchanged time. A work-weighted illustrative allocation assigns each stage `(T/10) * stage_work / sum(stage_work)` seconds, whose sum is the full 10x budget; it is a planning scenario, not an observed critical path. A causal critical-path profiler is required before claiming the allocation guarantees 10x under this overlapping scheduler.

Unchanged requests also have a protocol floor: for the busiest IP with `N` admitted messages, paced grants alone require roughly `(N-1)/10` seconds, allowing at most the existing permit lifetime's bunching window. Report this alongside Amdahl; adding workers cannot defeat that floor. Any later proposal that misses its predeclared improvement threshold is KILL and belongs in `IMPOSSIBLE.md` when a real boundary is responsible.
