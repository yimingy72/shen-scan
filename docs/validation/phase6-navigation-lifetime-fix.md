# Phase 6：成功 TLS 握手的 watchdog 关闭竞态修复

**生产 Go 修改：是，仅 `cmd/web-probe-worker/full.go`。** 新增 `cmd/web-probe-worker/full_tls_lifetime_test.go`。原导航 fixture、Agent、`httpadmission`、所有权/信用状态机、Go module 文件、AGENTS 和整个 bench 未修改；此前已过审的 Phase 6 调度/扫描/指纹性能实现不改写。

父提交 `f598a70e795d59df5b25dc450ff8fccfa7318092`，父 Tree `0f2d5cd03b06f75f6d6ffafcac069d61987e3b8b`；保留 `775066b4`、所有既往报告与 IMPOSSIBLE 记录。本轮没有重跑官方 benchmark；生产修改已明确标记，供独立 Round-3 Gate 决定完整双配置实测，不将旧提交的性能数字冒充本修复的结果。

## 首次失败与隔离复测不能互相覆盖

独立 Round-2 对上述父对象的 Stage 1 为 100% 0-BLOCKER，官方双配置及独立 diff 均 PASS（默认 14.074500746s、固定 Go 单 P 15.673564360s）。根模块 fresh race 却在 `TestFullWebRealNavigationEvidence/multihop_resources` 的 0.30s 内失败，产生子项与父项共 2 个失败事件：

```text
GET http://127.0.0.1:36001/start giving up after 1 attempts:
Get https://127.0.0.1:36001/secure: readLoopPeekFailLocked:
read tcp 127.0.0.1:41390->127.0.0.1:36001: use of closed network connection
```

Round-2 根结果为 1111 pass / 2 fail / 18 optional skip / 0 race / 0 缺 PG skip。完成三模块后，同一冻结源码和真实 Web helper 的隔离 multihop_resources `-count=20` 全通过：20 子项 + 20 父项 = 40 通过事件、0 fail/skip/race、wall 21.206281s。原失败和这 20 次通过完整保留于本轮测试 JSON；隔离通过不是首次错误的解释。

## 根因与排除的路径

固定 full-profile 调用 httpx 的 fastdialer v0.5.19 TLS dialer。其 `fastdialer/dialer_private.go` 中 `closeAfterTimeout` 启动一个 goroutine，在 timeout context 与 handshake-done context 之间 select；握手成功后返回的取消函数先取消 handshake-done，再取消 timeout。若 watchdog 此后才开始 select，两路 Done 都已关闭，它仍可合法选择 timeout 分支，Close **已成功握手且返回给 HTTP transport 的同一 TLS socket**。这不是 timeout 到期，而是成功取消启用了关闭分支。被本端关闭的新连接尚无待收响应时，Go 1.26 transport 的 readLoopPeekFailLocked 恰好包装该错误。

该版本依赖源码 SHA256 为 `48a6b70508d73026f4ba6a6e055395c20652c53f69e8fa5a54ee9af4a28527f3`；未修改共享 module cache 或 vendor 依赖。检查三条路径得到：

- 双协议 listener 只在 peek 错误时关闭未分类连接，peek deadline 为 2s；正常 TLS 的首字节经 buffered reader 交给 tls.Server，target.Close 仍在整个测试返回后的 defer 中。0.30s 的客户端本端关闭不是这条服务端超时/清理路径，没有为通过测试放宽或改写 listener。
- full transport 原本就 DisableKeepAlives=true 且每个请求 Close=true，不能用空闲连接复用解释该新连接错误。runner.Close 在枚举返回后 defer 执行，未提前修改或新增 CloseIdleConnections。
- 网络预算为 1s、entry 为 5s，均未能在 0.30s 内自然到期；GotConn 的已知许可拒绝会存入独立 gate error，并只对确认未写 HTTP 的许可过期重入，不会被这个无 gate-error 的本端关闭文本替代。没有修改 permit、deadline 或现有重试语义。

首次独立失败没有 Close 栈，无法声称重建了那一次的全部调度。本轮以源码可达的错误分支、相同错误栈位置和父/修复源码的确定性对照验证根因，避免用随机重复直到全绿来代替解释。

## 最小修复与确定性回归

只替换 full-profile 中**已有 SDK TLS dialer**的分支：继续使用同一个固定 TCP dialer，在既有 admission context 内显式 `tls.Client(...).HandshakeContext(...)`，克隆原 SDK 的 cipher/min-version/renegotiation 配置，保持 SNI。外层同一个 wrapDial 仍覆盖整个 TCP+TLS 的 BeforeDial/AfterDial；握手失败先同步 Close，再退出。nil TLS dialer 分支不变。

没有增加目标请求重试或放大 timeout，没有修改 actual_ip 所有权、ConfirmWorkerStopped、attempt/session/nonce/tombstone/FIFO、110ms/90ms 配速、SSRF/最终 IP、httpsLocked 或完整根页/favicon 采集；`transport.go`、`lifetime.go` 与原导航测试均逐字不变。

`TestFullTransportCanceledHandshakeWatchdogCannotCloseSuccessfulTLS` 用 channel barrier 将成功取消的两个 Done 都置为 ready，再确定选择 SDK 合法的 timeout 关闭分支；等待 transport 的第二次 Close，使 readLoop 在登记待收响应前观察关闭，稳定得到**精确 readLoopPeekFailLocked**，没有 sleep 或随机 select 命中条件。admitted=false 是必须失败的旧 producer 控制，admitted=true 要求修复后恰好 1 次 TCP dial、1 次 wire 请求、1 条 attempt、正确 TLS/SNI，watchdog 不得关闭连接；不是放松原断言或用重试恢复结果。

`TestFullTLSCancellationJoinsPhysicalClose` 在真实 TCP 上等待 ClientHello，让服务端不发 ServerHello，再取消 context，以显式 Close barrier 阻塞物理关闭；RoundTrip 在 barrier 放行前不能返回，放行后必须以 context.Canceled 结束且 Close 已实际完成。该测试验证新显式 TLS 分支没有在后台握手/物理 Close 尚未结束时交还执行权。

仓外 overlay 仅把生产 full.go 恢复到父提交、保留新回归，作为独立负对照：20/20 次 admitted=true 失败，不把这组预期失败并入最终验收。修复源码的新回归 -race count20 为 80 通过事件；原完整导航 5 个变体各 count20 为 120 通过事件，0 fail/skip/race。

## Fresh 实测结果

所有运行固定 `GOMAXPROCS=1 GOFLAGS=-p=1`，测试均 `-race -p 1 -count=N -json`。实际 release FP 与修正后的真实 Web helper、仓外新建的 -race FP lifetime test helper、FINGERPRINT_CHECKER_BINARY 和两个真实 Nuclei 测试变量均显式设置；WEB_SCREENSHOT_ENGINE=chrome，未替换生产特权 launcher。新建独立 PG 只监听回环随机端口，Unix socket 关闭、max_connections=150，未复用其他数据库。三模块严格串行，源码自定向验证到 full fresh 未再改变。

| 运行 | Go 退出码 | pass（顶层/子项） | fail | optional skip | race | wall s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 父源码确定性负对照（预期失败） | 1 | 20（0/20） | 40 | 0 | 0 | 10.786602020 |
| 修复后新回归 ×20 | 0 | 80（40/40） | 0 | 0 | 0 | 6.011012793 |
| 完整导航 5 变体 ×20 | 0 | 120（20/100） | 0 | 0 | 0 | 46.889059305 |
| 根 fresh + 新 PG | 0 | 1113（492/621） | 0 | 18 | 0 | 416.650704145 |
| Fingerprint fresh | 0 | 173（66/107） | 0 | 4 | 0 | 203.672726870 |
| Web fresh | 1 | 215（61/154） | 17 | 14 | 0 | 120.719358921 |

根 fresh 要求的 0 fail / 0 data race / 0 缺 PG skip 已满足；Fingerprint 无失败。Web 保留既有七组缺少特权 shen-browser-chrome launcher 的边界，顶层 7 + 子项 10 = 17 失败事件，0 新增失败、0 data race，没有把该模块写成全绿：

- TestBrowserCanonicalNavigationURL
- TestBrowserControlledExecution
- TestBrowserDenyProxyWithoutFetch
- TestBrowserProtocolRecollection
- TestBrowserScreenshotModes
- TestBrowserScreenshotOtherFavicon
- TestBrowserWholeSelectedCFF

冻结源码清单 653 个 Go/module 文件，SHA256 `66d2881d351164f8d50cde26ebf44747d45f1736f3f2083f209311b774e39a82`；原始日志、失败长输出首尾摘录及完整输出哈希、每包结果、通过用例和 skip 原因见 [测试 JSON](phase6-navigation-lifetime-fix-tests.json)。负对照中出现的 closed-connection 日志是明确标记的预期控制，不是最终验收失败。

## 全部具名可选 skip

### 根：18

- `TestConnectSweepMicro`：connect_test.go:93: set STAGE_B_CONNECT_MICRO for actual full-range TCP micro
- `TestFrozenNucleiRealHelperSwitches`：fingerprint_review_test.go:22: set HTTP_FROZEN_RULES_OUTPUT and both TEST helper binaries
- `TestRealHTTPXCFFDiscovery`：httpx_test.go:160: set TEST_HTTPX_BINARY to the official httpx executable
- `TestNmapLoopbackHTTP`：nmap_test.go:182: set SCAN_NMAP_INTEGRATION=1 for installed Nmap against a loopback-only HTTP fixture
- `TestNmapRealSilentDeadline`：nmap_test.go:206: set SCAN_NMAP_INTEGRATION=1 for real loopback Nmap
- `TestFastPathRealNmapMicro`：service_fast_test.go:260: set STAGE_A_NMAP_BINARY for real Nmap service comparison
- `TestServiceThroughputRealNmapCoverage`：service_throughput_integration_test.go:23: set SERVICE_THROUGHPUT_NMAP_BINARY for real loopback Nmap coverage
- `TestFingerprintExportFrozenNuclei`：fingerprint_review_test.go:21: set HTTP_FROZEN_RULES_OUTPUT for the cross-helper fixture
- `TestFingerprintReimportChangedPublicSemantics`：fingerprint_review_test.go:218: set BASELINE_PUBLIC_BUNDLE and TEST_FINGERPRINT_BINARY
- `TestFullHTTPRealNavigationEvidence`：http_navigation_test.go:153: set TEST_FULL_NAVIGATION_EVIDENCE_DIR to Agent fixture output
- `TestIntegrationBrowserAPI`：http_nuclei_integration_test.go:536: set INTEGRATION_UI_NODE after building web/dist
- `TestIntegrationRendererAgentControl`：obscura_integration_test.go:33: set TEST_BROWSER_FIXTURE_HELPER to the owned-local harness
- `TestServiceThroughputAcceptRealNmap`：service_batch_test.go:221: set SERVICE_THROUGHPUT_NMAP_RESULTS after the real loopback fixture
- `TestLiveRuleSourcesAndClaimCapacity`：source_live_test.go:21: RULESOURCE_LIVE_TEST is not set
- `TestAuditOfficialNucleiArchive`：catalog_archive_test.go:18: set TEST_NUCLEI_TEMPLATES_DIR to an extracted official archive
- `TestConvertOfficialNucleiArchive`：nuclei_test.go:173: set TEST_NUCLEI_TEMPLATES_DIR to an extracted official archive
- `TestFetchOfficialNuclei`：nuclei_test.go:210: set TEST_RULESOURCE_LIVE=1 to download the official archive
- `TestConvertWappalyzerCorpus`：wappalyzer_test.go:50: set WAPPALYZER_FIXTURE to run the upstream corpus check

### Fingerprint：4

- `TestNucleiCorpusInventory`：inventory_test.go:18: set NUCLEI_FINGERPRINT_CORPUS to a pinned original source tree
- `TestPassivePipelineProfile`：passive_profile_test.go:21: set FP_PROFILE=1 to profile the embedded passive pipeline
- `TestPerformanceRealBundle`：performance_test.go:19: set FINGERPRINT_PERF_BUNDLE for the real bundle benchmark
- `TestStageAFingerprintMicrobenchmark`：pipeline_benchmark_test.go:22: opt-in controlled stage A experiment

### Web：14

- `TestBrowserScriptExceptionLifecycle`：browser_exceptions_test.go:16: set OBSCURA_TEST_LAUNCHER for owned local exception fixtures
- `TestRenderPoolOwnedLocalIsolationAndTimeout`：browser_pool_test.go:94: uses existing owned-local renderer harness; production isolation tested separately
- `TestRenderPoolOwnedLocalRecycleAndCanceledQueue`：browser_pool_test.go:218: uses existing owned-local renderer harness
- `TestRenderHelperGroupKillOwnedLocal`：browser_process_linux_test.go:29: uses existing owned-local IPC harness
- `TestIntegrationBrowserIPC`：integration_browser_test.go:14: explicit local integration entry point
- `TestObscuraModuleGate`：obscura_modules_test.go:134: set OBSCURA_TEST_LAUNCHER for owned local modules
- `TestScreenshotRevisionComparison`：obscura_modules_test.go:218: set SCREENSHOT_REVISION_DIR and OBSCURA_TEST_LAUNCHER
- `TestObscuraLocalScreenshot`：obscura_screenshot_test.go:271: set OBSCURA_TEST_LAUNCHER for owned local-fixture compatibility
- `TestScreenshotEngineComparison`：obscura_screenshot_test.go:398: set SCREENSHOT_BENCH_DIR and OBSCURA_TEST_LAUNCHER
- `TestObscuraLocalRequestBoundary`：obscura_screenshot_test.go:575: set OBSCURA_TEST_LAUNCHER for local compatibility
- `TestObscuraResourceConcurrency`：obscura_screenshot_test.go:636: set OBSCURA_TEST_LAUNCHER for owned local fixtures
- `TestObscuraProductionProxyBoundary`：obscura_screenshot_test.go:694: requires explicit OBSCURA_PRODUCTION_TEST=1 and installed root runtime
- `TestObscuraLocalScreenshotProtocol`：obscura_screenshot_test.go:727: set OBSCURA_TEST_LAUNCHER for owned local fixtures
- `TestRenderEngineMatrix`：render_matrix_test.go:25: controlled render experiment only

## 复现、脱敏与清理

通过 SHEN_GO_BIN / SHEN_WEB_GO_BIN / SHEN_NUCLEI_BIN / SHEN_PG_BIN_DIR 及实际 TEST helper 环境变量提供工具，产物置于仓外 scratch；先构建真实 release helpers 和 -race lifetime helper，随后运行：

```sh
(cd cmd/web-probe-worker && GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_WEB_GO_BIN" test -race -p 1 -count=20 -json . -run '^TestFull(TransportCanceledHandshakeWatchdogCannotCloseSuccessfulTLS|TLSCancellationJoinsPhysicalClose)$')
GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=20 -json ./internal/agent -run '^TestFullWebRealNavigationEvidence$'
GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=1 -json ./...
(cd cmd/fingerprint-worker && GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=1 -json ./...)
(cd cmd/web-probe-worker && GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_WEB_GO_BIN" test -race -p 1 -count=1 -json ./...)
```

负对照 overlay 只在仓外 materialize 父 full.go，不修改本地生产源码。固定 Go 单 P 仍使用两 vCPU 宿主，不冒充所有进程限制到一颗物理核。此报告不产生新的官方 total/ABCD/PG/permit/RPS/peak 性能数字，需由 Round-3 独立验证。

对主基准 f90eb11b 至当前提交的全量新增行及所有变更 JSON 解码后的 key/value 字符串执行 Python ipaddress 与嵌套 escape 扫描，仅 is_loopback 例外；文档和归档补丁也在范围内。共 46 个变更/新增文件、73223 条新增行、11 份 JSON、65454 个解码 key/value 字符串；非回环 IPv4/IPv6、本机路径、凭据/私钥/云 ID 候选和新增二进制均为 0。测试名称中的地址使用延续的稳定 guard 别名，未通过转义保留非回环 IP，日志原始 SHA256 在脱敏前计算。fixture HTTP URI 和非特权预检子测试名称中的普通片段不是本机路径，沿用独立 Gate 已确认的分类。

PG Stop 退出0，data 与所有仓外测试二进制删除，scratch overlay/脚本及子进程清理；AGENTS 与整个 bench 对主基准0 diff，原导航测试和 httpadmission 对父提交0 diff，IMPOSSIBLE 历史逐字保留并追加 P6-TLS-WATCHDOG，git diff --check 零告警。仅在本地 exp/10x-phase6-arch 提交，不 push、不建 PR。
