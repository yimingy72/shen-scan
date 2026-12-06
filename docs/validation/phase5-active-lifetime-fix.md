# Phase 5 P1：主动 helper 的物理连接关闭证明

父提交：`24bbf493c102c78749a1d364dc9671509bdb8687`，Tree `a271c1f988a6ec4d23a485f12cc9d0af57f750d5`。本轮只修复主动 Fingerprint transport、其 IPC 关闭证明及对应测试；Agent/Control 生产代码和已经过审的其余优化未变。按本轮指令未重复官方 benchmark，也未重跑 Web 模块；此前性能样本不冒充本次提交的独立性能验收。

## 修复依据

此前 `SocketsClosed=true` 的依据不足：四个模板 worker 返回和 `CloseIdleConnections()` 不会等待标准 transport 的后台拨号。指定 Go 1.25.3 源码中，`getConn` 使用 `WithoutCancel` 并可在取消时直接返回；默认 TLS 握手又在 TCP `DialContext` 返回之后运行。因此只恢复 TCP dial 的请求 context，仍不能证明目标 socket 已关闭。此失败和修复证据追加到 `IMPOSSIBLE.md`，保留原历史。

本轮还核对了同一标准库的 `persistConn.closeLocked`：它先 `decConnsPerHost`，再调用 `Conn.Close`。即使设置每 host 只有一个连接，也不能把计数减少当作物理关闭完成。

## 关闭协议

- 每个主动 transport 的固定实际 IP 持有一个进程内 IP lease。本 transport 的请求槽逐个执行四个模板 worker；正常 keepalive 空闲连接继续持有这个 lease，直至完整 segment 关闭。不同实际 IP 使用独立 lease 和 transport，不共享等待锁。
- 每个连接池 generation 在 mutex 下登记 dial、取消函数和物理连接。关闭先标记 generation closed，拒绝后来才进入的 transport 回调，再取消全部在途上下文、合并等待所有物理 `Close()`、join 计数中的拨号及握手，最后清理 idle transport。晚返回的 dial 结果也必须在计数退出前关闭，不能逃逸。
- 自定义 `DialTLSContext` 完整包裹 TCP dial 和绑定请求/segment 取消及握手超时的 `tls.Client.HandshakeContext`，不使用 transport 隐式 `addTLS`。TLS 配置按 generation 克隆，保留 SNI、协议协商及证书配置；返回具体 `tls.Conn`，其底层 physical Conn 的 `Close` 由 `sync.Once` 合并。HTTP/1.1 与 h2 的协商和正常复用均有真实 TLS 回归。
- 发生错误或取消时，先关闭并 join 本 generation，再释放实际 IP lease；任何新 generation 都在旧 generation 排空后建立。同池重拨也先 join 旧物理连接，不能依赖 `MaxConnsPerHost` 的提前减计数。正常成功请求保留同池复用能力，不按每个请求强制重新握手。
- `activeTransport.close()` 取消生命周期、等待正在执行的本地请求槽、完整关闭连接池，返回可核验的 bool。只要物理 Close 报错或追踪集合未排空，就保留 lease 并返回 false；阻塞的 Close/dial 不会提前返回成功证明。原有父级 IPC 截止仍可执行 helper kill + Wait，不能把等待超时当成关闭。
- `executeActivePlanWithProof` 在建立 transport 后先将证明设为 false，只有 defer 中完整关闭成功才设为 true。`main` 直接使用这个证明；单规则错误、partial 结果或外层 nil error 均不能代替它。纯被动和创建 transport 前的失败没有目标 I/O。Agent 对 false 证明保留 pin、必要时 kill + Wait 的既有代码没有修改。

原保留证据回归会同时保留前后两个 segment transport；现在在启动后一个 segment 前，显式关闭并断言前一 segment 的物理证明，再继续原有“带 body 的 GET 不得为无 body GET 提供种子”断言。没有删除该测试或改变其命中、请求与证据要求。

## 对抗性回归

1. 真实 TCP 监听器接收 ClientHello 后不回复 TLS，取消模板或 segment，时间短于 3 秒握手超时；请求返回前必须完成物理 Close，随即对同 IP 的新端口和域名别名请求。测试计入真实对端 EOF acknowledgement，连接峰值为 1。
2. 分别把原始 dial 返回和物理 Close 阻塞在显式 barrier：同 IP 后续 transport、关闭证明均被阻塞，不同 IP 的真实 HTTP 请求能完成，等待者能取消；释放 barrier 后所有操作 join，同 IP 才继续。另有同池重拨回归，验证旧 Close 未返回时 dial 次数仍为 1。
3. 真实 PG、两个 Agent 和 race 仪器化 Fingerprint helper 子进程：helper 执行真实主动计划与 TLS transport，仅给物理 Close 添加 barrier；阻塞期间没有 IPC 回复，远端 owner epoch 为 0，远端请求不能进入。释放后，成功 Close 的证书为 true 并可显式交接；注入 Close 错误时证书为 false，Agent 仍保留 pin，直到真实 helper kill + Wait 后才允许交接。六次子用例均检查峰值为 1。
4. 既有四 worker、八个不同慢 URL 继续要求 requests=8、matched=8、peak_per_actual_ip=1。HTTP/1.1、h2、SNI 和 keepalive 测试分别验证两个请求只建立一个连接，并在最终关闭后取得 true 证明。

PG 联动使用从 Fingerprint module 以 `-race -c` 构建的测试可执行文件；它运行同一生产 executor、transport、关闭证明和 JSONL 数据结构，原始 Close 的 barrier/报错和单条合成识别规则是明确的测试注入。它不是新官方性能样本，也不冒充完整生产引擎 benchmark。根模块其余真实 helper/CLI 回归另外使用当前源码构建的真实可执行文件。

## 验证结果

所有最终命令退出 0，`GOMAXPROCS=1 GOFLAGS=-p=1`，`-race -p 1`；两个全包为 `-count=1`，定向为 `-count=3`。所有最终 stdout JSON 和 stderr 均已核对无 data race，stderr 为 0 字节。

| 运行 | 通过事件（顶层/子项） | 失败 | 具名可选 skip | 包结果 |
| --- | ---: | ---: | ---: | --- |
| Fingerprint 定向三次 | 39（21/18） | 0 | 0 | PASS 3.652s |
| 真实 PG/两 Agent 定向三次 | 9（3/6） | 0 | 0 | PASS 13.657s |
| Fingerprint 全包 fresh | 170（66/104） | 0 | 4 | 1 包 PASS 201.437s |
| 新建真实私有 PG 根模块全包 fresh | 1103（488/615） | 0 | 18 | 15 包 PASS |

根模块 Agent 206.032s、Control 155.743s，零缺 PG skip。最后两个全包串行运行；真实 PG 新回归在根全包中也实际通过，未 skip。四 worker 八慢 URL 的请求、命中及峰值仍为 `8/8/1`。TLS 的 HTTP/1.1 和 h2 均验证两个请求只建立一个连接；Close 错误的 IPC false 证明与强制 kill + Wait 路径实际通过。

首次 Fingerprint 全包为167通过、5个skip、0失败/0race；补齐现成真实 CLI 变量后重新执行整个 module，得到上表最终170/4结果。新增 PG 联动需要 `TEST_FINGERPRINT_LIFETIME_BINARY` 指向 race 测试 helper，定向三次与根全包均设置该变量；独立 Round-2 也应按下节构建并设置它，不能把这个新测试的环境 skip 当作覆盖。

全部最终可选 skip 逐项列出，均不计入通过：

| module | 测试 | 原始原因 |
| --- | --- | --- |
| fingerprint_fresh | `TestNucleiCorpusInventory` | inventory_test.go:18: set NUCLEI_FINGERPRINT_CORPUS to a pinned original source tree |
| fingerprint_fresh | `TestPassivePipelineProfile` | passive_profile_test.go:21: set FP_PROFILE=1 to profile the embedded passive pipeline |
| fingerprint_fresh | `TestPerformanceRealBundle` | performance_test.go:19: set FINGERPRINT_PERF_BUNDLE for the real bundle benchmark |
| fingerprint_fresh | `TestStageAFingerprintMicrobenchmark` | pipeline_benchmark_test.go:22: opt-in controlled stage A experiment |
| root_fresh | `TestConnectSweepMicro` | connect_test.go:65: set STAGE_B_CONNECT_MICRO for actual full-range TCP micro |
| root_fresh | `TestFrozenNucleiRealHelperSwitches` | fingerprint_review_test.go:22: set HTTP_FROZEN_RULES_OUTPUT and both TEST helper binaries |
| root_fresh | `TestRealHTTPXCFFDiscovery` | httpx_test.go:160: set TEST_HTTPX_BINARY to the official httpx executable |
| root_fresh | `TestNmapLoopbackHTTP` | nmap_test.go:182: set SCAN_NMAP_INTEGRATION=1 for installed Nmap against a loopback-only HTTP fixture |
| root_fresh | `TestNmapRealSilentDeadline` | nmap_test.go:206: set SCAN_NMAP_INTEGRATION=1 for real loopback Nmap |
| root_fresh | `TestFastPathRealNmapMicro` | service_fast_test.go:260: set STAGE_A_NMAP_BINARY for real Nmap service comparison |
| root_fresh | `TestServiceThroughputRealNmapCoverage` | service_throughput_integration_test.go:23: set SERVICE_THROUGHPUT_NMAP_BINARY for real loopback Nmap coverage |
| root_fresh | `TestFingerprintExportFrozenNuclei` | fingerprint_review_test.go:21: set HTTP_FROZEN_RULES_OUTPUT for the cross-helper fixture |
| root_fresh | `TestFingerprintReimportChangedPublicSemantics` | fingerprint_review_test.go:218: set BASELINE_PUBLIC_BUNDLE and TEST_FINGERPRINT_BINARY |
| root_fresh | `TestFullHTTPRealNavigationEvidence` | http_navigation_test.go:153: set TEST_FULL_NAVIGATION_EVIDENCE_DIR to Agent fixture output |
| root_fresh | `TestIntegrationBrowserAPI` | http_nuclei_integration_test.go:536: set INTEGRATION_UI_NODE after building web/dist |
| root_fresh | `TestIntegrationRendererAgentControl` | obscura_integration_test.go:33: set TEST_BROWSER_FIXTURE_HELPER to the owned-local harness |
| root_fresh | `TestServiceThroughputAcceptRealNmap` | service_batch_test.go:221: set SERVICE_THROUGHPUT_NMAP_RESULTS after the real loopback fixture |
| root_fresh | `TestLiveRuleSourcesAndClaimCapacity` | source_live_test.go:21: RULESOURCE_LIVE_TEST is not set |
| root_fresh | `TestAuditOfficialNucleiArchive` | catalog_archive_test.go:18: set TEST_NUCLEI_TEMPLATES_DIR to an extracted official archive |
| root_fresh | `TestConvertOfficialNucleiArchive` | nuclei_test.go:173: set TEST_NUCLEI_TEMPLATES_DIR to an extracted official archive |
| root_fresh | `TestFetchOfficialNuclei` | nuclei_test.go:210: set TEST_RULESOURCE_LIVE=1 to download the official archive |
| root_fresh | `TestConvertWappalyzerCorpus` | wappalyzer_test.go:50: set WAPPALYZER_FIXTURE to run the upstream corpus check |

精确包耗时、原始 JSON SHA256、具名 skip 及 barrier/证书/峰值日志提取见 [phase5-active-lifetime-tests.json](phase5-active-lifetime-tests.json)。运行产物不提交；此文件是脱敏提取，不替代独立 Gate 的重跑。

## 复现与边界

通过环境变量发现两个 Go 工具链、Chrome、Nuclei、PG；使用官方 prepare 构建真实 helper，不运行 benchmark。Fingerprint module：

```sh
GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=3 -json ./... -run 'TestActive(TLSCancellationJoinsPhysicalCloseBeforeNextIPRequest|LifetimeBarrierKeepsSameIPAndAllowsIndependentIP|PlanClosureProofOnPartialTLS|WorkersSerializeActualIP|KeepAliveAndSeededPath|TrackedTLSNegotiationAndKeepAlive|PoolRedialJoinsPreviousPhysicalClose)$'
GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=1 -json ./...
```

在该 module 用 `go test -race -p 1 -c -o <ignored-helper-file>` 生成测试 helper，设置 `TEST_FINGERPRINT_LIFETIME_BINARY`，给根模块传入新建私有 PG 的 `CONTROL_TEST_DATABASE_URL`；同时设置真实 Web/Fingerprint helper、bundle checker 和 Nuclei 的既有测试变量：

```sh
GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=3 -json ./internal/agent -run '^TestPostgresFingerprintTLSClosureCertificateAndHandoff$'
GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=1 -json ./...
```

最终卫生核对：受保护的 `AGENTS.md`、`bench/judge/`、`bench/golden_baseline.json` 和整个 `bench/harness/` 对父提交均为0 diff；Agent/Control 生产代码及共享 admission 层也无变更。全部变更为文本，gofmt及diff检查均无告警，逐文件脱敏扫描无受禁本机路径、真实公网地址或凭据；自建PG、数据目录、helper与临时输出均停止并清理。只在本地提交，提交后工作区干净，不 push，不创建 PR。独立 Kill Gate Round-2 仍须重新审核本关闭协议，并统一运行双配置官方基准与三模块 fresh race；本轮不替它签署 0-BLOCKER 或性能验收。
