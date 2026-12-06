# Phase 5：三线合龙、调度冲刺与验收记录

日期：2026-12-06。开发分支：`exp/10x-phase5-integration`。父提交为 `32e398da99cc5506d0257a457348f6fdf2e297a2`，父 Tree 为 `19d14d6b22f1346f0363bf479162f6c29a850484`；开工时已 fetch 并核对二者与 `origin/main` 一致。本地提交，不 push，不创建 PR。

**10x 目标未达成。** 最终冻结代码的两份官方样本为默认 `16.258923784s`、固定单核 `20.502966697s`，独立裁判均 PASS；相对黄金 `53.289s` 为 `3.278x` / `2.599x`，相对移交参考 `43.373s` 为 `2.668x` / `2.115x`。集中冲刺最佳中间样本 `14.768963581s`（黄金 `3.608x`、移交参考 `2.937x`）先于最后的启动波次与 helper 交接隔离变更，不能代替最终代码的验收样本。两份最终样本均未达到追加冲刺的 `10.5–12.0s` 目标；仍有调度、CPU 与控制面工程空间，不能宣布已达到物理最优。

## 物理下界必须分层解释

只读检查 `bench/harness/fixtures.go`：两个 tarpit 每次 HTTP 响应分别固定等待 3 秒和 5 秒，等待发生在所有路径的响应分支前；第二次访问相同 URL 或图标路径也不会免除等待。`bench/judge/judge.go` 要求任务全部完成、核心 HTTP 22 项及其他召回完整，但没有直接指定 tarpit 图标请求数。因此，单靠不可变靶场和裁判，能够给出的网络下界仅是至少一次 5 秒响应的 **`T >= 5.0s`**；这不构成 `5.33s` 在任意语义下数学不可能的证明。

本次另有明确约束：保持 `web-full-v2` 完整采集，包括未链接图标的通用 `/favicon.ico` fallback，且实际 IP 并发不超过 1。根页面没有图标链接，不能证明该端点不存在未链接图标，也不能把另一 URL 的响应当作图标证据。完整采集至少需要根页面和 fallback 两次真实请求；每 IP 两次响应串行，两个不同 IP 可以并行，因此 **`T >= max(2 * 3s, 2 * 5s) = 10.0s`**，即使调度、初始化、CPU 和数据库耗时全为零。所有列出的 PASS 样本都确实观察到每个 tarpit 两次非 service HTTP 请求，总请求数仍为 234。这个条件下 `<=5.33s` 的目标为 KILL，记录已追加到 `IMPOSSIBLE.md`，没有改变 fixture、裁判或 fallback 语义。

10 秒只约束不可重叠的响应等待，不说明额外 4.8–10.5 秒不可优化；本轮没有把剩余开销包装成物理下界。也未以裁判原有较宽的并发/计数容差代替用户更严格的 `1/IP` 与 `10/s/IP` 实测要求。

## 定量剖析与最终变化

同一宿主上，最新 main 的开工复测为 `36.016398526s`，裁判 PASS；这是本次真实复测，不是移交记录的 `43.373s`。83 个普通 HTTP 任务的领取前排队中位数为 `24.939511s`，probe 中位数 `0.282679s`，passive matcher 中位数 `0.015484s`。排队按诊断中的 `first_started_at - created_at` 计算，排除三个 browser 任务；`queued` 字段本身是创建时间相对扫描起点，不能把它误报为排队时长。

| 样本 | 总耗时 s | 普通 HTTP 排队中位 s | A+B+C+D 所有任务完成 s | claim 次数 | PG 写事务 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 最新 main 开工复测 | 36.016399 | 24.939511 | 35.655470 | 605 | 791 |
| 第一轮收口 | 18.993774 | 10.898250 | 18.755014 | 175 | 833 |
| 集中冲刺最佳中间样本 | 14.768964 | 9.411344 | 14.555021 | 228 | 807 |
| 启动波次中间样本 | 15.438410 | 9.365234 | 14.757484 | 221 | 840 |
| 最终默认 | 16.258924 | 10.065129 | 16.061726 | 214 | 872 |
| 最终固定单核 | 20.502967 | 11.937801 | 20.234372 | 242 | 888 |

A+B+C+D 完成值直接取原样 diagnostics 中属于这些场景的全部 port/service/http/browser/PoC 任务的 `completed` 最大值，包含后置 Nuclei 与渲染，不是仅取快目标 probe 完成时间，也没有从总耗时扣减 tarpit 得出。

- 旧 helper 只有两个串行借用槽；全局 `httpHelpers` 读写锁配合保守 pin/drain 令同 IP 原生服务接续触发全 helper 停止，慢响应会延长全局写锁等待，新的不同 IP 读者也被挡住。完整 probe 新增能力协商后的 8-item 有界 JSONL IPC，每项独立 runner、admission token、固定 IP、请求身份及结果；同 IP 进程内仍串行。旧 helper 保留原池。取消或坏帧销毁并 Wait 整个 generation，不能消费旧回复。
- 新 helper 只在完整关闭目标 transport、body、socket 后返回 `sockets_closed` 证明。Agent 按执行引用计数复用同 IP 所有权 epoch，未知/旧 helper 的未证明 pin 不会被一次新证明清除。远端竞争仍先显式 yield/release；运行中的 item 可以先完成关闭证明，无需为等待同 IP 排入阻塞其他 IP 的全局写锁。未证明的存留 socket 仍必须 kill + Wait；没有按 TTL 假定它已结束。
- 主动和被动 matcher 各保留一个固定 lane，避免主动模板的等待把全部被动识别排在身后。首次任务冻结的引擎可在网络等待时初始化，空证据初始化不执行任何主动模板或目标请求。显式 initialized 事件与其后真实内存采样保留小内存节点初始化保护；高内存节点可以填充有界池。冷启动内存/PSI、上传、drain、总任务和连接限制仍生效。
- 开工复测 3 次执行前资源压力 release；两份最终样本为 0。根因是领取时已有预留，但兄弟任务刚启动或新 CPU 采样在执行前再次触发 startup 门控，形成释放重领。执行前继续核对真实内存、PSI、上传和 drain，不把兄弟初始化当实际压力。固定 HTTP 池的排队与受限 connect 执行不因自己的 CPU 繁忙暂停其他 IP；browser 的固定上下文池同样保留任务、连接、内存与 PSI 限制。
- 领取空闲周期从 1 秒缩为 200ms；新 pipeline 合并普通类型空领取，browser 空轮询限频。已有 HTTP 工作先填充有限启动波次，再进入发现；无已有 HTTP 时只增加一次空查询，立即继续发现，没有按 IP、名称、端口或靶场内容分支。最终默认两个 tarpit 在 `1.162601s` / `1.230805s` 被领取；单核为 `1.508154s` / `1.593283s`，未满足单核两者均 `<1.5s` 的冲刺目标。这些是首次领取戳，不是 wire 到达戳；原报告没有逐请求到达时间线，不能把它们冒充 `<1.5s` 已到达靶场的证据。
- 信用事务把 cluster legacy 屏障改为共享锁，legacy 许可仍持排他锁；不同信用请求选择 `SKIP LOCKED` 的独立 lane，所有 lane 忙时返回有界重试而非全局等待。实际 IP 行锁、额度、时隙、nonce、attempt/session、旧式许可屏障均保留。最终 134 次 ownership RPC = 67 个实际 IP 的 acquire/release 各一次，不声称把这些必需往返降到零；`target_quotas` 仍为 341/343 次事务。
- SDK 共享不可变 CPE/WordPress 索引，固定单项输入使用有界内存去重及固定 IP 元数据，首次网络请求可以早于重元数据初始化。无跨任务响应缓存；请求证据和图标仍取真实终端事务。修正内存 Scan 回调重入锁的候选实现死锁。原 TLS 连接包装遮蔽 `Response.TLS` 的问题以真实连接状态透传修复，未放松 TLS 检查。
- IPC 返回 `valid_for_ms=0` 是递送时已过期的许可，不是非法许可；只在已证明尚未发 HTTP 数据的路径用同一序号在原截止时间内续领。没有扩大时隙或 TTL，也没有重试已发送请求来隐藏错误。

开工复测的 browser 任务间无任务空档合计 `10.775531s`，最终默认 `0.175886s`、单核 `0.201534s`。最终截图本体累计只有 `0.993982s` / `0.761217s`，browser 阶段跨度仍为 `5.954726s` / `5.498702s`。Nuclei 两任务间空档最终为 `5.039464s` / `7.950194s`：第二项是在前置识别结束后才派生，不能把这整个间隔都称作现成任务排队；其跨度仍有改进空间。

matcher 日志测到的是拿 lane、IPC、冷引擎初始化和匹配的包络，不是纯 CPU。最终默认 probe/passive 中位数 `0.180432s` / `0.033771s`；单核 `0.227190s` / `0.021717s`。B 主动 matcher 最终仍需 `9.502226s` / `8.216945s`，没有改善到移交要求的水平。隔离 EOF 初始化微测为 wall `1.77s`、user `1.39s`、sys `0.20s`，采样中 NewHTTPEngine 约 75%，JSON 约 28%、Aho 索引约 19%（inclusive 占比可重叠）。所以数秒 matcher 包络不能解释成数秒实际匹配 CPU。另一次仅用于归因的临时 pprof overlay 观测到 Control/Agent 进程 `11.25s` CPU 样本中 connect sweep `5.64s`，syscall `6.83s`，Control HTTP `1.68s`；此 overlay 未修改受保护源码，不用于官方性能验收。

Tarpit 不是被秘密额外探测多次。开工本机复测 E0 probe `6.233254s`、passive `3.304875s`；E1 probe `10.328930s`、passive `0.008707s`，均两次真实非 service 请求。移交的 E1 `15.706s` 包络不能从“收到两次请求”反推第三次请求；10 秒响应等待外还包含 permit 递送、SDK/进程调度和 CPU 等待，本次也观测到最终 E1 probe `13.146732s` / `16.608480s`。旧样本没有逐等待点 CPU trace，不能捏造其独有 5.706 秒的精确历史分配。

## 必做进程内并发修复

`cmd/fingerprint-worker/active_transport.go` 在实际 IP 已固定且请求身份/单飞复用确定后、花费许可之前取得共享 `IPGate`；持有至响应 body 完整消费并关闭。所有四个主动 worker 共用这个 gate。IP 用 `netip.Unmap` 归一化，取消的等待者移除引用，释放幂等，不同 IP 只有短暂 map mutex，独立 token 不互等。公共 lifetime 层复用相同 gate 实现。

`TestActiveWorkersSerializeActualIP` 以四 worker、八个不同慢 URL、先发 header 再延迟 body 验证八次请求和八项命中全保留，真实服务端峰值为 1；`TestActiveIPGateAcrossTransportsAndCancellation` 覆盖映射 IPv4 同 IP、独立 IP 及取消后重入。原 `TestActiveIndependentConcurrencyAndBudget` 的同 IP 旧峰值 2–4 期望已改为严格 1，预算断言保留，没有靠移除测试隐藏既有违规。最终 fresh race 结果见后节。

真实 PG 新回归还覆盖 resident helper 同 epoch 复用、远端显式 yield、运行中 helper 交接不阻塞独立 IP、旧 helper IPC 后保持活跃 socket 直到进程停止，以及信用全局屏障/忙 lane 不阻塞独立 lane。最终前一次定向 `-race -p 1 -count=1` 为 Agent `6.194s`、Control `1.892s`，均 PASS。

## 官方输出与实际执行边界

工具使用运行时环境变量发现：根/Fingerprint Go 1.25.3、Web Go 1.26.0、Chrome 158.0.8127.107、Nuclei 3.11.1。宿主报告 2 个 CPU；默认 runtime GOMAXPROCS=2，单核=1，helper 通过 allowlist 转发计算后的相同 CPU 限制。两次运行串行独占，没有同时运行 race、自留 PG 或 profiling 进程。

边界保持原样：port 使用真实 TCP connect TEST seam，不代表 Masscan/raw SYN/pcap 性能；service 使用既有 native greeting/TLS/HTTP adapter，不代表真实 Nmap -sV；Control、PG、Agent、冻结指纹引擎和 Nuclei CLI 为真实生产路径。Chrome 使用靶场已有 owned-local IPC overlay，包含实际渲染、Fetch admission 和 PG PNG 上传，但不证明生产 root/UID/firewall launcher 隔离。RSS 是采样的 helper 加 Chrome 后代总量，可能重复计共享页并漏掉短峰值。setup 单列不计入 total，这是原 runner 定义；没有把任务执行移到 setup。

默认最终官方原始输出：

```text
benchmark complete=true total=16.259s setup=1.705s PG_writes=872 permits=323 p95=231.466ms HTTP=234 RSS=913136KiB screenshots=15750B
port                 wall=   7.524s work=  28.558s wall/total= 46.28% tasks=5
service              wall=   7.780s work=  10.501s wall/total= 47.85% tasks=44
http                 wall=  15.014s work= 121.118s wall/total= 92.34% tasks=83
browser_screenshot   wall=   5.955s work=   5.779s wall/total= 36.62% tasks=3
nuclei               wall=   6.727s work=   1.688s wall/total= 41.38% tasks=2
results ports=1133 services=172 HTTP=75 core=22 nuclei=1 DOM=3 screenshots=3 safe_probes=1 safe_FP=0 open_flood=true
recall ports=100.0000% HTTP_core=100.0000% nuclei=100.0000% DOM=3/3 DOM+fingerprints=100.0000% safe_FP=0 safe_probes=1
metric                    baseline        report         speedup / change
end_to_end_seconds            53.289        16.259         3.278x
port                          29.367         7.524         3.903x
service                       20.167         7.780         2.592x
http                          48.016        15.014         3.198x
browser_screenshot            11.951         5.955         2.007x
nuclei                         1.411         6.727         0.210x
PG_write_transactions           1268           872    reduction=+31.23%
HTTP_requests                    234           234    reduction=+0.00%
fingerprint_requests             210           210    reduction=+0.00%
nuclei_requests                    2             2    reduction=+0.00%
render_RSS_KiB                906648        913136    reduction=-0.72%
screenshot_bytes              255805         15750    reduction=+93.84%
screenshot hashes identical=0/3 (exact pixels are diagnostic; DOM gate remains mandatory)
PASS: all Slop Meter gates satisfied
```

固定单核最终官方原始输出：

```text
benchmark complete=true total=20.503s setup=1.900s PG_writes=888 permits=354 p95=698.746ms HTTP=234 RSS=917464KiB screenshots=15750B
port                 wall=   9.836s work=  14.601s wall/total= 47.98% tasks=5
service              wall=  10.026s work=  12.204s wall/total= 48.90% tasks=44
http                 wall=  18.888s work= 166.547s wall/total= 92.12% tasks=83
browser_screenshot   wall=   5.499s work=   5.297s wall/total= 26.82% tasks=3
nuclei               wall=   9.342s work=   1.392s wall/total= 45.57% tasks=2
results ports=1133 services=172 HTTP=75 core=22 nuclei=1 DOM=3 screenshots=3 safe_probes=1 safe_FP=0 open_flood=true
recall ports=100.0000% HTTP_core=100.0000% nuclei=100.0000% DOM=3/3 DOM+fingerprints=100.0000% safe_FP=0 safe_probes=1
metric                    baseline        report         speedup / change
end_to_end_seconds            53.289        20.503         2.599x
port                          29.367         9.836         2.986x
service                       20.167        10.026         2.011x
http                          48.016        18.888         2.542x
browser_screenshot            11.951         5.499         2.173x
nuclei                         1.411         9.342         0.151x
PG_write_transactions           1268           888    reduction=+29.97%
HTTP_requests                    234           234    reduction=+0.00%
fingerprint_requests             210           210    reduction=+0.00%
nuclei_requests                    2             2    reduction=+0.00%
render_RSS_KiB                906648        917464    reduction=-1.19%
screenshot_bytes              255805         15750    reduction=+93.84%
screenshot hashes identical=0/3 (exact pixels are diagnostic; DOM gate remains mandatory)
PASS: all Slop Meter gates satisfied
```

两份原样 report 均为 `errors=[]`、137 项任务 completed；guard/HTTPS lock/rate/concurrency/unadmitted 五类违规全部 0。逐 IP 实际峰值均为 1、wire RPS 最大 9，额外满足比裁判内置容差更严格的用户要求。两个 tarpit 各 2 次非 service 请求，所有 HTTP 234 次，指纹 210、Nuclei 2、browser 6、service 16。最终 PG 写事务增加至 872/888（本机开工791），permit 回调增加至 323/354、P95 `231.466432ms` / `698.746136ms`，保留这些不利数据；相对黄金1268仍分别减少31.23%/29.97%。图像字节15750；像素 hash 0/3 相同不是失败豁免，DOM和识别一致率仍100%。

完整无地址的指标提取、RPC计数/累计时长、PG首写关系和原始输入 SHA256 见 [phase5-10x-metrics.json](phase5-10x-metrics.json)。最佳样本和最终样本分开标记，不混用不同版本数据。

## Fresh race 与具名条件边界

最终运行均为 `GOMAXPROCS=1`、`-race -p 1 -count=1`；根模块在新建真实私有 PG 上退出 0，stderr 0 字节，零缺 PG skip。Fingerprint/Web 在原样 harness 的同样 fresh 参数下依次执行；修复测试 fixture 后仅额外重跑根模块全包，未替换 Fingerprint/Web 结果。

| 独立 module | 包结果 | 通过事件（顶层/子项） | 失败 | 可选 skip | data race |
| --- | --- | ---: | --- | ---: | ---: |
| 根 | 15 包 PASS | 1100（487/613） | 0 | 18 | 0 |
| Fingerprint | 1 包 PASS，228.437s | 158（60/98） | 0 | 4 | 0 |
| Web | 主包 FAIL 97.592s；browserfp PASS 3.198s | 210（58/152） | 7 个既有顶层组、10 个失败子项，共17失败事件 | 14 | 0 |

根模块 Agent `200.416s`、Control `156.126s`。新增同 IP 四 worker/八 URL 慢 body 回归日志为 `requests=8 matched=8 peak_per_actual_ip=1`，fresh race 用时 `0.340s`；独立 IP、取消、helper generation、真实 PG yield/epoch/legacy socket 与 credit lane 回归均 PASS。原 CAS 重试耗尽测试在最终全量中 PASS，没有删除、降级或修改该测试。

Web 七个失败组保持原样：

- `TestBrowserCanonicalNavigationURL`
- `TestBrowserControlledExecution`
- `TestBrowserDenyProxyWithoutFetch`
- `TestBrowserProtocolRecollection`
- `TestBrowserScreenshotModes`
- `TestBrowserScreenshotOtherFavicon`
- `TestBrowserWholeSelectedCFF`

它们共同报告缺少 `/usr/local/libexec/shen-browser-chrome` 的特权隔离 launcher；没有建立替代特权路径或跳过生产检查。`TestBrowserScreenshotModes` 的6个子项、`TestBrowserCanonicalNavigationURL` 的4个子项同时失败。真实 owned-local benchmark 的 Chrome 渲染 PASS 不代表这些生产隔离测试通过。首次额外的 TLS 元数据失败已修复，最终 Web 没有这七组之外的新失败。

以下为全部具名可选 skip，逐项原因取自真实输出；均不计入通过：

| module | 测试 | 原始原因 |
| --- | --- | --- |
| root | `TestConnectSweepMicro` | connect_test.go:65: set STAGE_B_CONNECT_MICRO for actual full-range TCP micro |
| root | `TestFrozenNucleiRealHelperSwitches` | fingerprint_review_test.go:22: set HTTP_FROZEN_RULES_OUTPUT and both TEST helper binaries |
| root | `TestRealHTTPXCFFDiscovery` | httpx_test.go:160: set TEST_HTTPX_BINARY to the official httpx executable |
| root | `TestNmapLoopbackHTTP` | nmap_test.go:182: set SCAN_NMAP_INTEGRATION=1 for installed Nmap against a loopback-only HTTP fixture |
| root | `TestNmapRealSilentDeadline` | nmap_test.go:206: set SCAN_NMAP_INTEGRATION=1 for real loopback Nmap |
| root | `TestFastPathRealNmapMicro` | service_fast_test.go:260: set STAGE_A_NMAP_BINARY for real Nmap service comparison |
| root | `TestServiceThroughputRealNmapCoverage` | service_throughput_integration_test.go:23: set SERVICE_THROUGHPUT_NMAP_BINARY for real loopback Nmap coverage |
| root | `TestFingerprintExportFrozenNuclei` | fingerprint_review_test.go:21: set HTTP_FROZEN_RULES_OUTPUT for the cross-helper fixture |
| root | `TestFingerprintReimportChangedPublicSemantics` | fingerprint_review_test.go:218: set BASELINE_PUBLIC_BUNDLE and TEST_FINGERPRINT_BINARY |
| root | `TestFullHTTPRealNavigationEvidence` | http_navigation_test.go:153: set TEST_FULL_NAVIGATION_EVIDENCE_DIR to Agent fixture output |
| root | `TestIntegrationBrowserAPI` | http_nuclei_integration_test.go:536: set INTEGRATION_UI_NODE after building web/dist |
| root | `TestIntegrationRendererAgentControl` | obscura_integration_test.go:33: set TEST_BROWSER_FIXTURE_HELPER to the owned-local harness |
| root | `TestServiceThroughputAcceptRealNmap` | service_batch_test.go:221: set SERVICE_THROUGHPUT_NMAP_RESULTS after the real loopback fixture |
| root | `TestLiveRuleSourcesAndClaimCapacity` | source_live_test.go:21: RULESOURCE_LIVE_TEST is not set |
| root | `TestAuditOfficialNucleiArchive` | catalog_archive_test.go:18: set TEST_NUCLEI_TEMPLATES_DIR to an extracted official archive |
| root | `TestConvertOfficialNucleiArchive` | nuclei_test.go:173: set TEST_NUCLEI_TEMPLATES_DIR to an extracted official archive |
| root | `TestFetchOfficialNuclei` | nuclei_test.go:210: set TEST_RULESOURCE_LIVE=1 to download the official archive |
| root | `TestConvertWappalyzerCorpus` | wappalyzer_test.go:50: set WAPPALYZER_FIXTURE to run the upstream corpus check |
| fingerprint | `TestNucleiCorpusInventory` | inventory_test.go:18: set NUCLEI_FINGERPRINT_CORPUS to a pinned original source tree |
| fingerprint | `TestPassivePipelineProfile` | passive_profile_test.go:21: set FP_PROFILE=1 to profile the embedded passive pipeline |
| fingerprint | `TestPerformanceRealBundle` | performance_test.go:19: set FINGERPRINT_PERF_BUNDLE for the real bundle benchmark |
| fingerprint | `TestStageAFingerprintMicrobenchmark` | pipeline_benchmark_test.go:22: opt-in controlled stage A experiment |
| web | `TestBrowserScriptExceptionLifecycle` | browser_exceptions_test.go:16: set OBSCURA_TEST_LAUNCHER for owned local exception fixtures |
| web | `TestRenderPoolOwnedLocalIsolationAndTimeout` | browser_pool_test.go:68: uses existing owned-local renderer harness; production isolation tested separately |
| web | `TestRenderPoolOwnedLocalRecycleAndCanceledQueue` | browser_pool_test.go:192: uses existing owned-local renderer harness |
| web | `TestRenderHelperGroupKillOwnedLocal` | browser_process_linux_test.go:29: uses existing owned-local IPC harness |
| web | `TestIntegrationBrowserIPC` | integration_browser_test.go:14: explicit local integration entry point |
| web | `TestObscuraModuleGate` | obscura_modules_test.go:134: set OBSCURA_TEST_LAUNCHER for owned local modules |
| web | `TestScreenshotRevisionComparison` | obscura_modules_test.go:218: set SCREENSHOT_REVISION_DIR and OBSCURA_TEST_LAUNCHER |
| web | `TestObscuraLocalScreenshot` | obscura_screenshot_test.go:271: set OBSCURA_TEST_LAUNCHER for owned local-fixture compatibility |
| web | `TestScreenshotEngineComparison` | obscura_screenshot_test.go:398: set SCREENSHOT_BENCH_DIR and OBSCURA_TEST_LAUNCHER |
| web | `TestObscuraLocalRequestBoundary` | obscura_screenshot_test.go:575: set OBSCURA_TEST_LAUNCHER for local compatibility |
| web | `TestObscuraResourceConcurrency` | obscura_screenshot_test.go:636: set OBSCURA_TEST_LAUNCHER for owned local fixtures |
| web | `TestObscuraProductionProxyBoundary` | obscura_screenshot_test.go:694: requires explicit OBSCURA_PRODUCTION_TEST=1 and installed root runtime |
| web | `TestObscuraLocalScreenshotProtocol` | obscura_screenshot_test.go:727: set OBSCURA_TEST_LAUNCHER for owned local fixtures |
| web | `TestRenderEngineMatrix` | render_matrix_test.go:25: controlled render experiment only |

精确包耗时、全部 skip、定向通过项、原始 JSON 哈希及前两轮失败记录见 [phase5-10x-tests.json](phase5-10x-tests.json)。其中早期失败没有被最终通过覆盖删除；最终 root/FP 为零失败，Web 为上述明确保留的边界失败，不能统称三模块全绿。

## 复现

先通过环境变量设置 `SHEN_GO_BIN`、`SHEN_WEB_GO_BIN`、`SHEN_CHROME_BIN`、`SHEN_NUCLEI_BIN`、`SHEN_PG_BIN_DIR`，使用隔离本地靶场所需的既有用户网络 namespace 能力。不要使用 `--golden`：

```sh
GOFLAGS=-p=1 bench/run_benchmark.sh
"$SHEN_GO_BIN" run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json
GOMAXPROCS=1 GOFLAGS=-p=1 bench/run_benchmark.sh
"$SHEN_GO_BIN" run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json
```

Fresh race 在 official prepare 生成真实 helper 后，设置 `TEST_WEB_PROBE_BINARY`、`TEST_FINGERPRINT_BINARY`、`FINGERPRINT_CHECKER_BINARY` 指向生成的真实可执行文件，`TEST_NUCLEI_BINARY` 与 `NUCLEI_TEST_BINARY` 指向官方 CLI，并把其目录加入 PATH。原 harness 自动创建、传入并清理真实私有 PG；直接运行生成的 harness，以免 `GOFLAGS=-count=1` 被前置 `go build` 当作非法参数：

```sh
SHEN_BENCH_OWNED_LOCAL=1 GOMAXPROCS=1 GOFLAGS='-p=1 -count=1' bench/.cache/bin/harness --owned-local --race-tests
```

该原样 harness 依次在根、Fingerprint、Web 独立 module 运行 `go test -race -p 1 -json ./...`，`-count=1` 来自 GOFLAGS。不借根模块冒充独立 module；不替换特权 launcher、不改隔离检查以求全绿。

## 失败尝试、卫生与交付

中间候选曾因 B 的零 TTL 递送处理丢失核心项而 FAIL（`19.232s`），也曾在 CPU 争用下发生真实 TLS 超时（`19.537s`、core21），均未计作有效加速。bounded memory dedupe 的初版 Scan 重入造成定向测试死锁，已改为先提取有界 keys。将 matcher nice 提高到10不能达到冲刺阈值，最终只用2；共享/并发化并不自动等于更快。这些失败在 `IMPOSSIBLE.md` 追加保留。

首次全量 race 暴露的新并发测试错误输入、TLS元数据透传和旧的同 IP 峰值测试期望已修正；首次控制面闭环因没有指定真实 bundle checker 而失败，下一轮环境明确设置该工具后，又暴露出旧集成 fixture 只准入 permit、未准入新 ownership 的遗漏。最终 fixture 仅对其自建 loopback 的 permit/ownership 路由显式启用已有本地准入，仍先断言默认生产 handler 拒绝同一请求，再经真实 PG 身份/配额/信用/epoch 状态机执行；旧的手工一秒许可响应已去除，没有伪造许可、owner 或 stop 证明。声明目标同时改为保留域名，不产生外部解析或连接。导航测试的混合 HTTP/TLS listener 也修正为忽略未发请求即断开的普通客户端：此前把 Peek 的 EOF 从 Accept 返回会永久停止整个测试 HTTP 服务；没有修改生产重试语义或网络超时。原 `TestPurposeFilterRetryExhaustionReturnsRetryable` 曾出现一次200/503时序失败，未删测试或修改CAS生产语义，另在真实PG连续5次定向race通过；最终全量是否复现以最终结果为准。

交付核对：`AGENTS.md`、`bench/judge/`、`bench/golden_baseline.json` 和整个 `bench/harness/` 对父提交的 diff 均为空；`git diff --check` 无告警，修改及新增文件均为文本，全部 Go 文件 gofmt 检查为空。逐提交文件扫描未发现受禁本机路径、真实公网 IP 或二进制；新增凭据均不存在，测试固定值仅为合成 fixture。全部自建 PG 已显式停止、数据目录随 `bench/.cache` 删除，`bench/report.json` 已删除；进程核对无自留扫描、helper、Chrome、Nuclei 或 PG 进程。记录和源码在本地提交，提交后 `git status --short` 为空。
