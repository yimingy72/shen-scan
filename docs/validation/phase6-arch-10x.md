# Phase 6：KILL、完整复现与生产路径回退

日期：2026-12-06。分支：`exp/10x-phase6-arch`。已 fetch 并核对开工 `origin/main` 为 `f90eb11b0031f5c22e8baedeb00ec1c8d0a66356`，Tree `c862a46c8e629ac77d6d0cd435244ba9c2057754`。

**Phase 6 验收未通过，组合方案 KILL。没有实现 10x 或物理极致。** 候选减少了 PG 写事务，但最终默认/单核耗时均劣于回退基线；追加的确定性回归还证明释放 ACK 间隙会丢失新领取 epoch 的本地跟踪。全部生产源码与测试已恢复开工基线，本次提交仅保留实验补丁、失败记录和验证材料，不含启用中的架构改动，不 push，不创建 PR。

## 结论与完整结果

`default/single` 是**被否决的候选**，`rollback-*` 是**实际保留的基线源码**的再次验证，不能混用。开工实际默认样本为 16.079312083 秒、PG 813、permit P95 138.848547ms；移交独立 Round-2 的 18.266/21.010 秒只是参考，不是本次新测数据。

| 样本 | total s | A+B+C+D 完成 s | 普通 HTTP 排队中位 s | PG 写事务 | permit P95 ms | 官方裁判 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| default | 20.351037556 | 16.179844 | 11.865507 | 406 | 201.525547 | PASS |
| single | 21.614141235 | 18.872763 | 14.388232 | 418 | 103.752444 | PASS |
| rollback-default | 15.537461455 | 15.314568 | 9.316434 | 822 | 131.649664 | PASS |
| rollback-single | 20.520797886 | 17.958443 | 10.931578 | 850 | 631.224683 | PASS |

四份完整原样报告包含全部结果、逐 IP 审计、请求计数和执行边界：

- [候选默认](phase6-arch-10x-default.json)、[候选单核](phase6-arch-10x-single.json)。
- [回退默认](phase6-arch-rollback-default.json)、[回退单核](phase6-arch-rollback-single.json)。
- [开发样本、任务时戳、RPC、首写关系和输入哈希](phase6-arch-10x-metrics.json)。

A+B+C+D 直接取 diagnostics 中相应场景所有 port/service/http/browser/PoC 任务的最大完成时戳，包含后置阶段，不是总耗时减 tarpit。候选默认/单核在其后仍分别剩余 4.171194/2.741378 秒。排队为 `first_started_at - created_at`，83 项普通 HTTP、排除 browser；不把 queued 相对起点戳误当排队。

四份均为 `errors=[]`，端口 1133、服务 172、HTTP 75、核心 HTTP 22、Nuclei 1、DOM/截图 3；核心召回 100%、DOM 与提取指纹一致率 100%、safe probe 1、safe false positive 0。guard / HTTPS lock / rate / concurrency / unadmitted 五类违规各 0，逐 IP 实际 HTTP 峰值最大 1，wire RPS 最大 9。候选默认 service 任务 34、总任务 127，其余单核/回退为 44/137：未改动的自适应批处理受流式到达时序影响，服务结果仍为全部 172，没有省略端点。

每个 tarpit 在四份中均收到 2 次请求，完整根 GET 与未链接 `/favicon.ico` fallback 语义未改，未收到任何省略授权。在该语义与实际 IP 串行要求下，网络等待下界为 `max(2×3s,2×5s)=10s`；这不证明额外开销不可优化，更不是物理最优证明。首个 wire 到达戳没有导出，该指标为 null，不能填成 0 或把领取戳冒充发送戳。

## 定量目标未兑现

- 候选 A+B+C+D 为 16.179844/18.872763 秒，未达 5.0 秒；全场景 20.351037556/21.614141235 秒，未达 10.8 秒。
- PG 写事务 406/418，未达小于 200；permit P95 201.525547/103.752444ms，未达 20ms。
- 普通 HTTP 排队中位 11.865507/14.388232 秒，未达 1 秒。
- port 领取开始 0.480579/0.432542 秒、跨度 8.492792/8.256087 秒，未达起飞小于 0.3 秒或 2.0–2.5 秒完成。
- browser 跨度 5.592994/4.754106 秒，未达 2.5 秒；三个受控 context 没有兑现端到端目标。
- tarpit-1 领取很晚，见下表，没有满足小于 0.8 秒起飞或与快目标完全重叠。

| 阶段跨度 s | 候选默认 | 候选单核 | 回退默认 | 回退单核 |
| --- | ---: | ---: | ---: | ---: |
| port | 8.492792 | 8.256087 | 6.745609 | 8.038620 |
| service | 10.243106 | 11.215970 | 6.289104 | 5.760227 |
| http | 19.194672 | 20.224191 | 14.230791 | 19.068648 |
| browser_screenshot | 5.592994 | 4.754106 | 5.506083 | 5.121621 |
| nuclei | 6.829833 | 6.315990 | 6.644934 | 10.505273 |

阶段跨度可重叠，work_seconds 包含排队、许可、IPC、初始化及网络，不是串行纯 CPU，不能相加解释 total。

| 候选任务 | 领取 s | 完成 s | probe 包络 s | matcher 包络 s |
| --- | ---: | ---: | ---: | ---: |
| default / B-vulnerable/http | 0.993832 | 14.256893 | 2.271293956 | 9.607085349 |
| default / D-SPA/http | 9.778844 | 10.669396 | 0.386046995 | 0.038414336 |
| default / D-SPA/browser | 12.244725 | 13.831709 | — | — |
| default / E-tarpit-0/http | 0.993832 | 10.761718 | 8.284624625 | 0.071656604 |
| default / E-tarpit-1/http | 8.322720 | 20.188504 | 11.522711151 | 0.00946874 |
| single / B-vulnerable/http | 1.221282 | 15.356909 | 1.84270064 | 7.668043848 |
| single / D-SPA/http | 10.821174 | 12.200399 | 0.497351154 | 0.088624266 |
| single / D-SPA/browser | 13.305875 | 14.866729 | — | — |
| single / E-tarpit-0/http | 1.221282 | 13.970697 | 7.994903657 | 0.013762947 |
| single / E-tarpit-1/http | 10.145126 | 21.445473 | 10.844861082 | 0.012304335 |

D-SPA 的部分延迟转移到领取前，不能将较短的领取后 probe 包络当作全链路改善。matcher 也包含 lane 等待、IPC、初始化与 admission；没有逐等待点 CPU/wire trace，不能伪造精确归因。固定 helper 槽、MaxTasks、必要的同 IP 串行、信用递送和批内公平性仍是工程边界，未证明它们在数学上不可消除。

## 尝试过的架构与状态机反例

完整候选见 [实验说明](../../experiments/phase6-arch/README.md) 和脱敏 `architecture-kill.patch`：

1. 一个事务内复用原有 task/attempt/session/quota 校验，保存父批次和各子项的幂等回执，区分阶段容量与总空闲槽；仅对已固定 IP 的端点捎带 ownership，并用原 rate ledger 授冷信用。未固定 DNS 的连接继续走最终解析后的守卫。
2. 最终观察与 complete 合成事务，保留中途 HTTP checkpoint 和端口流式提交；最多 16 项、约 2MiB、3ms 窗口合并完成。失败整批回滚，客户端拆成独立回执重试，隔离 stale sibling。
3. 仅 users=0、native lifetime 已结束且 helper 明确 SocketsClosed 或已 kill+Wait 的 epoch 才附带完成结算/释放；失败不提前唤醒本地等待者，保留精确 tombstone、nonce、attempt 与 FIFO。
4. 诊断汇总用非阻塞行锁，跨批 quota 用 try/savepoint；调整多 port 波次 service/PoC 预留、slow service 至多三槽、connect 有界让出，以及无目标/无 admission 的 browser 预热和三 context 上限。
5. RawSyscall 微测达门槛，但全链路 port 仍 9.429 秒，ABI/unsafe 成本缺乏充分收益，单独 KILL，未留生产编译路径。

关键反例：旧释放已提交但 ACK 未回到 Agent，本地仍为 releasing；其间 claim 获得新 epoch，安装逻辑跳过它，旧 ACK 随后删掉旧项。新任务在拨号前取消时，没有新 epoch 的本地排空引用。实际确定性回归：

```text
--- FAIL: TestInitialGrantDuringReleaseAcknowledgementRemainsTracked (0.00s)
    http_completion_test.go:77: new committed epoch was discarded while old release acknowledgement was pending
FAIL
FAIL    scanplatform/internal/agent    0.033s
```

这是内存状态机交错反例，不声称观测到 wire 重叠、真实 PG 丢包或云实例泄漏。普通基准的五类计数零及常规 race 全绿无法否定该反例。全部候选生产代码因此回退，不通过 TTL、扩大许可窗口或提前释放未知 socket 补洞。

## 控制面观测与边界

| RPC 次数 | 候选默认 | 候选单核 | 回退默认 | 回退单核 |
| --- | ---: | ---: | ---: | ---: |
| /api/tasks/claim | 214 | 186 | 206 | 241 |
| /api/tasks/batches | 19 | 9 | 144 | 147 |
| /api/tasks/completions | 90 | 92 | 0 | 0 |
| /api/tasks/complete | 0 | 0 | 137 | 137 |
| /api/tasks/http-permit | 228 | 230 | 268 | 310 |
| /api/tasks/http-ownership | 23 | 35 | 134 | 134 |
| /api/http-ownership/status | 76 | 65 | 56 | 72 |

表中的 0 表示诊断没有该 RPC 路径，不是未观测指标被填零。冷信用在 claim 返回后由 observer 按实际 lease 时隙计数，重放按 lease ID 去重。permit P95 仍仅覆盖独立 http-permit 回调，不是所有冷信用领取的完整 admission 分布；没有为冷信用捏造 0ms 延迟。ownership/status 轮询及部分 acquire/release 仍存在，没有做到零额外 RPC。

工具通过 PATH/标准环境变量发现：根/Fingerprint Go 1.25.3，Web Go 1.26.0，Chrome 158.0.8127.107，Nuclei 3.11.1。宿主两 CPU；默认 GOMAXPROCS=2、单核=1，helper 保留原 CPU allowlist。官方样本串行独占，未与 race/profiling 重叠；setup 单列，不计入 total，也没有将任务执行移出计时。

port 是原有真实 TCP-connect TEST seam，不证明 Masscan/raw SYN/pcap 性能；service 是原有 greeting/TLS/HTTP adapter，不证明真实 Nmap -sV。Control、PG、Agent、冻结识别引擎、Nuclei CLI 为真实路径。Chrome 使用既有 owned-local TEST overlay，包含渲染、Fetch admission 和 PG 图片上传，不证明生产 root/UID/firewall launcher 隔离。RSS 为 25ms helper/Chrome 后代采样和，可能重复共享页并漏短峰。

AGENTS、judge、黄金及靶场目标内容/延迟始终未改；四份 fixture SHA 与黄金均为 `de911e4609953c7616b4d2e83a1542d3c0af7ced3380836d8a0260efc5cbc69b`。候选 observer 只适配批量完整端口区间和实际冷信用观测，回退后也恢复原样。截图 15750 字节、像素 hash 0/3 相同是已有编码/像素诊断；DOM/提取指纹门槛仍全部满足，不以 hash 诊断豁免召回。

## 官方原始输出

候选默认：

```text
benchmark complete=true total=20.351s setup=1.872s PG_writes=406 permits=228 p95=201.526ms HTTP=234 RSS=921868KiB screenshots=15750B
port                 wall=   8.493s work=  41.963s wall/total= 41.73% tasks=5
service              wall=  10.243s work=  21.412s wall/total= 50.33% tasks=34
http                 wall=  19.195s work= 133.390s wall/total= 94.32% tasks=83
browser_screenshot   wall=   5.593s work=   4.143s wall/total= 27.48% tasks=3
nuclei               wall=   6.830s work=   1.966s wall/total= 33.56% tasks=2
results ports=1133 services=172 HTTP=75 core=22 nuclei=1 DOM=3 screenshots=3 safe_probes=1 safe_FP=0 open_flood=true
recall ports=100.0000% HTTP_core=100.0000% nuclei=100.0000% DOM=3/3 DOM+fingerprints=100.0000% safe_FP=0 safe_probes=1
metric                    baseline        report         speedup / change
end_to_end_seconds            53.289        20.351         2.618x
port                          29.367         8.493         3.458x
service                       20.167        10.243         1.969x
http                          48.016        19.195         2.502x
browser_screenshot            11.951         5.593         2.137x
nuclei                         1.411         6.830         0.207x
PG_write_transactions           1268           406    reduction=+67.98%
HTTP_requests                    234           234    reduction=+0.00%
fingerprint_requests             210           210    reduction=+0.00%
nuclei_requests                    2             2    reduction=+0.00%
render_RSS_KiB                906648        921868    reduction=-1.68%
screenshot_bytes              255805         15750    reduction=+93.84%
screenshot hashes identical=0/3 (exact pixels are diagnostic; DOM gate remains mandatory)
PASS: all Slop Meter gates satisfied
```

候选单核：

```text
benchmark complete=true total=21.614s setup=1.637s PG_writes=418 permits=230 p95=103.752ms HTTP=234 RSS=933736KiB screenshots=15750B
port                 wall=   8.256s work=  41.280s wall/total= 38.20% tasks=5
service              wall=  11.216s work=  19.432s wall/total= 51.89% tasks=44
http                 wall=  20.224s work= 152.022s wall/total= 93.57% tasks=83
browser_screenshot   wall=   4.754s work=   4.303s wall/total= 22.00% tasks=3
nuclei               wall=   6.316s work=   1.958s wall/total= 29.22% tasks=2
results ports=1133 services=172 HTTP=75 core=22 nuclei=1 DOM=3 screenshots=3 safe_probes=1 safe_FP=0 open_flood=true
recall ports=100.0000% HTTP_core=100.0000% nuclei=100.0000% DOM=3/3 DOM+fingerprints=100.0000% safe_FP=0 safe_probes=1
metric                    baseline        report         speedup / change
end_to_end_seconds            53.289        21.614         2.465x
port                          29.367         8.256         3.557x
service                       20.167        11.216         1.798x
http                          48.016        20.224         2.374x
browser_screenshot            11.951         4.754         2.514x
nuclei                         1.411         6.316         0.223x
PG_write_transactions           1268           418    reduction=+67.03%
HTTP_requests                    234           234    reduction=+0.00%
fingerprint_requests             210           210    reduction=+0.00%
nuclei_requests                    2             2    reduction=+0.00%
render_RSS_KiB                906648        933736    reduction=-2.99%
screenshot_bytes              255805         15750    reduction=+93.84%
screenshot hashes identical=0/3 (exact pixels are diagnostic; DOM gate remains mandatory)
PASS: all Slop Meter gates satisfied
```

回退默认：

```text
benchmark complete=true total=15.537s setup=1.735s PG_writes=822 permits=268 p95=131.650ms HTTP=234 RSS=920916KiB screenshots=15750B
port                 wall=   6.746s work=  26.524s wall/total= 43.42% tasks=5
service              wall=   6.289s work=   7.715s wall/total= 40.48% tasks=44
http                 wall=  14.231s work= 115.950s wall/total= 91.59% tasks=83
browser_screenshot   wall=   5.506s work=   5.366s wall/total= 35.44% tasks=3
nuclei               wall=   6.645s work=   1.228s wall/total= 42.77% tasks=2
results ports=1133 services=172 HTTP=75 core=22 nuclei=1 DOM=3 screenshots=3 safe_probes=1 safe_FP=0 open_flood=true
recall ports=100.0000% HTTP_core=100.0000% nuclei=100.0000% DOM=3/3 DOM+fingerprints=100.0000% safe_FP=0 safe_probes=1
metric                    baseline        report         speedup / change
end_to_end_seconds            53.289        15.537         3.430x
port                          29.367         6.746         4.354x
service                       20.167         6.289         3.207x
http                          48.016        14.231         3.374x
browser_screenshot            11.951         5.506         2.170x
nuclei                         1.411         6.645         0.212x
PG_write_transactions           1268           822    reduction=+35.17%
HTTP_requests                    234           234    reduction=+0.00%
fingerprint_requests             210           210    reduction=+0.00%
nuclei_requests                    2             2    reduction=+0.00%
render_RSS_KiB                906648        920916    reduction=-1.57%
screenshot_bytes              255805         15750    reduction=+93.84%
screenshot hashes identical=0/3 (exact pixels are diagnostic; DOM gate remains mandatory)
PASS: all Slop Meter gates satisfied
```

回退单核：

```text
benchmark complete=true total=20.521s setup=1.628s PG_writes=850 permits=310 p95=631.225ms HTTP=234 RSS=922948KiB screenshots=15750B
port                 wall=   8.039s work=  14.750s wall/total= 39.17% tasks=5
service              wall=   5.760s work=   7.427s wall/total= 28.07% tasks=44
http                 wall=  19.069s work= 148.730s wall/total= 92.92% tasks=83
browser_screenshot   wall=   5.122s work=   4.776s wall/total= 24.96% tasks=3
nuclei               wall=  10.505s work=   4.657s wall/total= 51.19% tasks=2
results ports=1133 services=172 HTTP=75 core=22 nuclei=1 DOM=3 screenshots=3 safe_probes=1 safe_FP=0 open_flood=true
recall ports=100.0000% HTTP_core=100.0000% nuclei=100.0000% DOM=3/3 DOM+fingerprints=100.0000% safe_FP=0 safe_probes=1
metric                    baseline        report         speedup / change
end_to_end_seconds            53.289        20.521         2.597x
port                          29.367         8.039         3.653x
service                       20.167         5.760         3.501x
http                          48.016        19.069         2.518x
browser_screenshot            11.951         5.122         2.333x
nuclei                         1.411        10.505         0.134x
PG_write_transactions           1268           850    reduction=+32.97%
HTTP_requests                    234           234    reduction=+0.00%
fingerprint_requests             210           210    reduction=+0.00%
nuclei_requests                    2             2    reduction=+0.00%
render_RSS_KiB                906648        922948    reduction=-1.80%
screenshot_bytes              255805         15750    reduction=+93.84%
screenshot hashes identical=0/3 (exact pixels are diagnostic; DOM gate remains mandatory)
PASS: all Slop Meter gates satisfied
```

## Fresh race、失败保留与清理

最终保留的基线源码已在**另建真实私有 PG**上完成全根模块 fresh race；随后串行运行两个独立 worker module。均为 GOMAXPROCS=1、GOFLAGS=-p=1、`go test -race -p 1 -count=1 -json ./...`，没有将根模块当成递归覆盖独立模块。Fingerprint race 测试程序在仓外构建并设置 TEST_FINGERPRINT_LIFETIME_BINARY；真实 TEST helper、FINGERPRINT_CHECKER_BINARY 和 Nuclei 变量均已设置。

| 最终回退 module | 通过事件（顶层/子项） | 失败测试事件 | 具名可选 skip | data race | 缺 PG skip |
| --- | ---: | ---: | ---: | ---: | ---: |
| 根模块 | 1103 (488/615) | 0 | 18 | 0 | 0 |
| Fingerprint | 170 (66/104) | 0 | 4 | 0 | 0 |
| Web | 210 (58/152) | 17 | 14 | 0 | 0 |

根模块 15 包 PASS（另六个包无测试文件，不冒充测试通过）；Agent 197.903s、Control 155.500s，完整根模块退出 0。Fingerprint 一包 PASS、213.631s、退出 0。Web 主包 97.012s FAIL、browserfp 3.164s PASS，退出 1；这不是三模块全绿。所有 stderr 均 0 字节。根的新增 P5 TLS 物理关闭证书/交接 fixture 实际运行，并未因缺 race helper 跳过。

Web 保留原有七个非特权 launcher 失败组，无新增组，无 data race；7 顶层/10 子项，共 17 失败事件：

- TestBrowserCanonicalNavigationURL
- TestBrowserControlledExecution
- TestBrowserDenyProxyWithoutFetch
- TestBrowserProtocolRecollection
- TestBrowserScreenshotModes
- TestBrowserScreenshotOtherFavicon
- TestBrowserWholeSelectedCFF

共同边界是缺少既有生产隔离 launcher，未安装替代特权路径、未放宽隔离检查、未将 owned-local Chrome 基准等同生产隔离验证。每组的实际消息、全部失败子项、skip 原因、包耗时及原始日志 SHA256 均见 [完整测试清单](phase6-arch-10x-tests.json)。

### 未抹除的失败

开发期第一轮根模块有 5 个测试失败事件：maintenance 响应原因遗漏，以及缺少显式 fingerprint checker 导致 HTTP→Nuclei 三子项包导入失败；运行中源码仍在变化，不作为冻结验收。下一轮 maintenance 已修复，但仍漏配 checker，4 个失败事件，继续保留。补齐真实 checker 后候选的常规根全包为 1113 通过、18 skip、0 fail/0 race；**该轮在追加 epoch-ACK 反例之前，不能据此称候选正确**。后加反例真实退出 1，成为整套方案回退的一票否决。旧 Control 严格 JSON 字段兼容和历史 nullable receipt 也曾在候选审阅中补回，均随完整补丁归档，未把旧契约改成宽松解码。

最终回退源码已重新跑完整三 module，不复用上述开发期失败作为通过，也不以单独补测覆盖整包失败。原始输入哈希和分轮角色在测试 JSON 中区分。

### 全部具名可选 skip

以下均未计入通过；根模块没有缺 PG skip，Web 的七组 launcher 失败也没有被改成 skip。

| module | 测试 | 实际原因 |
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

### 可复现命令与源码核验

工具只通过 PATH/标准环境变量发现，仓外临时目录保存 race helper：

```sh
(cd cmd/fingerprint-worker && "$SHEN_GO_BIN" test -race -c -o "$WORK_DIR/fingerprint-lifetime.test" .)
export TEST_FINGERPRINT_LIFETIME_BINARY="$WORK_DIR/fingerprint-lifetime.test"
export FINGERPRINT_CHECKER_BINARY="$TEST_FINGERPRINT_BINARY"
export CONTROL_TEST_DATABASE_URL="$PRIVATE_TEST_DSN"
GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=1 ./...
(cd cmd/fingerprint-worker && GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=1 ./...)
(cd cmd/web-probe-worker && GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_WEB_GO_BIN" test -race -p 1 -count=1 ./...)
```

TEST helper 与两个 Nuclei 测试变量须指向真实构建/安装工具；PRIVATE_TEST_DSN 为新建的自有 PG，不使用生产库。官方基准仍是 `GOFLAGS=-p=1 bench/run_benchmark.sh` 与 `GOMAXPROCS=1 GOFLAGS=-p=1 bench/run_benchmark.sh`，脚本自动执行 diff，未运行 --golden。

回退 Go 源码（含 go.mod/sum）清单：648 文件，SHA256 `b770a20f87aac0a9a0ec04a5fffff3898718929b77fa78958d3aca5e3cc366d4`。以排序相对路径、NUL、文件内容、NUL 拼接后哈希；全部生产目录及基准 harness 与开工基线 git diff 为零。模板素材化只复用基线已有 metadata 拒绝值，生成补丁与原候选逐字节 SHA256 相同，两个补丁均通过 apply 检查；没有发布非回环地址字面量或本机路径。

所有自建 PG 已停止并移除数据目录，仓外 race helper 已删除；benchmark 的 cache、report 和子进程也已清理，未停止其他工作区的进程。新公开文件经过本机路径、非回环 IPv4 字面量和二进制 NUL 检查；生产源码、AGENTS、judge、黄金与 harness 相对基线均为零 diff，git diff --check 无告警。这里只提交失败归档，不提交或启用被否决的生产改动。

Phase 6 定量目标仍未达成，KILL 记录不因回退复验通过而撤销。后续必须先解决已授 epoch 在 ACK/取消交错中的完整跟踪，验证真实 PG/FIFO/nonce/attempt/session/物理关闭全部围栏，再重新建立性能候选；本次不对这些尚未完成的改造作性能或正确性背书。
