# Cloud HTTP coverage: local repairs and evidence limits

源码起点为 `9338281fc501eb1b3e0d796dcec04da0afcf3c85`，Tree 为 `a9b4236dc9eccaf8aadde96d5bdf90f899e92f43`。本轮仅本地开发、回环靶场、私有 PostgreSQL 与串行验证；没有连接云主控、SSH、云 API、补扫或修改只读取证材料。以下将已证明的软件缺陷和历史运行无法唯一还原的部分分别说明，不能把本地 PASS 宣称为公网同覆盖恢复。

## 历史取证及源码链

读取 `FINAL_LIVE_SCAN_REPORT.md`、`FINAL_COVERAGE_DIAGNOSIS.md`、`final-coverage-diagnostic-evidence.json`、`final_live_scan_metrics.json`、全部五份节点完整 journal、主控 journal、诊断 PG 导出，以及 `DIAGNOSIS.md` 和原非 race 定向日志。历史记录仍为 partial：1051 个物理任务完成，但 HTTP 只有 44 条、1 条响应、0 identified、0 截图。历史基线是跨日公网观测，节点名义总内存也从 14GiB 变为 10GiB，不具备同目标同硬件的受控召回差分。不得将墙钟缩短与同覆盖加速等同。

时间线使用原日志的 UTC+08:00，节点及 task 以别名指代，不发布真实目标地址、云资源 ID 或节点标识：

| 事件 | 历史观测 | 可支持的结论 |
| --- | --- | --- |
| 服务任务 S 开始 | 13:58:47.126358 | task 已 leased |
| S 的 HTTP credit fallback | 13:58:47.480205，context deadline exceeded | 约 354ms，符合快速探测 350ms 的父 context 到期 |
| S 完成 | 13:58:51.134395 | fallback 后还有慢通道与上传时间，不能把完成当作识别成功 |
| HTTP 任务 H 开始 | 14:02:54.178576 | 领取时间不等于 helper 开始时间 |
| H 的 helper 结束 | 14:04:28.985454，seconds=91.100868507，without OnResult | 落在 helper 90s 入口预算及启动开销的范围 |
| 另一 HTTP helper | 14:07:13.399857，seconds=90.781653794，同错误 | 不是 race 专有症状 |

### 200、409、499 与信用计数

Control 的 `httpPermit` 总是以 HTTP 200 返回成功处理的准入查询，是否授权须读 `granted`；`admitHTTP` 和 `admitHTTPCredit` 在所有权、IP 配速、cluster lane 或未来租约争用时可以返回 `granted=false` 加 retry。HTTP 状态 200 不是一次 grant。409 的源码分支还包括过期 attempt/session/lease/quota、sequence superseded、连接 IP 绑定变化、累计预算或 segment 耗尽；现有导出没有保留那 71 次响应体，不能把它们全部归给同一个分支。

`http_permit_receipts` 的主键是 task_id，grant 时执行 UPSERT，保留每 task 的高水位。78 行及其中末次 grant_count 合计 169 不是累计发放量；累计租约应查 `http_credit_leases`，实际请求还须目标侧观测。历史取证没有导出完整 lease ledger，也没有 wire 计数。新真实 PG 合同用 20 次 pending 200、两次授权、1 行 receipt、2 行 lease 和累计 6 credit 证明这些口径的区别，并验证过期 attempt 返回 409。

499 是 Nginx 记录的客户端连接提前关闭；350ms 的服务父 context 与 90s 的 HTTP 入口取消都有可达路径。原 access log 没有耗时和准入响应体，不能从聚合 9910/71/245 推导控制面 P95、空转次数、CPU 瓶颈或唯一取消原因。

### 服务覆盖损失

`runService -> runFastService -> fastService` 原来在所有权 RPC、local IP 等待、credit RPC 和实际协议探测之前建立同一个 350ms context。默认 HTTP 分支先持有目标 socket，再等待准入；任何正常争用都可能吃光协议预算。失败进入 `runServiceLanes`，每 task/IP 的慢通道共享 3s，排队也消耗该预算；`runNmapBatch` 开始前还须拿同一实际 IP 的本地槽和分布式所有权。原 accepted 服务错误精确分解为 749 条 context deadline exceeded、222 条 target slow lane budget exhausted、101 条 ownership deadline，总计 1072 timeout。Control `serviceNeedsWeb` 明确不派生带 error 的服务结果，因此会同时减少 HTTP 任务供给。没有改变该派生正确性策略来掩盖错误。

五份完整节点日志还有 180 行 native service fallback 的 HTTP credit deadline，以及 80 行 HTTPx missing OnResult，后者有完成日志与调用者告警的重复，对应最终 40 条错误。日志行数不是 unique 请求数，也不是 PG accepted 记录数，不能交叉相减作伪造漏记计数。

另一个独立缺陷是原生 HTTP probe 经 `scopeHTTPOwner` 保存 task 级 users 引用，socket 关闭只释放本地槽，直到整个 task 的 defer 才释放 owner 引用。远端 demand 使 owner draining 后，同 task 的下一次原生请求可能等它自己的 task 引用归零。真实 PG 回归在 task 仍 leased 时直接观测到旧代码 closed_socket_owner_users=1，修复后为 0。

修复默认 HTTP 服务分支复用既有 `budgetHTTPTransport`：关闭初始 banner socket，在最终 IP 校验、实际 IP 排他所有权与配速准入后才启动原有 120ms HTTP 网络计时。仍只发一次 HEAD，不跟随跳转，保留原非标准 TLS 的有界探测。原生 TLS 后续 HTTP 与 builtin probe 显式持有 `beginHTTPRequest` 返回的 scope，物理 Close 后释放，避免再建立 task 级引用。父任务、90s admission、目标守卫和实际网络期限仍约束等待；没有修改速率或信用窗口。

### HTTPx 错误与 helper 所有权

`probeFull` 的默认入口是 90s，和每次目标网络计时不同。SDK 在 `hp.Do` 后再次使用原 request context 调用 `DumpRequestOut`；入口已取消时，元数据转储可提前返回带 Err、但没有 CLI str 的 Result。输出循环原来在调用 OnResult 前直接跳过空 str；外层只看到 native=nil，真实准入/网络错误遂被替换成 without OnResult。新阻塞准入反例在 2s 入口、零目标请求时稳定得到旧错误，修复后为带 SDK failed/error、transport attempt error 的 context deadline exceeded。

修复仅让元数据转储脱离网络取消，并让 bounded SDK 模式把早期失败交给 OnResult；所有真实网络请求仍使用原 context。若入口取消且根本没有回调，外层返回 context cause。没有合成成功响应、放宽网络期限或修改旧 encoded/decoded fixture 的 5s 预算。历史低资源 race 截断用例与线上故障共享这条“丢失终态错误”的机制，但旧日志没有 profile/请求级时序，不能证明二者此前的耗时来源相同。

另发现 `runWebHelper` 在验证 IPC identity/digest 后，先将 result.Error 变成 Go error，再用 err==nil 判断 SocketsClosed。普通 HTTP 失败因此丢失有效物理关闭证明，留下 retained pin；下一次 yield 必须拿全局 helper writer，等待其他活跃 IPC，放大跨阶段阻塞。修复在处理扫描结果错误之前保存经身份验证的关闭证书。IPC 失败、身份不符、缺少证书仍保留 pin；错误结果依旧是错误，不会成为成功观测。实际 helper + PG 负对照观测旧代码 pinned=true/retained=true/users=0，修复后 closed=true/retained=false/users=0。

### 唯一 browser 阻断

原观测是 HTTP 页面请求 HTTPS 同 host 地址，reason=outside_fixed_origin。`sameOriginURL` 比较 scheme、hostname 和有效端口，因此跨 scheme 确属不同源，既有固定源守卫按设计拦截。原日志不足以分辨页面跳转、浏览器升级或 HSTS 的最初诱因，不能归为默认端口标准化缺陷。本轮未修改 browser、sameOriginURL、httpsLocked、SSRF、metadata/文档地址阻断或内存准入围栏。

## 父源码负对照及永久回归

用 git show 从精确起点提取六个修改过的生产 Go 文件，通过 Go overlay 替换当前源文件；测试使用对应轮次的回归 fixture，全部使用本地 PG 和实际 helper，最终 fixture 的加强及重放另列如下。没有切换或改写历史分支。负对照与修复均以 GOMAXPROCS=1 串行运行；测试内部并发是被验证的行为。

| 回归 | 父源码 overlay，count=3 | 修复，count=3 |
| --- | --- | --- |
| TestPostgresServiceHTTPAdmissionCoverage | 3/3 失败，350ms 父预算到期 | 3/3 通过，400ms 控制等待后仍识别，后继 HTTP 可交接 |
| TestPostgresServiceOwnershipEndsWithSocket | 3/3 失败，users=1 | 3/3 通过，users=0、task 仍 leased |
| TestPostgresErroredProbeSocketProofClosesOwnership | 3/3 失败，已关闭却 retained | 3/3 通过，有效关闭证书与错误结果独立 |
| TestPostgresConcurrentServiceHTTPCoverage | 3/3 失败；初版流量 fixture 到达 8/16 | 3/3 通过，每轮 16/16、peak_per_ip=1，检查滚动秒配速 |
| TestFullRunnerAdmissionDeadlineEvidence | 3/3 失败，without OnResult | 非 race 定向通过；完整 Web race 未完成，见下节 |

精确起点 overlay 的 PG 包耗时 13.022s；Web 包耗时 6.202s。修复后的 PG 定向 Agent 包 21.679s、Control 包 1.424s；无缺 PG skip。原始失败保留，不以修复后通过覆盖。

上述开发轮的 HTTP 流量最初使用 web_jobs 配额下的 PoC task fixture。最终永久回归已加强为实际 HTTP task、冻结被动 segment 与独立任务预算；该最终版本在完整 Root race 中实际通过四个新 PG 回归，其中 16/16 跨阶段任务用时 6.45s，Agent 包 212.120s、Control 包 161.956s 均 PASS。收尾时又对最终 fixture 重放父源码，四个 PG 回归均为 3/3 失败；完整模块的失败与中止不因这些局部通过而消失。

收尾重放使用真实新建 PG 与 race，最终 PG 父源码包在 74.002s 退出 1，四个回归各失败三次，无 data race；受共享宿主压力影响，其 HTTP 到达数低于开发轮，不能沿用旧 8/16 计数描述该轮。其后修复确认与 Web 重放在即时交付收尾时中止，不计通过。Web 永久测试最后增加了 SDK/transport 错误字段断言，位于原负对照失败判定之后，未改变原 without OnResult 反例的判定路径。

85ms 发送/接收不确定区间会令现有 90ms 窗口扣除 5ms safety 后全部不可用，128 个时隙中 usable=0、issued=0；永久 synctest 保证该边界继续 fail closed。它不是线上 RTT 测量。仅修复排队预算和生命周期不能保证此条件下恢复公网覆盖，条件 KILL 及复现已追加到根 IMPOSSIBLE.md。

复现使用自有新建 UTF-8 PG 数据目录、仅回环监听和以下环境变量，工具从 PATH 或变量发现：

```sh
export CONTROL_TEST_DATABASE_URL="$PRIVATE_TEST_DSN"
export TEST_WEB_PROBE_BINARY="$BUILT_WEB_HELPER"
export TEST_FINGERPRINT_BINARY="$BUILT_FINGERPRINT_HELPER"
export FINGERPRINT_CHECKER_BINARY="$TEST_FINGERPRINT_BINARY"
(cd cmd/fingerprint-worker && "$SHEN_GO_BIN" test -race -c -o "$WORK_DIR/fingerprint-lifetime.test" .)
export TEST_FINGERPRINT_LIFETIME_BINARY="$WORK_DIR/fingerprint-lifetime.test"
GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=1 ./...
(cd cmd/fingerprint-worker && GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" test -race -p 1 -count=1 ./...)
(cd cmd/web-probe-worker && GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_WEB_GO_BIN" test -race -p 1 -count=1 ./...)
```

父源码反例在上述新测试文件不变的情况下，额外给 Go test 传 `-overlay "$PARENT_OVERLAY"`；该 JSON 的 Replace 将六个生产文件映射到 `git show 9338281fc501eb1b3e0d796dcec04da0afcf3c85:<relative-file>` 的精确内容。文件为 Agent 的 http_ownership.go、service.go、service_fast.go、web_probe.go，Web 的 full.go 和固定 SDK 的 runner/runner.go；指向的都是各自仓库相对位置，不修改 module cache。PG 定向选择四个 TestPostgres 回归、Web 选择 TestFullRunnerAdmissionDeadlineEvidence，均 count=3，预期退出 1。

## 串行完整验证

工具版本为 Go 1.25.3（根与 Fingerprint）、Go 1.26.0（Web）、Chrome 158.0.8127.107、Nuclei 3.11.1、PostgreSQL 16.2。全部检查串行；没有使用 short，也没有修改 judge、golden 或 harness。

### 官方基准与独立 diff

两次双配置原样运行 `bench/run_benchmark.sh`，每次脚本内 diff 后再独立执行 `go run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report "$REPORT"`。没有运行 golden 写入模式。以下四个样本及各自 diff 全部 PASS，HTTP=234、core=22/22、端口 1133、服务 172、DOM/截图 3/3、各项召回 100%、五类安全违规全为 0，观测到的单实际 IP HTTP 并发峰值为 1。

| 配置/轮次 | 端到端 s | PG 写事务 | permit RPC | permit P95 ms | renderer RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2 vCPU，首次 | 30.234630048 | 790 | 226 | 84.189 | 1150816 |
| GOMAXPROCS=1，首次 | 24.488016033 | 796 | 232 | 91.634 | 1409832 |
| 2 vCPU，复核 | 14.721364466 | 761 | 207 | 82.686 | 1388396 |
| GOMAXPROCS=1，复核 | 32.674047971 | 802 | 252 | 203.067 | 1352232 |

复核两配置真实 stdout 摘录及独立 diff：

```text
benchmark complete=true total=14.721s setup=1.643s PG_writes=761 permits=207 p95=82.686ms HTTP=234 RSS=1388396KiB screenshots=15750B
results ports=1133 services=172 HTTP=75 core=22 nuclei=1 DOM=3 screenshots=3 safe_probes=1 safe_FP=0 open_flood=true
recall ports=100.0000% HTTP_core=100.0000% nuclei=100.0000% DOM=3/3 DOM+fingerprints=100.0000% safe_FP=0 safe_probes=1
PASS: all Slop Meter gates satisfied

benchmark complete=true total=32.674s setup=1.803s PG_writes=802 permits=252 p95=203.067ms HTTP=234 RSS=1352232KiB screenshots=15750B
results ports=1133 services=172 HTTP=75 core=22 nuclei=1 DOM=3 screenshots=3 safe_probes=1 safe_FP=0 open_flood=true
recall ports=100.0000% HTTP_core=100.0000% nuclei=100.0000% DOM=3/3 DOM+fingerprints=100.0000% safe_FP=0 safe_probes=1
PASS: all Slop Meter gates satisfied
```

独立 diff 对黄金 53.289s 的总墙钟比分别为 3.620x、1.631x；不把这些比值外推为生产加速。RSS 比黄金高约 53.14%/49.15%，Nuclei 阶段跨度为 6.849s/10.447s，均如实保留，不能只写优化指标。统计全部包含实际 wire 请求、执行边界和 setup，不把 adapter 当 Nmap/Masscan 证明。

由于墙钟波动额外做同宿主精确父源码 overlay 诊断，两配置均 PASS，分别 16.052008238s 与 15.297980888s，HTTP 同为 234；不能用不同配置或挑选最快样本证明确定收益。复核单核修复样本的首个 HTTP task 在 17.407s 才开始，而父样本为 0.924s；其 HTTP 阶段跨度为 14.554s 对 14.061s、HTTP work 为 85.141s 对 85.653s。该 17s 前置等待没有单独 profile，不能归给某个 CPU/内存热点，也不能从总墙钟删除它。官方裁判全部通过，但“无显著端到端回退”的强统计结论仍不成立，应由独立 Kill Gate 连同完整样本判断，不能用一次暖样本掩盖慢样本。

### Fresh PG 三模块 race

额外启用了本地官方模板全归档 opt-in 的第一轮 Root **没有通过**：1094 个通过事件、14 个具名 skip、0 data race，但 `pocpolicy` 包在 600.212s 默认期限超时，后继 `rulesource` 的全归档转换在止损时主动中止，两个包均真实 FAIL，退出 1。Go 超时未产生单项 Test fail 事件，开发摘要曾遗漏包级失败；已修正统计并保留原始 JSON、stderr 和主动中止记录，不把该轮写为全绿。条件 KILL、命令和执行边界已追加 IMPOSSIBLE.md。

每个模块使用不同的全新私有 UTF-8 PG 实例，已实际通过的 Fingerprint 物理关闭合同使用仓外构建的 race 测试可执行文件。以下为实际保留下来的全量命令结果；没有完成原计划的默认 opt-in Root 重跑，不将计划写为已执行。

共享宿主异常轮 Fingerprint 同样没有通过：78 个通过事件、1 个 skip、0 data race，`TestHTTPOnlyEngineRetainsHTTPIdentitiesAndResults` 所在包在 610.822s 期限退出。07:35:55 UTC 实测可用内存仅 177MiB、swap 2622/2623MiB、memory PSI some/full avg10=73.94%/20.49%，并发的其他工作区编译及归档审计进程确实存在。随后仅中止本 worker 的 Web 验证子进程，保留为中止而非已验证；该轮 PG 与仓外 race 二进制由自有脚本回收。串行资源窗口已向协调者请求，完整验收尚未完成，不得将前三列的部分通过计为模块全绿。

| 模块 | 通过事件 | 具名 skip | 单项 fail 事件 | 包级失败/退出状态 | data race / 缺 PG skip |
| --- | ---: | ---: | ---: | --- | --- |
| Root，额外归档 opt-in | 1094 | 14 | 0 | 2 包失败；退出 1 | 0 / 0 |
| Fingerprint | 78 | 1 | 0 | 默认包期限超时；退出 1 | 0 / 0 |
| Web | 145 | 4 | 17 | 主动中止；退出 143，无完整包终态 | 0 / 0 |

通过事件包括顶层及子测试，包级超时必须单独计入失败。Web 的 17 个失败事件仅观测到既有七组非 root 生产隔离 launcher 边界：TestBrowserCanonicalNavigationURL、TestBrowserControlledExecution、TestBrowserDenyProxyWithoutFetch、TestBrowserProtocolRecollection、TestBrowserScreenshotModes、TestBrowserScreenshotOtherFavicon、TestBrowserWholeSelectedCFF；由于执行被中止，不能据此声明后续测试没有新增失败。没有提供替代特权 launcher 或绕过隔离预检。

`rulesource` 的归档测试属于起点已有、未修改的测试及转换源码。本轮记录到的是主动中止，并未完成该断言，不能声称证明其既有语义缺陷或把它算成通过。`pocpolicy` 的默认 600s 超时则是真实失败，两者分别保留。

### 全部实际具名 skip

以下 skip 均不计通过；超时或中止后尚未到达的其他测试不伪造为 skip。

| 模块 | 测试 | 原因 |
| --- | --- | --- |
| Root | TestConnectSweepMicro | 未设置 STAGE_B_CONNECT_MICRO |
| Root | TestFrozenNucleiRealHelperSwitches | 未设置 HTTP_FROZEN_RULES_OUTPUT 等交叉 helper fixture 输入 |
| Root | TestRealHTTPXCFFDiscovery | 未设置独立官方 CLI TEST_HTTPX_BINARY |
| Root | TestNmapLoopbackHTTP | 未设置真实 Nmap 集成开关 |
| Root | TestNmapRealSilentDeadline | 未设置真实 Nmap 集成开关 |
| Root | TestFastPathRealNmapMicro | 未设置 STAGE_A_NMAP_BINARY |
| Root | TestServiceThroughputRealNmapCoverage | 未设置 SERVICE_THROUGHPUT_NMAP_BINARY |
| Root | TestFingerprintExportFrozenNuclei | 未设置 HTTP_FROZEN_RULES_OUTPUT |
| Root | TestFingerprintReimportChangedPublicSemantics | 未提供 BASELINE_PUBLIC_BUNDLE |
| Root | TestFullHTTPRealNavigationEvidence | 未设置 TEST_FULL_NAVIGATION_EVIDENCE_DIR |
| Root | TestIntegrationBrowserAPI | 未配置已构建的 INTEGRATION_UI_NODE |
| Root | TestIntegrationRendererAgentControl | 未配置 TEST_BROWSER_FIXTURE_HELPER |
| Root | TestServiceThroughputAcceptRealNmap | 未提供 SERVICE_THROUGHPUT_NMAP_RESULTS |
| Root | TestLiveRuleSourcesAndClaimCapacity | 未设置 RULESOURCE_LIVE_TEST，未启用在线规则源 |
| Fingerprint | TestNucleiCorpusInventory | 未设置 NUCLEI_FINGERPRINT_CORPUS |
| Web | TestBrowserScriptExceptionLifecycle | 未设置 OBSCURA_TEST_LAUNCHER |
| Web | TestRenderPoolOwnedLocalIsolationAndTimeout | 需要既有 owned-local renderer harness |
| Web | TestRenderPoolOwnedLocalRecycleAndCanceledQueue | 需要既有 owned-local renderer harness |
| Web | TestRenderHelperGroupKillOwnedLocal | 需要既有 owned-local IPC harness |

原始三模块 JSON SHA256 分别为：

```text
Root        474100575deb47ef90e2986716155bc2d56cdbfc011111314a053c9c5c28e108
Fingerprint 694436c69094eb15187479b00ed145a945cb0054226367ab4f3e246a7a8740b4
Web         7733fe9214d62eadaabfaa78657c71f6a19480fe390761db9fdb3e7dbc6e1552
```

## 收口结论

本地可达缺陷已有修复、永久回归和父源码反例，四次官方质量/安全基准及独立 diff 均 PASS；**完整三模块 race 与公网同覆盖恢复验收没有通过**。本次按协调者重启后的明确指令收口本地提交，供独立 Kill Gate 审查，不发布、不创建 PR，不以提交完成代替验收通过。

串行资源窗口未获确认，本轮选择停止追加重负载验收，并按续办指令交付现有修复及全部失败边界。取证目录本轮始终只读：当前 257 个文件的 mtime 均早于本分支开工，五份完整节点 journal 字节数与冻结诊断一致，当前内容摘要另留本地审计；没有声称具备开工前全目录 SHA 清单。受保护路径无变更，vendor 修改仅限已在 SHEN_PATCHES.md 记录的固定 SDK runner。自建临时数据库、仓外测试 binary 与构建缓存须在提交前清理，原始测试日志保留在忽略的 verification 目录。
