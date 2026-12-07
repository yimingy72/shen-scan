# 五云复测前的本地 HTTP 修复候选

本轮从主线 `53ddbd04d4c371b414bfc254377dfab2a3d42e19`（tree `27a96be808ab0ddff205cabc27be8fba37aa0d33`）集成原开发差异。原分支停留在 `9338281fc501eb1b3e0d796dcec04da0afcf3c85`，其 8 个跟踪文件改动和 4 个未跟踪交付在复制前记录了字节数及 SHA-256，收尾复核原件内容、HEAD、分支和状态一致；没有修改、启动或恢复原工作区的 worker。完整摘要及原始验证日志留仓外。

原修复涉及的六个生产 Go 文件在上述两个起点间逐字节相同，因此原报告的负对照仍针对当前主线的缺陷代码。生产差异直接应用；`IMPOSSIBLE.md` 的追加位置冲突通过保留主线新增记录、再追加原三条 KILL 记录解决。主线截图、WAF、浏览器 HTTPS 导航及其测试均未改写。历史修复、反例、基准和未完成验收见 [原开发报告](cloud-http-coverage-fix.md)，不得把其中历史样本作为当前候选的新性能结果。

## 必须随候选部署的修复

| 实际调用 | 主线缺陷与本轮处理 | 证据 |
| --- | --- | --- |
| `runService → runFastService → fastService` 默认 HTTP 分支 | 原来连接后在 350ms 网络 context 内等待所有权和 credit；现在先关闭 banner socket，再经 `budgetHTTPTransport → safeDialer → BeforeDial` 排队，获准后才启动 120ms 网络计时，仍只发 HEAD、禁止重定向 | `TestPostgresServiceHTTPAdmissionCoverage`：400ms 准入等待后识别成功并交接后续 HTTP |
| `fastTLS` 的无 ALPN HTTP 跟探、`probeService` 的 builtin HTTP、默认 HTTP transport | 原生 socket 的物理关闭之后释放 `beginHTTPRequest` scope，原生已持有 scope 时不再重复取得 task 级引用；transport 沿用既有物理关闭生命周期 | `TestPostgresServiceOwnershipEndsWithSocket`、`TestPostgresNativeSameAgentBodyLifetime` 和 HTTP admission 物理关闭合同 |
| `probeFull → Runner.RunEnumeration` | 请求失败或入口取消后的 metadata dump 不再受已取消 context 截断，bounded SDK 早期无 CLI 字符串的错误仍交给 `OnResult`；无回调且入口取消时保留 context cause | `TestFullRunnerAdmissionDeadlineEvidence`：目标零请求、准入一次、SDK failed/error 与 transport attempt error 均保留 |
| `Agent.runWebHelper` 的并发 full-profile 分支 | IPC 成功且 identity/protocol/CFF digest 验证通过后，先保存 `SocketsClosed`，再返回扫描错误；错误不会被改写成成功 | `TestPostgresErroredProbeSocketProofClosesOwnership`：HTTP error 仍存在，closed=true、retained=false、users=0 |
| `runFastService → runServiceLanes → runNmapBatch` | 原 slow lane 和 Nmap 均硬编码 3s，覆盖了冻结任务的 `timeout_seconds=60`；改用任务既定预算，缺省 60s，仍按每 task/IP 共享、单 slow lane、最多 16 个排队项，父任务取消继续优先 | `TestServiceFallbackUsesTaskBudget`：4s 工作在配置 6s 内可完成一次，后继只获余量；短预算及更短父任务均按期终止 |

已核对其他调用：外部 HTTPx/Nmap 继续使用既有进程停止/`Wait` 围栏；顺序 Web helper 在错误时停止并回收进程，不把错误回包未经验证地当关闭证明；active fingerprint helper 未改动。Control 的 `serviceNeedsWeb` 仍拒绝 error 服务结果，没有通过放松派生条件掩盖漏扫。

actual IP 的最终连接校验、IP 本地排他及分布式 epoch、credit 配速、task/attempt/worker/session 隔离、`ConfirmWorkerStopped`、规则快照、`httpsLocked` 和生产目标守卫均保留。测试仅显式启用既有回环准入；helper 不持有控制面凭据。

## 当前验证与边界

本轮在共享验证锁内串行构建 Web helper，使用自建 UTF-8、仅回环监听的私有 PostgreSQL，`GOMAXPROCS=1 GOFLAGS=-p=1`，定向命令均为 `go test -race -p 1 -count=1 -json`。根模块使用 Go 1.25.3，Web 独立 module 使用 Go 1.26.0；精确选择表达式、测试终态、原件摘要及原始日志 SHA-256 见 [验证摘要](cloud-http-coverage-readiness.json)。用 `SHEN_GO_BIN` / `SHEN_WEB_GO_BIN` 选择相应 Go 工具，将摘要内 `args` 作为参数；PG 和已构建 helper 分别由 `CONTROL_TEST_DATABASE_URL`、`TEST_WEB_PROBE_BINARY` 提供，测试输出留仓外。

| 范围 | 顶层测试通过数 | 包耗时 s | fail / skip |
| --- | ---: | ---: | ---: |
| Web / HTTPx / helper 独立 module 定向 | 14 | 25.295 | 0 / 0 |
| HTTP admission 计时、实际 IP 及物理关闭合同 | 11 | 5.937 | 0 / 0 |
| Agent service / credit / helper / 私有 PG 定向 | 22 | 25.713 | 0 / 0 |
| Control credit / ownership / attempt、session、停止围栏 / 私有 PG 定向 | 18 | 11.564 | 0 / 0 |

合计 65 个顶层测试、129 个含子测试的通过事件，四个包终态均 PASS，无 race 报告，无缺 PG 或缺 helper skip。核心观测为 service 准入等待 400ms 后仍识别、关闭后 users=0 且 task 仍 leased、错误回包 closed=true 且 retained=false，以及两 Agent 共 16 个 service/HTTP 作业全部完成、实际 IP 并发峰值 1 且滚动秒配速检查通过。Control 会计回归观测 pending 200=20、grants=2、receipt rows=1、ledger credits=6、过期 attempt 409=1。私有 PG 已停止并删除数据目录。

本轮未重跑全库、完整 Fingerprint module、浏览器真实隔离 launcher、真实 Nmap/独立 HTTPx CLI、官方基准或云扫描；未选择的套件不算通过。原全库 opt-in/race 超时、包级 FAIL、中止及具名 skip 继续保留在原开发报告和 `IMPOSSIBLE.md`，没有被本轮定向通过覆盖。

## 复测准备结论

上述主线缺失的五项修复会直接走到既有覆盖退化路径，应随本候选一起审核和部署。除这些修复外，本轮未发现还需扩大协议库或改写调度架构才能修复的已证同类缺陷；部署候选及重建 Web helper 后，由协调者统一进行真实五云、原目标全端口及完整 Web 流程复扫。

信用交付不确定区间达到 `90ms - 5ms = 85ms` 时，原协议仍按设计 fail closed；`TestHTTPCreditDeliveryUncertaintyFailsClosed` 不能证明真实云 RTT 已消除该条件。扩大信用时隙、诊断历史 409/499 的唯一根因、全量资源受控 race 与性能验收属于后续工作，不混入本次必要 bug 修复；本地通过也不能代替公网同覆盖验收。
