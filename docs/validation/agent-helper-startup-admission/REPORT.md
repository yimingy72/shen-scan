# helper 冷启动期间的准入

基于固定 main `fde433dc0377796c1c70e3de54ad955e6a595ee9` / tree `847b0dd28e809815a442cea00831c7fe30c31b01`，独立分支 `yimingy72/agent-helper-startup-admission-fix`；保留134cd8f、旧分支/报告及全部现场。本地工作未改变模型配置，未访问生产；缩容由原运维完成，不属于本补丁。

已读 run `cf66821d-a524-47d1-a18f-1d811ae514c0` 的 `incident-minimal.json`、`tw4-direct-fault-window.jsonl`、`tw4-task-context.json` 及完整 Agent/kernel 故障窗口，原件均在同机 `prod-deploy-rescan-20261203/.cache/full-pr21-fde433d-78/incident/`。两个原始窗口 SHA 与运维给定值一致，校验命令 exit0；未复制或重封历史证据。

Agent 原行（UTC）证实08:52:14.421617 HTTP完成，14.491552回收2个helper（available66.023MiB），20.451691启动e1888，27.886363启动d63c；不属于PR21禁止的活动HTTP期间回收。26.036869直接样本 fingerprint PID12375仍在运行、RSS355.063MiB、available467.473MiB；34.832748为同PID、RSS582.891MiB并新增第二web，available53.891MiB，memory PSI some21.15/full18.34。08:53:07.545732 PG查询0.144秒、最后HB08:52:35.726518、age31.836795；下份直接样本到08:53:40才恢复，PSI some82.19/full66.77、同Agent11974/NRestarts0，不能冒称故障期间持续健康。kernel窗口只有网卡promiscuous记录，未获得OOM事件；压力停顿有直接证据，OOM或唯一失联原因仍未证实。

具体缺口：`startTask` 登记任务后立即继续领取，而helper在执行goroutine中延迟启动；既有连接预留只约束数量，PID存在也不能证明SDK初始化结束。PR21的回收后新鲜采样可能发生在新初始化之前。源码默认HTTP helper池2、总任务17、连接16；未把默认值冒称事故节点已读取的完整进程环境。

最小约束复用 active 中的 `webHelper/connectionSlots`：有普通helper HTTP任务时，按其连接预留（最多现有池容量）要求相应probe以及需要的matcher已完成首次成功IPC；即使helper尚未spawn也拒绝新增准入。就绪时间放在已有toolTracker进程记录，用原mutex保护；回调绑定该次注册，Wait清除，替换PID/迟到旧回调不能继承。随后要求Linux内存读取**开始时间**晚于全部已跟踪helper的首次IPC，早启动晚发布的读不算新样本；正常一秒sampler继续运行，检查不等待、不增加HTTP/心跳慢路径。已有热helper忙时仍允许并发；显式关闭active/passive的collection-only任务不强求未使用的matcher，非Linux保留未知内存政策。

取消/失败沿原进程组停止、Wait和任务所有权退出处理，无额外全局令牌或等待者；原内存/CPU/上传/连接/任务容量、永久drain及cloud/quota边界不变。启动期间会暂缓所有新任务，已有masscan/service等继续执行；首个matcher IPC可能包含较长主动段，因此启动阶段可保守等待该段。首个成功IPC和之后采样不是未来RSS峰值或任意OS故障的硬保证，本补丁不声称整次生产事故已复现或验收通过。

## 验证

所有实际Go测试均用Go1.25.3、已有缓存、非阻塞 `/tmp/shen-scan-heavy-build.lock`，环境为 `GOTOOLCHAIN=local GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB GOPROXY=off`，`-vet=off -count=1`；先核对可用磁盘240MiB，race dry-run仅本包/测试入口编译和链接。无依赖安装、产品helper重编、PG、公网/小样本扫描、矩阵或内存耗尽实验。

| 检查 | 实际exit | 小日志 |
| --- | --- | --- |
| 原fde433d + 新反例，首任务登记后尚未spawn就领到第二HTTP | 1，预期失败 | `evidence/old.txt` |
| 最终候选 `-race`：4项新合同 + PR21活动任务回收合同 | 0，无race/skip | `evidence/race.txt` |
| 因准入合同变化更新的连接预留fixture，全部原权重/容量断言保留 | 0 | `evidence/reservations.txt` |

命令分别为 `go test -vet=off ./internal/agent -run '^TestHelperStartupAdmission$' -count=1 -v -timeout=30s`；`go test -race -vet=off ./internal/agent -run '^Test(HelperStartup.*|HelperReclaimRetainsActiveHTTP)$' -count=1 -v -timeout=45s`；连接fixture为 `-run '^TestHTTPConnectionReservationsFollowExecutionPath$' -timeout=30s`。另一次初始options边界fixture未列endpoint，原合同因此预留2个probe但只热了1个，exit1；改为真实单endpoint后exit0，未改产品绕过，原日志保留于本工作区 `.cache/helper-startup-admission-20261204/focused-first-options-fixture.txt`。

新测试用真实小Python进程/IPC/Wait，内存及部分active记录受控，明确不是SDK峰值或生产故障复现。覆盖spawn前、probe到matcher之间、首IPC未返回、早读晚发布、首回复后低内存、第二slot启动、替换进程、热busy并发、真实sendHeartbeat/Client、取消/异常退出；真实startTask/release验证collection-only，模拟PID重用验证注册隔离，真实/proc读取也能开放就绪门。未重跑PR21七项矩阵；精确提交/tree及clean状态在worker_done固定，交协调者独立审核，无push/PR/merge/deploy。
