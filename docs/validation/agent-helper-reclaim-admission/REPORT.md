# 活动 HTTP 任务期间暂缓 helper 回收

基线 `e924a85e5298431a9bc27d0e713a59034d32f141`；独立分支 `yimingy72/agent-helper-reclaim-admission-fix`。旧 a76 池恢复分支、e72925c 只读报告分支及历史证据保留。本补丁修复已证实的回收/准入窗口，**不宣称已证明或修复整次心跳停顿、OOM 或主机失联**。

真实 run `8aadd8ef-1b7c-49c9-9904-0d0b64ab1d27` 的旧 boot `d1ee04e66f9d45cba31e801de44b8edb`：07:23:18.833151（UTC）在另一个 HTTP 任务仍 active 时回收一个 idle helper，报告 available=240.691MiB；23:19 fingerprint 已从 PID25138 换到25172，RSS=61.047MiB、available=973.734MiB；23:20.521174 启动新普通 HTTP 任务 ddf8；23:24 同一 fingerprint RSS=760.625MiB，新增 web PID25230=234.027MiB、available=64.273MiB。后五秒 available 下降909.461MiB，进程表所列 RSS 净增932.055MiB；采样非原子且 RSS 含共享页，不作精确物理内存守恒或 helper PID 到具体任务的反向绑定。

最小现场文件均在同机 `prod-deploy-rescan-20261203/.cache/full-e924-evidence-78/incident/`：`recovered-old-agent-context.json`、`task-input-and-reboot-identity.json`、`tw5-direct-fragment.jsonl`、`after-reboot-summary-sanitized.json`、`tw5-tcp-072318-072410.txt`。两条 HTTP 均非 browser、单 endpoint、web-full-v2/bounded-enrichment-v1；库无外部指纹包。旧 boot 事故窗口没有持久化 kernel/observer/sshd/oomd/aliyun 日志，也没有故障后栈；新 boot PID925 不是旧 PID21093 的存活证明。443 零负载往返持续至07:24:09，不足以认定双停更起整机死亡；无 flags/seq，不能细分包类型。observer 同线程同步写文件与 SSH 管道、且未捕获 systemctl 超时，本身也可能停顿/退出。

直接缺口在于 **IPC 空闲不等于 HTTP 任务不再需要 helper**：`runWebFull` 可在 probe、匹配、主动分段之间再次借用进程；原 `reclaimIdleHelpers` 只检查池/slot，可能销毁随后还会复用的引擎。现有 fresh-sample 屏障只能等待回收后的真实采样，不能为尚未完成的冷初始化预留未来增长。

产品只加5行：`reclaimIdleHelpers` 通过已有 mutex 保护的 `activeStageCount("http")` 检查普通 HTTP；存在活动任务时暂缓回收，不等待它或锁住 helper。Run 的串行领取/启动保证检查后不会并发加入新任务；取消信号不等于退出，等原 runTask 从 active 移除后恢复回收。browser、port/service 不使用此共享 matcher/probe 路径，仍可回收；无新增状态、估算 RSS、任意内存预算或阈值变化。

取舍：长 HTTP 执行期间可保留空闲缓存直到任务结束，低内存可延后新任务/browser 准入。此补丁阻止这条回收诱发的重建窗口，不承诺覆盖初次启动、其他分配或任意 OS 故障；256/768MiB、取消、永久 drain、cloud/quota 隔离均保持原合同，2 suspect 的处理仍归协调者运维流程。

## 必要验证

Go1.25.3；所有实际 Go 测试均以 `/tmp/shen-scan-heavy-build.lock` 非阻塞锁运行，`GOTOOLCHAIN=local GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB GOPROXY=off`，`-vet=off -count=1`。先查可用磁盘约300MiB；race dry-run 确认只需编译本包/测试入口，依赖缓存已具备。未安装依赖、重编 helper、启动 PG、访问生产或扫描目标；无历史矩阵、全量或 /24 测试。

| 检查 | 真实退出码 | 证据 |
| --- | --- | --- |
| e924 + 新生命周期回归（先2进程 fixture，后最终3进程 fixture） | 1 / 1，预期失败 | `evidence/old-two-process-fixture.txt`、`evidence/old.txt`；活动 HTTP 仍可复用的 helper 被回收 |
| 修复后7个定向顶层测试 | 0 | `evidence/focused.txt`；新回归、真实 sendHeartbeat/Client→httptest、准入、取消、新鲜采样/失败/乱序、资源读取 |
| 新回归及既有 busy/cancel/exit 并发路径，`-race` | 0 | `evidence/race.txt`；无 race/skip，既有49次 IPC/后代退出检查通过 |

复现命令：`go test -vet=off ./internal/agent -run '^TestHelperReclaimRetainsActiveHTTP$' -count=1 -v -timeout=30s`。定向命令：`-run '^Test(HelperReclaimRetainsActiveHTTP|HelperMemoryPressureThresholdsAndHeartbeat|HelperFreshSample.*|MemorySamplerRealReadAndOutOfOrderPublication|HTTPConnectionReservationsFollowExecutionPath|LinuxLiveToolRSSAndZeroMemoryAdmission)$' -timeout=60s`；race：`-race -run '^Test(HelperReclaimRetainsActiveHTTP|HelperMemoryPressureBusyCancelExitAndRaces)$' -timeout=60s`。

新回归使用真实小型 Python IPC 子进程/PID/Wait/复用，active 任务记录与内存为受控输入；非真实 SDK 内存峰值或完整 Run/PG/事故复现。验证了低内存时不领取新任务但心跳到达、700MiB 普通并发仍允许且 browser 仍拒绝、取消保留所有权直到退出、退出后即使有 port 任务仍回收。候选提交/精确 tree 在 worker_done 固定；未 push/PR/merge/deploy，交协调者审核。
