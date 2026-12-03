# 修订 2：R1 采样屏障与 R2 工具链复现

本轮从受审 `4582ed9c02609e9c9672912debdb72d1942ea474` / tree `5fecfa24ce31a38cf7ce043928277ee905ab38d1` 的干净工作区开始，追加提交，不重置、改写或覆盖旧证据。分支仍为 `yimingy72/helper-idle-memory-fix`；新精确 HEAD/tree 在 worker_done 中固定，可用 `git rev-parse HEAD HEAD^{tree}` 核对。本轮完整文件列表见 [CHANGED_FILES.txt](CHANGED_FILES.txt)。**候选须交同一 reviewer 定向复审，未经复审不发布。**

已先原样阅读独立 REPORT 和 AUTHOR_HANDOFF，原 review 工作区全程只读。其两份报告、原始完整探针及 R1/R2 失败证据原样备份于 `original-review/`，SHA256 见 `original-review/SHA256.json`；首轮 `../evidence/`、源码提交和本工作区原 `.cache/helper-idle-memory` 均保留。未合入并行 guard 分支、未修改 Control/依赖/部署脚本、未访问生产/公网扫描、未 push/PR/merge/deploy。

## R1：旧失败与修正

在修改产品前，对精确 4582ed9 用 overlay 注入**未经改动**的独立 `TestReviewFreshSampleFence` 再跑，exit **1**。四次 helper 都真实回收，但完成通知被消费后，旧 700 MiB 样本下分别在 **1.689ms / 0.569ms / 1.002ms / 0.919ms** 重领普通 HTTP；新 1100 正对照才领取 browser。原始日志 `evidence/old-fresh-sample.txt`。这是旧样本重填反例，不是在 700 时要求 browser 越过 768 门槛，也不证明生产永久饥饿。

最小修正只涉及三个产品文件：

- `agent.go`：真实回收返回后，记录 `time.Now()`，在当前 `claimAvailable` 内等待 sampler，等待完成后仍返回 nil。Run 的 `taskFinished` 可保持 ready，但串行领取循环此时尚未进入外层 select，不能提前开始下一次 claim。ctx 取消直接结束等待，沿原 Run 退出路径处理。
- `resource_linux.go`：记录内存读操作**开始**时间，使用 Go `time.Time` 保留的单调时钟比较。条件是读开始时间严格晚于回收完成；回收中启动、之后才发布的旧样本不满足条件。内存样本在现有 mutex 下发布，用惰性创建的通知 channel 唤醒 waiter；更早开始而迟到的读不能覆盖较新的值。
- `resource_other.go`：非 Linux 本无已知内存样本，不会触发压力回收，补齐同一方法并保持未知内存策略。

失败读取和无法解析的样本也记录其开始时间并通知：`memoryKnown=false`，按**原有未知内存策略**判定，不保留已知旧值、不伪造高内存、不把失败等待成永久屏障。正常一秒 sampler 继续运行，已有 `run` 没有改采样频率；屏障不消费 `taskFinished`、不忙轮询、不 sleep、不增加领取失败重试逻辑或通用调度器。waiter 只有采样发布或 ctx 取消能唤醒；完成通知再密集也不能替代新样本。OS 调度和实际读取仍有延迟，不宣称任意 OS 故障下的硬实时进展。

256/768 MiB、CPU、upload、连接与 slot 限制未改，未做 RSS 加法；新鲜 **700 → 普通 HTTP 可领、browser 拒绝；170 → 两类拒绝；1100 → 满足其他限制时 browser 优先**。helper 独占槽、进程组、Wait、磁盘缓存与 HTTP 安全/事务实现未改。

### 独立探针适配（原件不改）

新版第一轮 claim 会在回收后等待，因此旧探针的同步第一轮调用无法自行提供下一份受控样本。适配副本为 `independent_review_adapted_test.go.txt`，逐行差异见 `probe-adaptation.diff`：只改 `TestReviewFreshSampleFence`，其余独立探针字节保留。

改为异步观察正在等待的第一轮 claim，**提供新样本之前**断言 claim 仍阻塞、普通/browser 请求计数均不增加、helper 未重建；再发布新采样，保留 Run 的 ready `taskFinished` 分支和立即下一轮 claim。四轮使用新鲜 700/170/700/1100；不再遇到一次 nil 就提前 PASS，而是完成所有正反断言和原有清理。控制端仍是有普通和 browser 待领取的本地 HTTP fixture（计数改用同测试包的 atomic fixture）。结果 exit **0**：旧样本重填 **0**，普通领取 **2**，browser 领取 **1**，无缺失/重复。新样本由更新后的 `memoryFixtureSample` 发布，包含采样时间与通知，不能只改一个 boolean。

### 新持久回归与边界

`helper_memory_sample_test.go` 留在产品测试树，`race` 模式实际运行全部新用例：

1. 九种组合：通知在回收前、回收中、回收后 × 新鲜 700/170/1100。使用实际 IPC 进程，并门控其 Wait 交接来确定“回收中”；在该时刻启动一份旧 1100 读取、到屏障等待后才发布，证明**完成时间晚不等于读开始时间新**。每组再投递 100 次快速通知，Control 计数仍为 0；用真实文件读取发布新值后才检查对应两条领取通道。旧数据是高值，不能靠旧值仍低于门槛掩盖错误。
2. 实际缺失文件读取错误、成功读取但内容无法解析，两者均解除等待、产生 unknown、保留原未知内存策略；单独取消等待 ctx，及时返回 context.Canceled 且无 Control 领取。
3. 不替换 reader 的实际 `/proc/meminfo` 成功采样能够解除等待；另控制两个并发读的完成顺序，旧 170 晚于新 1100 发布时，新值不被覆盖。生产 reader 默认仍固定 `/proc/meminfo`，测试 reader 字段不是配置或外部输入。

原三轮热语料和 busy/race fixture 只补齐周期性的**受控样本发布**（5ms，值保持受控；生产仍 1 秒），适配新 sampler 协议，未移除请求/身份/池/退出断言。它们仍运行真实全语料 web/fingerprint helper：7607 条 Wappalyzer 语料 SHA256 `349c5bd2daf5cb3cbdf96c814bfc8caa14af1ffd81aaaee4f4c6e9361409fdcc`，再加一条 fixture 规则；fingerprint 为真实内嵌引擎。

本轮 `focused.txt` 三轮 UTC **19:00:45 / 19:00:52 / 19:00:59** 的热态合计 RSS 约 **1003.719 / 1026.582 / 1044.500 MiB**，每轮 PID/Wait/重新初始化与真实 host MemAvailable 单列记录。结果仍为 **6 HTTP observations + 3 browser IPC observations/claims，15 请求 = 15 中央许可**。busy/idle 49 唯一请求仍为 46 成功、1 取消、2 异常退出，取消等待者未发 IPC；池 2/2、tracker 0，存活自有后代为 0、web 临时目录清理。重复时均在同一 Agent 上运行，不靠重启或清缓存造通过。

这些 RSS/进程/loopback IPC 是实测；170/700/1100 等 MemAvailable 仍是受控输入，5ms 发布也不是生产时钟 SLA。真实 host 总内存 3905.703 MiB；本机无生产 renderer 隔离条件，browser 仍为 Python IPC renderer，Control 仍为 httptest。**真实 1.7 GiB、Chrome DOM/PNG/峰值、生产 PG 租约推进均未验收。**

## R2：准确工具链及构建

旧文档 Go 1.25.3 + `GOTOOLCHAIN=local` 无法构建要求 Go 1.26.0 的 web 模块。独立既存失败证据已原样保存；本轮另用独立输出目录照该选择重现，exit **1**，错误仍为 `go.mod requires go >= 1.26.0 (running go 1.25.3; GOTOOLCHAIN=local)`，见 `evidence/build-go125-failure.*`，不算产品/基线测试。

runner 现在用 `VALIDATION_GO` 选择根测试/Agent 的已有 `/bin/go`，`VALIDATION_HELPER_GO` 选择 helper build 的已有 `/bin/go`，将所选目录置于该命令 PATH 首位；没设置时使用 PATH 中的 go 并如实记录/报错，不自动下载。没有更改 go.mod 或放宽依赖版本。默认新输出 `.cache/helper-idle-memory-r2`，避免覆盖首轮；`HELPER_VALIDATION_OUTPUT` 可进一步分隔失败实验。

每个 `*.command.json` 记录实际可执行路径、`go version`、PATH、argv、cwd 约定（候选根目录）、退出码、开始/结束 UTC（含等锁时间），并为已有产物分别保存 SHA256 和 `go version -m` 完整元数据。

| 本轮产物 | 实际 Go | SHA256 |
|---|---|---|
| web-probe-worker | 1.26.0 | `0466d9b57638d78b96e880cecbaf377ab43a240992eab16d5babd38496ed287f` |
| fingerprint-worker | 1.26.0 | `aa3801f9ea63e2767c1b4cdf71ddcc3b6ccea68679ab9a436cdc45990d1e6b01` |
| scan-agent | 1.25.3 | `57a6d4e2b0c2bae744c7a13fd8c4fbd74309f921b79441ff55602d2854a01809` |

本轮全部 helper 用例使用上表两个 1.26.0 产物。首轮 fingerprint 为 Go 1.25.3，SHA `0aeee5b8b6bf6fa22c99a2fdaf507f50131300530f0eb74e17b9786f300773d3`，是**历史不同产物**；没有冒称本轮仍用它。Agent 构建于本轮提交前的工作树，buildinfo 如实保留 `vcs.modified=true` 及父提交；源码 SHA 另存，不把这个本地二进制伪装成已发布 bundle。

## 命令结果与复现

全部 Go 重任务逐命令共享锁 `/tmp/shen-scan-heavy-build.lock`，GOMAXPROCS=2、GOFLAGS=-p=1、GOMEMLIMIT=1500MiB、GOPROXY/GOSUMDB=off、GOTOOLCHAIN=local；无 PG。输出、退出文件和命令元数据在 `evidence/`；HTTP dump 的 CR 在文本副本中显示为字面 `\r`，原始 SHA 与变换说明见 `log-formats.json`，原件保留在本工作区 `.cache/helper-idle-memory-r2`。没有重跑无关大套件：原 62/15/5 合同已由作者/独立审核跑过，本轮只重跑受采样/准入影响的 7 组，及必要的热语料、并发/清理、采样新合同；没有将旧 82 个通过数冒充本轮结果。

| 命令/对象 | exit | 本轮结果 |
|---|---:|---|
| 原独立 fresh-sample overlay，对精确 4582ed9 | 1（预期） | 四轮旧样本重填，1100 正对照通过 |
| helper build，选择 Go 1.25.3，独立失败输出目录 | 1（预期） | R2 工具链错误重现 |
| `validate.py build`，Go 1.26.0 | 0 | 两真实 helper 构建，SHA 与独立审核相同 |
| `validate.py review-fence`，Go 1.25.3 根测试 | 0 | 独立适配四轮，旧样本重填 0 |
| `go test ... -run '^Test(HelperFreshSample\|MemorySamplerReal)'` | 0 | 初始新持久回归 3 个顶层组 |
| `validate.py focused` | 0 | 3 顶层，热三轮/49 IPC/阈值诊断 |
| `validate.py race` | 0 | 13 顶层，无 race/skip，含新采样/取消及原真实池/进程组 |
| `validate.py targeted` | 0 | 7 顶层，无 skip，准入/心跳/资源解析/容量合同 |
| `validate.py build-agent` | 0 | 候选 Agent 构建 |
| `validate.py before` | 1（预期） | 新 sampler 协议使 overlay 需固定旧 fixture；实际重验 df098a8 原热缓存失败，非 R1 探针替代品 |

本轮将 before overlay 的 sampler 文件一起恢复到 df098a8，并保留 4582ed9 最初两份测试 fixture、隐藏本轮新增 sampler 测试。因此复现的是旧产品与其旧 fixture 协议，不能因编译缺方法的失败冒称回归证明。

```sh
export VALIDATION_GO=/var/lib/orca/.local/go/bin/go
export VALIDATION_HELPER_GO=/var/lib/orca/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/bin/go
export TEST_WEB_CFF_FILE=/var/lib/orca/go/pkg/mod/github.com/projectdiscovery/wappalyzergo@v0.2.96/fingerprints_data.json
python3 docs/validation/helper-idle-memory/validate.py build
python3 docs/validation/helper-idle-memory/validate.py review-fence
python3 docs/validation/helper-idle-memory/validate.py focused
python3 docs/validation/helper-idle-memory/validate.py race
python3 docs/validation/helper-idle-memory/validate.py targeted
python3 docs/validation/helper-idle-memory/validate.py build-agent
python3 docs/validation/helper-idle-memory/validate.py before # expected exit 1: idle helpers remain
```

工具链和缓存须已存在；换机器时修改明确路径，不下载或修改依赖来“通过”。首轮证据完整保留，原独立 probe 的 SHA 保持不变。新适配副本可用 runner overlay 执行，不需要把原 reviewer 工作区加入任何构建或写入它。

## 仍保留的生产边界与后续

自有 fixture 两个 browser 创建至取消分别约 **231.804 / 231.444 秒**，始终 attempt 0。取消后同 PID RSS 回落，MemAvailable **553.645–553.703 MiB** 只解除普通 256 门槛；普通 admission_paused=0 不表示达到 browser 768 门槛，也不能称 browser 已恢复。`memory-summary.json` 原来源及 SHA `710247ec2ceb0b922f06db8526353cb02cfc1b5fd8d7256925b8c8e8d88c0021` 沿前轮核对保留；没有新生产采样或操作。

不能断言永久死锁、取消导致回收或窗口最大 RSS 是生命周期峰值。独立报告提到的 Control 重启期间旧 claim connection refused 快速重试是基线已有问题；本轮没有修改其退避，也不写“生产零错误”。

交同一 reviewer 针对新固定 HEAD/tree 复审 R1/R2；复审通过后仍仅由协调者授权原运维执行既定 1.7 GiB canary、真实 Chrome/PG、完整语料至少三轮验收。沿首轮部署计划逐 task/attempt/permit/响应对账，热态不中途重启/清缓存/取消造通过；真实资源不足时继续拒绝。未经复审不整合、推送或部署本候选。
