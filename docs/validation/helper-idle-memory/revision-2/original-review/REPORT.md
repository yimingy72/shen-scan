# 工作项 47：固定 4582ed9 helper 空闲内存回收独立审核

结论：**请求修改，暂不放行此固定候选的持续推进合同。** 发现一个 P2 产品阻塞：回收后没有等待新采样的屏障，已就绪的 `taskFinished` 可让普通 HTTP 在旧内存采样上立即重新领取。生命周期所有权、取消、回收、重建及现有安全合同的受控测试通过；另有一个 P2 非产品阻塞的构建复现文档问题。没有修改产品，没有合入另一 reviewer 的 Control 改动，没有生产访问、推送、PR、合并、部署或公网扫描。

本工作区：`/var/lib/orca/orca/workspaces/shen-scan/helper-idle-memory-review`。审核由本 worker 独立完成，未委派 helper。结果及可运行探针均在本目录；交接见 [AUTHOR_HANDOFF.md](AUTHOR_HANDOFF.md)。

## 固定身份与全部变更

| 项目 | 精确值 |
| --- | --- |
| 候选 HEAD | `4582ed9c02609e9c9672912debdb72d1942ea474` |
| 候选 tree | `5fecfa24ce31a38cf7ce043928277ee905ab38d1` |
| 作者分支 | `yimingy72/helper-idle-memory-fix` |
| 基线 HEAD | `df098a8af8f23f93a8c8d40a7d08a9efb4d2df87` |
| 基线 tree | `aed09007fc6bbfe30584b8560cd376bdc5a74cde` |
| 差异 | 43 文件，3601 insertions / 2 deletions；`CHANGED_FILES.txt` 与 `git diff --name-only` 逐项及顺序完全一致 |

四个产品文件为 `internal/agent/agent.go`、`helper_lifecycle.go`、`web_browser.go`、`web_probe.go`；两个新增测试文件；其余 37 个文件均为本次验证文档、runner 和证据。无 Control、helper 可执行实现、依赖锁、部署脚本、HTTP 许可/固定 IP/CA/SHA/缓存权限/响应事务代码改动。43 文件逐字节等于候选提交，63 项作者 Agent source SHA 全部匹配；文件大小和 SHA 全表见 [audit.json](audit.json)。起始 tracked/index 干净，结束仅 `review-evidence/` 未跟踪，产品 tracked diff 为空。

已阅读报告、清单、runner、全部新测试及四个产品差异，核对所有附带 command/exit/test log、source/binary SHA、三个脱敏状态快照、两份 memory 原始 JSON 与来源记录。原始输出支持作者的 3 个 focused、10 个 race、62 个 regression、15 个 transactions、5 个 switches 顶层测试数量，无 skip；构建工具链叙述例外见 R2。

## R1 — P2，阻塞：一次 nil claim 不能保证回收后观察新采样

**位置：** `internal/agent/agent.go:317–320`，结合 `agent.go:238–254`、`agent.go:464–468`；采样循环 `resource_linux.go:29–38`。

新增分支回收成功后只 `return nil, nil`。Run 的 nil-task 等待同时选择一秒 timer、取消和 `taskFinished`；任务完成在另一个 goroutine 向容量 1 的通知 channel 非阻塞发送。因此若完成通知已排队或在回收中到达，该等待立刻结束。第二次 claim 没有采样时间/代次检查：helper 已空而不再触发 yield；旧值在 `[256,768)` 时 browser 被拒绝，普通 HTTP 却可立即领取并重新启动 helper。注释中的“避免立即补充普通 HTTP”在这个合法交错下不成立。

**最小反例：** 一个 web 与一个 matcher 已热、最近采样 700 MiB；让 `taskFinished` ready；调用 `claimAvailable`，两个闲置进程成功回收且返回 nil；消费 Run 实际使用的 ready 通知分支；不更新 sampler 再次调用 claim。Control 有普通 HTTP 和 browser 待领取，第二次调用返回普通 HTTP，未给新采样一个必须发生的机会。

独立 [TestReviewFreshSampleFence](independent_review_test.go) 重复四轮真实 Python IPC helper 的上述交错，使用实际 `claimAvailable` 和原 Run 的 ready 分支，不运行会覆盖受控输入的完整 `Run`。它没有根据 RSS 伪造可用内存。最终输出：

```text
cycle 0: ordinary-1 after 1.325874ms, new sample absent, browser claims 0
cycle 1: ordinary-2 after 863.723us, new sample absent, browser claims 0
cycle 2: ordinary-3 after 783.199us, new sample absent, browser claims 0
cycle 3: ordinary-4 after 697.542us, new sample absent, browser claims 0
no fresh-sample fence: 4 ordinary refills ... browser claims before/after new 1100 sample=0/1
```

`python3 review-evidence/run.py fresh-sample` **exit 1**，原始记录见 [fresh-sample.txt](fresh-sample.txt)、[命令](fresh-sample.review-command.json)。高采样 1100 的正对照立即得到 queued-browser，排除 fixture 未提供 browser 的假阳性。测试的失败条件是**旧采样上重填**，不是要求 700 MiB 时绕过 browser 安全门槛。

影响：在完成通知与采样相位不利、持续有普通工作时，回收释放的窗口可以在采样前被普通 helper 重建吃掉，重复回收本身不足以满足本轮要求的“让出后等待真实采样”和排除 stale-sample 重填饥饿。这里只确定证明了四次无新采样重领；**没有实测生产长期饥饿、永久死锁，也不声称 700 MiB 本身应能领取 browser**。故归为 P2 持续推进合同阻塞，而非安全门槛被绕过或已证实生产永久停滞。

修复方向：实际回收结束后记录“等待回收后新内存样本”的状态，下一轮领取在该状态解除前不得重填普通 helper；使用现有 sampler 的时间/代次或一次明确发生在回收后的真实内存重采样。完成通知可以唤醒检查，但不能代替采样，等待须响应 ctx。新样本仍为 700 时应允许普通 HTTP、继续拒绝 browser；新样本低于 256 时全部仍拒绝；未知样本按既有策略处理，不能因等待状态永久饥饿。无需新增后台 janitor、降低门槛、加 RSS 或改失败领取重试策略。

## R2 — P2，非产品阻塞：文档中的 Go 1.25.3 无法执行 helper build

**位置：** `docs/validation/helper-idle-memory/REPORT.md:89–94`，`validate.py:13–20`；实际模块约束 `cmd/web-probe-worker/go.mod:3` 为 Go 1.26.0。

照文档把 `/var/lib/orca/.local/go/bin` 放到 PATH 前，runner 又固定 `GOTOOLCHAIN=local`，独立首次 build 退出 1：

```text
go: go.mod requires go >= 1.26.0 (running go 1.25.3; GOTOOLCHAIN=local)
```

这次 build 失败与其后缺二进制导致的 before 失败保存在 `initial-build-go125.*` 和 `initial-before-missing-binary.*`；后者**不计作基线生命周期复现**。作者只读二进制元数据实际为 web Go 1.26.0、fingerprint Go 1.25.3，并非报告笼统声称的全程 Go 1.25.3。附带 build.txt 仅一行成功提示，没有 build.command.json 说明这种工具链切换。

本机已有 Go 1.26.0 缓存，不下载依赖、不改 go.mod：独立 runner 的 build 明确选择此工具链后成功。真实 web SHA 为 `0466d9b57638d78b96e880cecbaf377ab43a240992eab16d5babd38496ed287f`，与作者以及新提供的生产阶段报告相同。两种 fingerprint 编译也均复现：

| fingerprint 工具链 | 独立 SHA256 | 用途 |
| --- | --- | --- |
| Go 1.26.0 | `aa3801f9ea63e2767c1b4cdf71ddcc3b6ccea68679ab9a436cdc45990d1e6b01` | 本轮全部真实 helper 测试；亦与生产阶段报告 helper 摘要相同 |
| Go 1.25.3 | `0aeee5b8b6bf6fa22c99a2fdaf507f50131300530f0eb74e17b9786f300773d3` | 独立附加构建，逐字节复现作者 helper；没有冒称测试均使用此二进制 |

各二进制 `go version -m` 输出保留为 `*.buildinfo.txt`，完整摘要见 [summary.json](summary.json)。修复文档以明确每个构建工具链和前置条件，并保存 build 的版本/命令元数据；不能靠修改模块 go 版本来掩盖。此项不否定已独立复现的运行行为。

## 已通过的生命周期与合同检查

| 检查 | 源码结论与独立证据 |
| --- | --- |
| busy/idle 所有权 | `helper_lifecycle.go:18–25` 非阻塞借池槽，先收集再停止再归还；busy 对象不在池中。`web_probe.go:331–339,385–394` 的请求持有池槽及内部 token；尚未返回调用者的对象不会被回收 |
| fingerprint 初始化/IPC | `helper_lifecycle.go:38–45` 使用与 `matchBundle` 同一个独占 token，resolve/capability/start/IPC 都在持有期；新 `ctx.Err` 检查在 token 获取后，覆盖 ctx 与 token 同 ready 的情形 |
| 取消交接 | 独立 cold/warm 各 128 对 web/matcher 预取消调用，加 32 对 queued handoff，共 576 取消调用；无新启动/IPC，只有 3 个预热请求进入 journal |
| resolve、异常退出 | 门控 resolve 期间回收闲置 web 不等待或抢走 matcher token；取消 resolve 不发 IPC。成功响应后直接杀死闲置 helper，再回收/Wait/重建成功；另建的无关进程始终存活 |
| 容量/竞争/关闭 | 作者 49 条唯一 IPC 争用独立复跑通过；追加 6 个生产者、3 个回收调用者、72 唯一成功 IPC，无丢失/重复/响应身份错配。按实际 Run 顺序先结束 claim/请求，再 shutdown，不以违反 shutdown 前置条件的任意 `stop` 并发制造假 race。pool 2/2、fingerprint token 空、tracker 0，无存活自有后代、web 私有目录删除；两组 race 均无报告 |
| 停止范围与等待 | 原 `setProcessGroup` / `killProcessGroup` / `Wait` / tracker-release / RemoveAll 路径未改。回收不等 busy token；实际回收 3 个热 helper 71–84ms。`stop` 本身仍同步 Wait，Unix 管道等待有既有 2s WaitDelay；这里不把非阻塞借槽说成任意 OS 故障下硬实时可取消保证 |
| 门槛/原因 | 0、255.999、256、767.999、768、1400 和未知样本边界验证；75/90 CPU、upload、draining、connection 约束保持。700 时普通准入可用而 browser_memory_paused=1，170 时两类均暂停；回收累计正确，采样值仍原值，无 RSS 加法 |
| 安全/事务 | HTTP 中央许可、固定 connect IP、SHA、CA、environment 白名单、root/nonroot renderer 隔离、冻结指纹缓存权限和响应提交逻辑不在产品 diff 中。独立复跑 62/15/5 组既有回归，包括许可过期/失败关闭、9 池 128 请求共享 IP、bundle 缓存与切换、请求/响应/图标归属、重定向、批次/complete、选项冻结及 browser 合同 |

**R1 不等于 helper 借还容量故障。** 已证明请求所有权安全及普通工作在受控采样持续低于 browser 门槛时仍可推进；未证明“回收让出必然等待一份新采样”，两者须分开判断。

## 基线复现、真实语料与请求对账

基线使用 Go overlay 仅恢复三个既有产品文件到精确 df098a8a 并隐藏新生命周期文件；新回归测试保留，产品工作区不改。有效 [before.txt](before.txt) 显示全语料真实 helper 预热后 web 424.79296875 MiB + fingerprint 615.25 MiB = **1040.04296875 MiB RSS**；稳定输入 170 MiB 连续三次 claim，3 helper 仍驻留，browser 未领取，按缺回收断言退出 1。与作者原始 1034.359375 MiB 同量级，不能把任一次值视为固定堆大小或完整生命周期峰值。

Wappalyzer 源文件实核：7607 apps、3,769,604 bytes、SHA256 `349c5bd2daf5cb3cbdf96c814bfc8caa14af1ffd81aaaee4f4c6e9361409fdcc`。测试额外加入一条确定命中的 fixture 规则；web 的真实 `cachedMatcher` 编译整个 CFF，fingerprint 使用真实嵌入引擎。不是用一条 mock 技术名代替完整语料。

[focused.txt](focused.txt) 三轮真实 warm→reclaim→browser IPC→下一轮 HTTP 全部通过：每轮 2 web + 1 matcher 新 PID，真实热态 helper RSS 合计约 1004.75–1052.36 MiB；每轮回收 Wait 后才检查已退出；6 HTTP observations、3 browser observations/claims、15 目标请求=15 中央许可，所有非 favicon path 唯一。browser 走真实独立 Python IPC 进程及 Agent admission/身份验证，但不是 Chrome。

追加 [boundary.txt](boundary.txt) 的稳定 700 MiB 测试在多轮间**不注入高样本**：三轮各一个真实全语料 HTTP，3 个 claim/observation，逐 task/attempt/request_id 核对 6 份许可和 6 个目标命中（页面/favicon 各一次）。每次回收必须 yield，普通工作下轮能继续；低到 170 后仍全部拒绝；随后新输入 1100 才领取 browser。冷态 HTTP 用时分别 **6.335、6.232、6.275 秒**，包括真实 web/matcher 冷初始化及本地 HTTP，不是纯编译时间，也不是生产 SLA。其成功不消除 R1：一个测试证明低样本持续有效时的普通推进，另一个测试证明回收后允许在旧样本上过早补充。

首次 boundary pattern `^TestReview` 还匹配了既有 `TestReviewedVerificationsProduceCompleteChecks`，所以日志有 6 个顶层 PASS（5 个本轮探针+1 个既有测试）；runner 后续已收紧 pattern，未隐藏该历史输出。boundary-race 明确只跑 4 个轻量生命周期/门槛探针，未冒称整个真实语料测试进行了 race 插桩。

## 生产只读证据与补充上下文

只读取用户指定的已完成本地资料。两份 memory JSON 的 stat 在读取前后稳定，SHA 与作者来源记录相同，解析内容与提交中的副本相同；latest memory-summary 的快照在 [production-memory-summary.json](production-memory-summary.json)。后续协调者提供的完整生产阶段 REPORT 亦只读，来源和 SHA 在 summary.json。

| 窗口 | 35 个样本 MemAvailable | fingerprint RSS | 两 web RSS 合计 | Chrome |
| --- | --- | --- | --- | --- |
| 18:05:51.723–18:06:25.912 | 173.074–198.125 MiB | 499.430–536.070 MiB | 446.398 MiB | 0 |
| 18:11:45.099–18:12:19.316 | 553.645–553.703 MiB | 290.188 MiB | 337.035 MiB | 0 |

总内存 1736.90625 MiB；Agent 43614、web 44124/44130、matcher 44140 在前后两段为相同 PID。两个 browser 从创建到取消分别约 231.804/231.444 秒、attempt 0、未领取；基础 HTTP completed 但 coverage/outcome 为 partial/incomplete。取消后普通 admission_paused=0 不能证明 browser 可领，553.7 仍低于 768。不能归因“取消使 RSS 下降”，不能宣称 browser 恢复、永久死锁或观测窗口最大 RSS 是生命周期峰值。

新增生产上下文：旧 Agent 在 Control 重启的 **17:56:07.712136–17:56:09.764984 有 1771 条 claim connection refused**，健康恢复后的观察窗口未继续。该计数来自协调者已复核的阶段报告，本轮没有连接生产重新计数。源码 `Run` 的 `err != nil -> continue` 与 browser `claimPhase` 错误直返在基线已经存在，候选未改此分支；不能把它列为本候选引入，亦不能写“生产零错误”。新增回收成功返回 nil，在无 ready 通知时会走一秒等待，并不单独造成空闲紧循环；R1 的通知/采样缺口与这个既有失败领取无退避行为分别列示，不扩大本轮实现范围。

## 命令、退出码及资源约束

全部重构建/Go 测试逐命令使用 `/tmp/shen-scan-heavy-build.lock`，`GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local`，锁在单命令完成后释放。时间及 argv 见各 `*.command.json` / `*.review-command.json` 与 summary.json，时间包括等锁；没有并行运行两个重 Go 命令。根测试/Agent 使用 Go 1.25.3，helper 主构建明确用本机 Go 1.26.0，另做 fingerprint 1.25.3 摘要对照。

| 命令（候选根目录） | exit | 结论 |
| --- | ---: | --- |
| `python3 review-evidence/audit.py` | 0 | 身份、43 清单、63 source SHA、语料和原始生产数值匹配 |
| 首次 `run.py build`（Go 1.25.3） | 1 | R2；原日志保留 |
| 首次 `run.py before`（缺 helper） | 1 | 无效基线运行，未算产品证据 |
| `python3 review-evidence/run.py build`（明确 Go 1.26） | 0 | 两个真实 helper 重构建 |
| `python3 review-evidence/run.py before` | 1 | 有效基线：热 helper 不主动回收 |
| `python3 review-evidence/run.py focused` | 0 | 3 顶层，3 轮 6 HTTP+3 browser IPC，15=15 |
| `python3 review-evidence/run.py race` | 0 | 10 顶层，无 race |
| `python3 review-evidence/run.py boundary` | 0 | 5 独立探针 + 1 意外匹配的既有用例，无 skip |
| `python3 review-evidence/run.py boundary-race` | 0 | 4 独立边界探针，无 race |
| `python3 review-evidence/run.py fresh-sample` | 1 | R1 四轮反例，1100 正对照成功 |
| `python3 review-evidence/run.py regression` | 0 | 62 顶层，无 skip |
| `python3 review-evidence/run.py transactions` | 0 | 15 顶层，无 skip |
| `python3 review-evidence/run.py switches` | 0 | 5 顶层，无 skip |
| `python3 review-evidence/run.py build-agent` | 0 | 候选 Agent 构建 |
| `python3 review-evidence/run.py build-fingerprint125` | 0 | 作者 fingerprint SHA 精确复现 |
| `python3 review-evidence/finalize.py` | 0 | 构建元数据、严格 capabilities、清理审计 |
| `git diff --check` / 基线到候选 `git diff --check` | 0 | 无 whitespace 问题 |

## 放行与生产门槛

本机真实总内存 **3905.703125 MiB**。Agent 的 170/700/1100/1400 和 1736.90625 total 为受控输入；RSS、PID/退出、loopback 请求则是实测。Control 是 httptest，无 PG 租约数据库。browser 是独立 Python IPC renderer，能力检测如实返回本机缺 root helper/nonroot renderer 隔离包装；未绕过 UID 隔离运行 Chrome。不能将这些测试说成真实 1.7 GiB/Chrome/PG 的生产验收。

R1 修正并以新固定候选复审前，**不建议整合或投放当前 4582ed9**。受控实现审核通过后仍须原运维执行：现有 1.7GiB canary、原 UID 隔离和完整冻结语料、至少三轮 HTTP→真实 Chrome browser→HTTP，热态不中途重启/清缓存/取消造通过；逐秒采样和 task/attempt/permit/响应事务对账；足够内存及其他准入条件持续满足时 browser 确实领取，真实压力未解除时继续拒绝。真实 Chrome 的额外峰值、DOM/PNG/上报、PG 租约推进与有限时间验收仍未完成。不能据本轮本机冷初始化耗时臆测生产 SLA。

清理：有效 before/focused 中记录的 12 个自有热 helper PID 均已不存活，所有本轮 IPC 根/后代和 web 目录由探针检查清理，测试 HTTP 服务均关闭；finalize 确认没有运行中的本工作区 helper。没有建立长期监听或改动用户服务；未清理他人进程、工作区、证据或缓存。
