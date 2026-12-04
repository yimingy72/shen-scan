# Service 队列公平性与批次覆盖修复

本地必要验证通过，候选交独立 reviewer；未 push、PR、merge、部署或生产扫描。修复将 service 目标轮询从其它阶段独立出来，在固定候选预算内跳过 quota 受阻目标，并使未知目标从 4 端口起步。受控同 16 端口对照中，旧 16 批为 **60.002356 秒、0 个完整 XML 端口结果**；四个 4 批在允许的四个 service 配额内并行，为 **27.033024 秒、16 个完整 XML 结果**。这不是 C 段吞吐倍率或完成时间承诺。

## 身份和范围

- 固定基线：`e9b08f2abd503bbb41724206e497540ba6e86e2a`，tree `dc65072d9c717f5bcc1a79f973076a32e89abb7c`。
- 产品和持久测试提交：`3750d6e73db7599eeb961d3ef9a1cc6366695345`，tree `9d93d85674c87abd35b1a683e53398cc3a33dc14`。最终交付 HEAD 为随后仅含本报告、验证脚本和证据的报告提交，其 HEAD/tree 随 worker_done 交接；被测试的产品树固定为此提交。
- 派发创建的独立工作区：`/var/lib/orca/orca/workspaces/shen-scan/service-throughput-fix`；分支 `yimingy72/service-throughput-fix`；初始干净且 HEAD/tree 与基线相符。Git 身份 `yimingy72 <50072883+yimingy72@users.noreply.github.com>`。
- 会话实际 `turn_context` 为 **Codex / gpt-6.1-sol / effort=max**，没有替换模型或调用其它 worker。[实际身份记录](evidence/identity.json)
- 产品修改只在 control 的 service 派发/claim/调批；agent 只新增测试。HTTP 执行、认证、SDK、Nmap 产品参数、`stderrTail`、工具并行度、内存/许可预算和观察协议均未修改。60 秒 host/context、90 秒父截止、全端口及原 selected 集合、洪泛 64 预算、每 target 全局 4 个 service 配额保留。
- 原调查只读，未改旧分支、旧报告、探针或活动生产工作区；无公网请求，无旧生产 IP/凭据访问，无新云主机。根 Go 使用现有缓存且 `GOPROXY=off/GOSUMDB=off`，没有安装工具或重编 Go1.26 helper。

原独立调查：[CONCLUSION-FINAL.md](/var/lib/orca/orca/workspaces/shen-scan/service-tail-review/review-evidence/throughput-work47/CONCLUSION-FINAL.md)、[REPORT-FINAL.md](/var/lib/orca/orca/workspaces/shen-scan/service-tail-review/review-evidence/throughput-work47/REPORT-FINAL.md)，同目录 fairness-result/PG 日志/探针/Nmap CSV/result/dynamic-commands，以及父目录 nmap-waves 均作为只读输入。现场大归档没有复制或重新解压。已领取 service 排队 p50/p95 约 1532/2781 秒、完成执行 p50 约 12.59 秒与取消删失边界沿用原调查；生产缺少实际 claim types/nil 原因，不能把本地反例当作历史唯一根因。

## 实现及事务边界

### Claim 公平性

`runs.last_service_claim_target_key` 单独保存 service 进度，原 `last_claim_target_key` 继续服务其它类型。HTTP/browser/port/PoC 领取和拒绝不改 service 游标；service 不改其它类型游标。没有用完成时间猜测游标：quota 被拒时没有执行记录，需有独立、可重启恢复的持久进度。新增仅这一个字段及一个目标局部样本索引。

明确的混合 types 选择规则：

1. 重试先于所有新工作，仍按目标、创建时间和 ID 排序，保留原 worker/session 预留优先、profile/capability/phase/port ticket 等资格条件。
2. 新工作分为 service 和其它类型两个候选流。每流先按自己的游标轮询并 wrap，选出下一任务；两者再按有效预留优先、创建时间和 ID 比较。HTTP 的 forward 候选不会凭其游标优先级阻挡 service 的 wrapped 候选；真正更老的其它阶段任务仍可先领取。
3. 每请求最多 **8 次候选/配额尝试**；retry 到 fresh 过渡可多一次空查询。service 某 target quota 满后排除该 target 的其它 service 批，继续其它候选；其它维度仍可领取。若预算耗尽，持久化已走到的位置并返回 nil/`target_quota_unavailable`，下一请求接着推进。不是全表无界循环，也不承诺任意数量受阻目标都能在单请求内找到可用目标。
4. 候选仍在 run/task 锁、同一事务下领取；配额继续调用原 `acquireTaskQuota`。每次配额尝试用 savepoint，拒绝后 rollback 释放其 advisory locks，再试下一个目标，避免跨 run 累积反向目标锁。成功配额与 attempt/lease/claim response/cursor 同事务提交，session/attempt/fence 未放松。

### 目标局部服务批长

- 冷批从 12 改为已有实证支持的一波 **4**；最大仍为 16，目标时间仍 30 秒。4 也不是任意目标必然完整的保证，超时继续诚实保留。
- 实际派发和旧批收缩读取 **相同 target_key + nmap-light-v1、24 小时内、最近 32 个 first-attempt** 样本；健康完成样本还要求 accepted_attempt_no=1、coverage complete、无错误。失败/partial 只能收紧。
- 每额外一波需要至少 3 个覆盖当前批长的、完整且在目标时间内的执行反馈；增长后重置增长样本计数。32 个快的 4 端口样本最多支持到 8，不能直接推至未经同目标大批验证的 12/16；后续三个 8、三个 12 的完整快样本才支持逐波到 16。
- 全局历史仍提供队列成本估计，但不能使状态接口的新目标默认值超过 4；发生这种情况时 reason 为 `target_local_required`。实际 target 可以凭局部反馈放大，与全局默认值不同。
- 新的 partial index 将目标和 profile 放在排序键前，以复用 tasks 内的持久样本；没有新任务框架、结果协议或估计表。查询数和返回候选有界，SQL 内部扫描/排序成本仍依赖 run 规模；未声称生产规模 claim TPS 已测。

### 旧大批的最低必要兼容

只在领取事务持有 run/task 锁时处理 `nmap-light-v1`、never-claimed 的 queued 批：attempt=0、无 first_started/worker/session/lease/reservation/accepted/completion/batch/assets/item completion。按当前同目标上限保留原 task 为 head，另建 **一个** tail；后续领取同样处理 tail，每次写入任务数固定有界。

端点 JSON、work_key、positive receipt ID、source trace、timeout/profile/http_enabled 均保留；只重绑 tail 对应的已有 `port_service_work.task_id`，不新增选择、不改 receipt、不重复扣预算。每个 work key/port 仍只出现一次。已 leased、重试或已有接受/批次/资产数据的 payload 不拆；因此这些旧大批仍可能 timeout，必须显示 incomplete，而不会被伪装成完整静默。

## 旧失败 / 新通过

旧基线用 `git show e9...:<path>` 写入本工作区临时 overlay；所有产品改动还原到 e9，新增 resize 文件替换为空 package，测试调用真正的旧 handler/SQL/配额。没有 checkout 或修改旧分支。旧 Go 命令 **exit 1 是合格断言失败**，不是诊断 exit0；编译成功并执行了真实独立 PG 测试。[旧失败日志](evidence/first-2-old-regressions.log)

| 持久回归 | 旧基线 | 候选 |
| --- | --- | --- |
| service-only B→A 正常 wrap | PASS | PASS |
| HTTP、browser、mixed、mixed-browser 后老 A 在两次机会内推进 | 四种均 FAIL，继续选 B | 四种均 PASS |
| B 四个真实 claim 占满 quota，本请求仍领取 A | FAIL，nil/target_quota_unavailable | PASS，B 仍只持 4 |
| 冷目标 / 其它 target 快历史 | FAIL，批长 12 / 16 | PASS，均为 4，40 selected 全覆盖 |
| 同目标完整快反馈 / 慢一波反馈 | PASS 正对照 | PASS，可逐波到 16 / 保持 4 |
| partial / 无 accepted 的历史不能放大 | FAIL，partial 仍 3、无 accepted 仍 16 | PASS，分别 1 / 4 |
| 旧 never-claimed 16 批并发拆领、唯一 work 和 receipt | FAIL，只能领一个 16 批 | PASS，四个 4 批，16 唯一，receipt 字节不变 |
| 4 端口快样本不能跳过当前波大小验证 | FAIL，直接到 16 | PASS，停 8，后续足量大波样本才到 16 |

候选首轮 [PG 回归](evidence/first-4-new-regressions.log)，最终 [定向合同](evidence/final-contracts.log) 包含上述新断言，以及完整 selected/洪泛预算、流式 discovery、coalescing、leased/retry 冻结、端口预留票据和调批合同。正常流式 42/868 selected 分别为 11/217 个服务任务；洪泛仍为 64 selected、16 个任务，迟到的优先端口仍在。**任务数变化不计为吞吐收益。**

最终还验证了 12 个并发 claim 不重复且每目标最多 4；八个 quota 拒绝后停止并持久化游标，第九受阻目标之后的合格目标在下一请求被领取；retry 优先、旧 attempt 被 fence、取消后不能完成/重新领取、新 session 不能继承旧 allocation。Control 定向 race 通过。[race](evidence/final-race.log)

## 真实 Nmap、原始 XML、覆盖与墙钟

只在本机 127.0.0.1 上监听。每次对照同 16 个端口（12 个 accept 后静默，4 个 SSH banner），先旧 16 批，再四个 4 批并行；每个小批有 3 静默 + 1 SSH。四个进程使用已有 target 4-job allowance，没有调高配额或每进程并行度。根 Agent 的真实 `runNmapService`/解析器执行 Nmap，测试包装器只即时 tee stdout/stderr 并保留原退出码；进程组、截止和全部 Nmap 参数保持原样：

```text
-sT -sV --version-light -Pn -n --max-retries 1 --max-parallelism 4
--host-timeout 60s -p <同一 selected 端口的分组> -oX - 127.0.0.1
```

使用现有 `/tmp/service-tail-validation/nmap/root/usr/bin/nmap`，SHA256 `69f720eb8b2cf1117528fd3b3a9910186b9e06be0815e7a2eed3f41c53f3890f`，原 probes SHA256 `3046521c2ce156b0b1944aa3fd58770dff10cb5063b2e3815f8b6885b37acfd5`。[工具身份](evidence/nmap-identity.json)

| 最终受控同端口对照 | 旧 16 批 | 四个 4 批 |
| --- | ---: | ---: |
| fixture positives / selected / 派发端点 | 16 / 16 / 16 | 16 / 16 / 16 |
| 有进入版本探测的连接证据端口 | 16 | 16 |
| 完整 XML port 元素 | **0** | **16** |
| Agent observation / complete | 16 / 0 | 16 / 16 |
| identified / unknown / timeout | 0 / 0 / 16 | 4 / 12 / 0 |
| 真实 API 接受 observation / 结果完整 | 16 / 0 | 16 / 16 |
| 接受后 task coverage/outcome | partial / incomplete | complete / processed |
| 总工具墙钟秒 | **60.002356492** | **27.033023929** |
| 各小批秒 | — | 27.031715 / 26.986177 / 27.002098 / 26.892211 |

“进入版本探测的连接证据”由同端口后续连接、应用探测字节或完整 XML 交叉证明；单次短 connect 不作已探测证据。逐连接 accept/close/rx 字节和逐端口归约原件都保留。这里的混合批 16 个端口均出现了进展证据，但截止仍使完整 XML 为零；与原调查全静默 16 批中四端口尚未进入版本探测的事实不冲突，也不把 timeout 反推为真实目标静默。

- [最终真实 Agent 日志](evidence/final-real-nmap.log)、[同 selected 集合及逐连接/observation 原件](evidence/final-loopback/loopback.json)、[逐端口 CSV](evidence/per-port.csv)、[汇总及 XML 哈希](evidence/loopback-summary.json)。
- [旧批原始部分 XML](evidence/final-loopback/legacy16.xml)：1063 字节，截止时未闭合，无完整 port 元素；四份 [0](evidence/final-loopback/safe4-0.xml)、[1](evidence/final-loopback/safe4-1.xml)、[2](evidence/final-loopback/safe4-2.xml)、[3](evidence/final-loopback/safe4-3.xml) 均可完整解析，合计 16 个 port。
- [真实 PG 接受链路](evidence/final-real-acceptance.log)：fixture 声明的已开放端口经真实 port batch/receipt/derive 得到 16 selected，再将真实 Agent 观察按相同 IP/port 绑定到服务器 work_key，走 batch/complete/accepted。它验证接受语义与覆盖，没有把 fixture 端口输入冒充 masscan 性能测试。旧已启动批以相同真实旧观察重放，accepted 后仍 partial/incomplete。
- 首轮也测得 60.001/27.121 秒、0/16 完整结果，[首轮日志](evidence/first-4-real-nmap.log) 和根 evidence 下 XML/JSON 保留。其 tee 采用 buffered read，可能漏存截止前片段，因此最终结论以改为即时 `os.read` 后的上述复核为准。

## 命令、退出码和初始失败

精确 argv、UTC、实际耗时、退出码和每步可用磁盘见 [commands.jsonl](evidence/commands.jsonl)；补充前置失败及静态命令见 [additional-command-results.json](evidence/additional-command-results.json)。所有重步骤持 `/tmp/shen-scan-heavy-build.lock` 串行执行；锁 FD close-on-exec，PG 不继承锁。

共同环境：根 `/var/lib/orca/.local/go/bin/go` **1.25.3**，`GOTOOLCHAIN=local GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB GOPROXY=off GOSUMDB=off`。独立 PostgreSQL16.2 监听 `127.0.0.1:25517`，自有 schema/data/socket；finally 停止并移除自有目录。没有 npm ci、全历史套件或 helper 重编。

| 命令阶段 | 实际退出码 | 证据 |
| --- | ---: | --- |
| first：版本/init/start | 0 / 0 / **1** | socket 路径超过 Unix 107 字节上限，PG 启动失败，已清理；[日志](evidence/first-postgres.log) |
| first-2：旧真实 PG 回归 | **1，预期断言失败** | 旧坏行为转合格断言；编译成功，service-only 正对照 PASS |
| first-2：候选新回归 | **1，夹具比较错误** | 冻结检查误比较 DB JSON 与响应 JSON 的排版；改为前后读取同一持久字段，保持逐字节不可变断言；[原失败](evidence/first-2-new-regressions.log) |
| first-3：前置端口 probe | **1** | 已停 PG 的 TIME_WAIT 使无 REUSEADDR 的 bind 失败；ss 无 listener，无 PG/test 启动；自有空目录已清理 |
| first-4：候选 PG / real Nmap / acceptance / stop | **0 / 0 / 0 / 0** | 首轮有效对照，原件保留 |
| final：定向 Control 合同 | **0** | Go 包测试 37.037s，命令含编译 43.918s；[日志](evidence/final-contracts.log) |
| final：Agent XML/缺失/截止/取消合同 | **0** | Go 包测试 2.414s；[日志](evidence/final-agent-contracts.log) |
| final：即时 XML real Nmap / 真实 acceptance | **0 / 0** | 87.047s / 0.544s 测试耗时；[Nmap](evidence/final-real-nmap.log)、[PG](evidence/final-real-acceptance.log) |
| final：Control `-race` ConcurrentClaim/LegacyBatchSplit/RetryAndFence | **0** | Go 包测试 2.782s，命令含编译 17.237s |
| final：`go build -o <own cache>/ ./cmd/server ./cmd/agent` | **0** | 5.633s，产物已删除；[日志](evidence/final-build.log) |
| final：PG stop | **0** | 0.516s，data/socket/tmp 已清理 |
| gofmt、源码 diff check、离线证据归约 | **0** | gofmt -l 无输出；原始 initdb 日志 EOF 空行保留，归档检查禁用 blank-at-eof 后通过；派生 CSV 已统一 LF，初始归档检查 exit2 也记录在补充结果；无产品额外动态步骤 |

首轮/合同命令中 `TestServiceThroughputAcceptRealNmap` 在尚未提供原件路径时是 opt-in SKIP，**不计作该用例通过**；随后两次显式提供真实结果路径执行，均 PASS。其它被选择的持久/集成合同没有 skip。原失败全部保留，没有降低已有覆盖/安全断言。Agent 全包 race 未运行；已知既有 stderrTail race 由另一个最小分支处理，本候选没有顺手修改该实现。

在协调者批准的独立窗口，使用自有输出目录重跑：

```bash
SERVICE_THROUGHPUT_VALIDATION_OUT="$PWD/.cache/service-throughput-review-evidence" python3 docs/validation/service-throughput/verify.py --window-granted first
SERVICE_THROUGHPUT_VALIDATION_OUT="$PWD/.cache/service-throughput-review-evidence" python3 docs/validation/service-throughput/verify.py --window-granted final
```

脚本非阻塞取锁，入场要求 2GiB；已有日志不覆盖，失败必须先看原件。`first` 在全新输出目录重新运行旧失败和候选；`final` 仅运行上表有界合同/race/build 与原始 XML 复核。不要把这里的 `--window-granted` 参数当作自动获取协调者授权。

## 完整变更清单

产品提交 11 文件：

| 文件 | 作用 |
| --- | --- |
| `internal/control/agent.go` | 两路游标、混合候选、有界 quota fallback/savepoint、目标局部派发、领取前旧批收缩 |
| `internal/control/adaptive.go` | 冷 4、逐波局部反馈、accepted 样本门槛、全局默认值保持保守 |
| `internal/control/early_port.go` | 同目标样本索引、纠正截止保证的旧注释 |
| `internal/control/migrations.go` | 仅新增 service cursor 字段 |
| `internal/control/service_batch.go` | never-claimed 的 head/tail 拆分与已有逻辑 work 绑定迁移 |
| `internal/control/service_throughput_test.go` | 真 PG 阶段/混合公平性、quota、并发、预算、重试/取消/session fence |
| `internal/control/service_batch_test.go` | 真派发覆盖/局部样本/拆分/接受回放及增长边界 |
| `internal/agent/service_throughput_integration_test.go` | 受控真实 Nmap、raw XML、逐连接与同 selected 对照 |
| `internal/control/adaptive_test.go` | 冷批注释随 4 更新 |
| `internal/control/scheduler_status_test.go` | 保守默认值的既有断言更新 |
| `internal/control/service_tail_test.go` | 小批任务数与全 selected/洪泛覆盖既有断言更新 |

报告提交仅本目录：`REPORT.md`、`verify.py`、`summarize.py` 及 `evidence/` 内命令/身份/清理记录、原始新旧失败日志、两轮 Nmap 原件、最终逐端口 CSV/汇总/哈希；完整逐文件哈希见 [MANIFEST.json](MANIFEST.json)。不包含数据库目录、测试二进制、Go cache 或原调查的大归档。

## 清理和未验证边界

本轮最终窗口从 02:06:18 到 02:09:04 UTC，开始实际可用 **2,154,987,520 字节**；步骤记录的最低值约 **1,938,001,920 字节**，无容量失败。02:09:42 自有目录再次清理后实读 **2,110,103,552 字节**。PG25517 和两次 Nmap 的 32 个 fixture 端口均无监听，无自有 postgres/Nmap/Go test 残留、无 pidfile 或自有 PG socket/cache/tmp；非阻塞 heavy lock probe exit0。只清自有目录，没有清他人缓存。窗口已明确交还协调者，之后没有续跑重测试。[最终清理](evidence/cleanup-final.json)

尚未完成且不应宣称：独立 reviewer 审核、GitHub 合入、生产验收、全 C 段自然完成时间、生产实际 claim types/nil 分母、生产阶段排队新 p50/p95/p99/max、未知真实目标的安全时间保证、生产规模迁移/索引构建与 claim TPS。更小的批不能保证所有目标在 60 秒完整；有 incomplete 就继续保留 incomplete，不新增无限重试。已有 started/accepted 旧大批不重写，仍可能超时。目标校准按现有 target_key/IP + profile 的 24 小时窗口，不是对目标物理身份变化的识别机制。

后续验收固定 **256IP、1–65535、7732 规则、7 云 + manual、同规格同工具/probes/预算**，报告自然完成墙钟、各阶段排队 p50/p95/p99/max、never-claimed、真实覆盖漏斗（positive→selected→实际版本探测→完整 XML→accepted→identified/unknown/incomplete）；故障、取消、节点变化单列删失。旧 11 节点 3543 秒心跳取消 run 不作倍率基线，旧主人判断可能回收的 IP/凭据禁止连接。本地对照不替代这项生产验收。
