# 正常缩容容量规划修复：本地固定候选

正常单次 10→7 现在只计划退出 3 个 distinct 实例。首次 missing 的保守占用、云受理后仍可见、删除结果 unknown 都不会继续选择健康实例，也不会因多删而补建。此交付仅为本地候选，等待独立审核；未 push、PR、merge、部署或访问真实 ECS。

## 固定身份与范围

- 实际 Codex `turn_context` 确认为 **gpt-6.1-sol / max**，工作目录与本次派工一致；不仅依赖启动参数。脱敏记录见 [identity-start.json](evidence/identity-start.json)。
- 基线为正式 main `e9b08f2abd503bbb41724206e497540ba6e86e2a`，tree `dc65072d9c717f5bcc1a79f973076a32e89abb7c`。
- 在授权复用的闲置工作区新建 `yimingy72/cloud-scale-in-planning-fix`，从精确 e9 开始。原分支 `yimingy72/heartbeat-helper-metrics-contract` 仍为 `4d81e320bfc5b0339d330992c96af0527bee5a4d`，未 reset、改写或移动历史引用。
- **产品与持久测试提交：`d6b457682ef3c648ef15439b3352cd7191bf82ec`；tree：`4efd9d5c848e9e3eac00d22db2f425ac7ab634e9`。** 后续文档提交只固定本报告、复现入口和证据；最终 HEAD/tree 随交付消息提供，避免在被哈希的文件内自引用。
- 首读指定的独立调查八份输入。调查目录 106 文件、整个 review-evidence 418 文件（包含其已保全的 312 原件和夹具旧修订）均逐件 SHA256 核对未变。见 [只读总清单](evidence/readonly-review-manifest.json)与 [window-return.json](evidence/window-return.json)。必要小测试文本另存本目录的 `evidence/prior-investigation/`，未覆盖调查文件或旧缓存。
- 改动没有涉及 co 心跳根因；该根因仍未知。也没有把取消后的额度安全回收解释为正常缩容缺陷。

## 产品行为与有界后续处理

[aliyun.go](../../../internal/cloud/aliyun.go) 仅修改容量规划和删除批次复用，未引入调度框架或数据库迁移。

1. **选择新退出对象：** 从可见 live 集合排除 `drain_started != nil`，只按 `max(0, visible_non_draining − desired)` 选择新的 drain，保留原健康优先级与稳定排序。已有删除意图来自持久 drain；`syncInstances` 读回该字段，可见刷新不清除它。missing、尚未确认释放的退出实例以及未出现的 create 不参与驱动新缩容。
2. **创建侧照旧保守：** `reservedCapacity`、`capacityDeficit`、create 操作状态机、标签匹配和 unknown create 重试不变。创建仍按 live 加 reserved 占用计算。pending create 可能在目标缩小后才实际出现；允许暂时高于目标，出现后的可见 surplus 再收敛，不能预删当前目标所需的健康供给。
3. **删除意图稳定：** 根据既有 `cloud_operations.details.instance_ids` 找到已拥有这些 IDs 的删除操作。done 保持完成；unknown 保持原 30 秒退避；重试使用原 generation、完整 IDs 和 ClientToken。部分 IDs missing 不裁剪原请求；重试前核验所有仍存在成员的 pool tag，全部 absent 时只等待原直接 absence 证明。新增退出 IDs 单独创建操作，不与旧批次合并。
4. **目标变化和新故障：** 进一步缩容仅增加差额的独立 intent；再扩容不撤销已经持久化的 drain，待保守占用释放后补回。新故障 drain 独立处理，不能迫使旧 unknown 批次绕过退避；池禁用为剩余实例建立新的退出批次，仍不重发已 done 的旧集合。

没有提前写 `release_confirmed`，没有把 delete accepted 当作停止证明，没有清除 session/attempt 冻结，也没有把 90 秒现有强制 drain 兜底改成必须等待 90 秒。已有异常历史 intent 不被重写或回滚；本候选防止新的规划继续扩大退出集合。

## 同一不变量的旧失败与新通过

真实 Control handler、PATCH/CAS、异步回调、公共 `Reconcile`、周期 `loop` 的立即一轮、PG 和 SDK 方法全部实际执行。周期入口执行完后取消其 20 秒 timer；没有替换规划函数。后续显式回调故意传入旧 desired10/generation9，实际云写 token 与 generation10 匹配，和旧 generation9 不匹配。每个正常缩容子例只有一次成功 PATCH，9→10，之后没有再改目标。

旧版本通过 Go overlay **仅还原 `internal/cloud/aliyun.go` 为精确 e9 文本**，其余产品均为同一 e9 基线；新旧执行完全相同的持久回归与断言。原调查探针、原失败日志和本次实际失败均保留。不是编译失败、skip 或主机容量故障冒充红例。

| 本地 fake ECS 时序 | e9 实际写调用 | 候选实际写调用 |
|---|---|---|
| 接受 delete 后立即 missing，确认滞后 | delete3 → delete3 → create3；6 distinct 退出 IDs | 一次 delete3，3 distinct；create0 |
| 接受 delete 后仍可见 | 删除集合 3→6→9→10；10 distinct，28 个 ID 出现次数 | 一次 delete3，保持原 done intent；create0 |
| unknown delete 后仍可见 | 集合 3→6→9→10，4 个 token 绕过旧键退避 | 一次 delete3，保持原 unknown intent/退避；create0 |

三例候选多轮后的持久 drain 集合均只有 3 个 IDs。accepted/unknown 仍可见的夹具不声称已物理删除这些实例；它们的后续消失由云端执行决定，控制器不通过多删其他实例“补偿”。首次 missing 继续占用，第二次直接 absence 后才确认释放。

完整 SDK IDs、token、逐轮 visible/reserved/drain/missing、代际核验和测试列表见 [validation-results.json](evidence/validation-results.json)，原始输出见 `evidence/run-20261204T021802/`。trace 的 `visible` 是当时 fake 可见集合，reserved 为 trace 重新读取的值，不伪称产品内部所有查询处于同一事务快照；foreign-tag 对照另以持久 SQL 和 pool warning 核验安全占用。

## 安全与收敛覆盖

| 对照 | 已验证的具体边界 |
|---|---|
| 原删除安全正对照 | 原目标10、既有授权 drain3；30秒内不重试，过退避后同完整 IDs/token；首次 absence 不 create，第二次才合法补位3，随后不重复 create |
| 10→7→5→8 | done 与 unknown 两种时序；第二次仅新增 disjoint2，代际变化不重发旧批次；最终 5 distinct 退出、合法补建3、可见8 |
| 部分 missing | unknown 批次一个成员先 missing；退避后仍重试原三成员/token，剩余成员各需两次 absence；不因裁剪批次改变身份 |
| 新故障 | 旧 unknown drain3 期间新增 Recycling fault1，只新增单成员 intent；分别按原键重试，最终仅补建1、可见7 |
| pending/unknown create | 原目标10、可见7实际发起 create3；PATCH7 时不预删7台健康供给；unknown 继续 reserved，accepted 首次 missing 不 release；实际出现后仅缩掉可见 surplus3，无额外补建 |
| 禁用池 | 旧 drain3 之外仅新增剩余7；done/unknown 均不合并重发；最终10 confirmed released，create0 |
| 云标签 | 原 unknown 批次中一成员改为 foreign tag，过退避后拒绝整批写，保守占用不释放；标签恢复才以原完整身份重试 |
| 取消与身份冻结 | accepted/unknown 两种 delete 均可安全终止；heartbeat 不能代替 stopped ACK；错误 session、错误 attempt 不能释放；首次 absence 仍不能复用 quota，第二次才解冻 |
| 正常完成/停止 | 正确 Complete、stopped=true 不意外触发云回收；未确认停止仍回收，lease 有效时继续 drain，超过原90秒兜底可终止但 quota 仍冻结 |
| 原安全合同 | 调查者原6顶层+25子例通过；真实 Agent 心跳/helper 样本屏障边界、兼容性、取消额度、慢worker合同未放宽 |

## 实际命令与退出码

验证已获协调者的明确窗口授权，2026-12-04 02:18:02Z 开始；02:21:15Z 复核清理后交回窗口。共享锁 `/tmp/shen-scan-heavy-build.lock` 为非阻塞获取，PG 子进程未继承锁。工具为根 **Go1.25.3**，环境为 `GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off`。

完整 argv、环境、起止时间、PID、阶段前后 Available 均在各 `*.command.json`。以下 `go` 皆为 `/var/lib/orca/.local/go/bin/go`。

| 入口 | exit | 结果 |
|---|---:|---|
| `go test -overlay <e9-product.overlay.json> ./internal/cloud -run '^TestPoolTarget7ConvergesWithoutExtraDrain$' -count=1 -v -timeout=120s` | 1（预期） | 1顶层/3子例实际功能断言失败，三种原反例均检出 |
| `go test ./internal/cloud -run '^TestPool' -count=1 -v -timeout=120s` | 0 | 10顶层/16子例通过；正常缩容、重试、额度和全部上述边界 |
| `go test -overlay <safety.overlay.json> ./internal/agent ./internal/cloud ./internal/control -run <safety-pattern> -count=1 -v -timeout=180s` | 0 | 11顶层/35子例通过，包含原6+25及注册/创建重试、P0 quota、maintenance、run删除保留冻结 |
| 同范围加新持久 Pool 测试的 `go test -race -overlay <safety.overlay.json> ...` | 0 | 21顶层/51子例通过，无数据竞争报告 |
| 首次误写 `go build ./cmd/control ./cmd/agent` | 1 | 本机不存在 `cmd/control`，是作者验证入口错误；未当作产品失败 |
| 仅纠正入口 `go build ./cmd/server ./cmd/agent` | 0 | 根 server/agent 构建通过，无 helper 编译 |
| PG init/start/check/stop | 各0 | 独占 schema 均已清理，正常停止 |

所有候选、安全、race 阶段 **无 skip**。未跑 HTTP/浏览器/全库无关套件，未安装依赖；Agent 安全合同用的是既有轻量 Python IPC 夹具，没有重编产品 helper。已通过阶段没有为修正构建路径而重复运行。

首次入口错误的输出和 runner v1 原文保留，修订见 [runner-v1-to-v2.diff](evidence/runner-v1-to-v2.diff)。原整轮 `summary.json` 保留 exit1，不覆盖成绿；[build-corrected.command.json](evidence/run-20261204T021802/build-corrected.command.json) 另证正确构建 exit0，`validation-results.json` 汇总各阶段真实结果。产品与测试的四份文件在验证前后及提交时 SHA256 完全一致。

重放入口为 `python3 docs/validation/cloud-scale-in-planning/validate.py --window-approved`。必须先取得新的重验证窗口，再运行；它不等待占用中的锁，启动需至少1200MiB Available，每一重型阶段前低于400MiB即停止，finally停止自有 PG 并清理数据、socket 和临时构建目录。修订后的入口使用正确 `cmd/server`，未要求重新运行已通过的产品测试。

## 逐文件交付与清理

产品提交的四文件如下；完整证据逐文件路径与 SHA256 另见 [FILES.sha256](FILES.sha256)，该清单只排除自身以避免自引用。

| 文件 | 内容 |
|---|---|
| `internal/cloud/aliyun.go` | 84行新增/7行删除：保留供给规划、持久删除批次复用；其余安全路径不变 |
| `internal/cloud/scale_in_planning_integration_test.go` | 原三反例和重试安全对照持久化；真实单PATCH/周期入口/旧代际回调，SDK写记录 |
| `internal/cloud/scale_in_boundaries_integration_test.go` | 目标变化、部分absence、新故障、pending create、禁用、整批标签对照 |
| `internal/cloud/quota_recovery_integration_test.go` | 真实PG/Control/fake SDK夹具；取消unknown、身份冻结、两次absence、完成/停止、90秒兜底对照 |
| `docs/validation/cloud-scale-in-planning/REPORT.md` | 本报告 |
| `docs/validation/cloud-scale-in-planning/validate.py` | 有界本地重放与finally清理；原探针通过additive overlay复用 |
| `docs/validation/cloud-scale-in-planning/evidence/` | 只读输入清单、必要原探针/旧失败、e9原文、完整新旧输出、命令退出码、代际/数量提取、构建入口修订及清理记录 |

独占 PG **PID816144 / 端口39625** 已退出；没有残余 schema、自有 fixture 进程或监听；PG未继承锁，自有 data/socket/临时构建全部删除。未删除共享或旧工作区缓存，Go 只正常复用/增量写入既有根缓存。锁 probe exit0，清理复核 Available **1,547,206,656 bytes**；共享机器后续写入会使数值变化，最终交付另记实时 df。窗口已交回，之后只做文档/本地提交。

所有 ECS 写请求只在本地 fake transport 记录，未访问真实账号、旧 IP/凭据、生产主机或扫描目标。本地结果不证明当前云节点数量、7云+manual是否全部ready，也不证明生产稳定。剩余事项是独立审核本固定候选以及协调者安排的后续 PR/合并；本轮未执行这些动作。
