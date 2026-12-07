# 被动 IR 的真实 Agent/helper 桥接候选

在冻结离线提交 `c934fa2755f4252084908fa141c673137dc1c5ed`（tree `0c39e647d233274d3affe3ba250634efcc130b4e`）的原分支 `yimingy72/http-ir-passive-kernel` 追加。本轮保留原提交及 181,764 行离线证据，不重建全库；公共小契约提交为 `7ca6ea8974012d7661f972d4370ed83ebe243f8f`。最终 head/tree 随交接回报，源文件和产物 SHA 见 `validation.json`。

普通链路现在为 `runFullHTTP` → `matchProfiledHTTPBundle` → 原 `matchHTTPBundle` ownership/IPC → fingerprint-worker `main` → `newPassiveRuntime` → `CompilePassive`/`Match` → 原来源输出构造器和别名投影。没有修改 ownership、web_probe、service 或 web helper 根采集文件。本候选没有 push、合并、部署或云操作。

显式冻结 `WebScanOptions.passive_matcher_profile=http-ir-passive-v1` 选择新核；空值 `omitempty` 的历史 JSON 和 SelectionProfileHash 不变，历史请求仍调用原 `matchEvidence`。新值被原 options selection hash 覆盖，helper 同时检查冻结 package、manifest、FullProfile 和 selection。未知 profile、缺能力、编译失败均明确失败，不回退；不带新核执行证明的回复不能进入 matches/active checkpoint。

每个 helper 仍只持有原来分配的一个 package。首个新 profile 请求从该不可变 package 原始字节构建并缓存 Stage、索引和输出计划，后续只匹配；embedded assignment 先用保留的原始 embedded 输入及原 prepareBundle 格式生成一次 package，不建新快照协议。缓存错误也保留到该 helper 退出，不每请求重试转换/编译；现有 Agent 的 bundle/schema 切换仍停止旧进程。历史和新 profile 可在相同 package 内按请求选择，不改变全局默认或 CompletedRuleIDs。`IndexBuilds=1` 表示该索引实例只建一次，不是宣称冷启动阶段总共只调用一次 regex 编译：ConvertBundle/原准备路径本身仍有校验工作。

实际新核范围为冻结四源 bundle 中 **Fingers/FPHub/EHole/Goby 的 Equivalent 被动程序**。同程序共享计算、逐 binding 还原原 SDK 元数据、focus、tag、版本、名称、别名和详情；不在每响应重新解析输出 JSON 或调用 Finger.Compile。保留项只选择 `Retained && LegacyExecutable`，Native/EHole/Goby 仅迭代这些源记录；Hub 构建仅含保留记录的小索引，避免再跑所有已转换的旧 matcher。Goby 独立支持的 candidate 取消策略、Hub 首 matcher/非空 snippet、EHole 每个图标/同 hash 多产品的输出次数均保留。CatalogOnly/rejected 不取得执行资格；不完整响应返回显式 unknown 证明。

Wapp 静态/JS/DOM 仍在原 web helper/browser 路径；Nuclei 仍调用原有 purpose/admission 合格的独立、可复用模板 replay。本轮未将它们迁移到新核，也不改变原 PoC 默认或网络授权。

内核增加 matched-only 返回，先筛选再复制命中 binding 的输出计划，避免每响应复制所有源 JSON；全量 `Match` 的离线对照接口仍保留。AC 改用既有 `KeywordIndex.MatchSourcesInto` 的重叠扫描，候选集合大小受程序数限制，不保存每个命中位置。`ACHits` 现在记录新增候选程序数，底层封装不暴露 state 数，`ACStates=-1` 明确表示未观测；旧冻结报告不改写。单程序编译态求值用于 EHole 后续图标事件，避免为每个图标重跑整个索引。

## 必要验证（均持同一验证锁，顺序执行）

Go 1.25.0、GOPROXY=off、GOMAXPROCS=2；真实 helper 以封闭环境启动，使用 GOMEMLIMIT=256MiB，不带控制面凭据。构建正常 fingerprint-worker 后复用同一二进制：

```sh
# 在 cmd/fingerprint-worker
go build -mod=readonly -o "$FINGERPRINT_WORKER_BINARY" .
go test -mod=readonly -run '^TestPassiveRuntimeHelperIPC$' -count=1 -v .
# 在仓库根，指向同一已构建二进制
go test -race -p 1 \
  -run '^Test(AgentFrozenPassiveIRBridge|PassiveSparseBoundedHits|PassiveCompiledIsolationAndConcurrentReads|FrozenPassiveMatcherProfile)$' \
  -count=1 -v ./internal/agent ./internal/httpfpir ./internal/webevidence
```

| 真实 helper IPC 合成输入 | 旧/新完整 Match 数 | 新核 calls / index builds | 关键结果 |
| --- | --- | --- | --- |
| title/TOKEN/42/WordPress，两个相同图标 | 10/10 | 1/1 | 4 个图标结果、1 candidate、1 retained，版本/别名/详情保留 |
| 再加独立 Goby 支持 | 11/11 | 2/1 | 同产品 candidate 取消 |
| 小写 token/负向 body | 7/7 | 3/1 | 完整元数据和重复数量一致 |
| partial 缺完整证据 | 0/0 | 4/1 | unknown，6 程序未作阴性 |

这份小 package 为 11 个原始 detector 条目，9 个 binding、6 个共享程序（含原生重复 occurrence/多产品共享程序），1 个 retained 和 1 个既有拒绝。4 对比较保留双方完整 Match；逐字段及重复次数相等，跨独立规则的输出数组顺序先排序再比较，不把 trace/新的 selection hash 当成旧值。错误 selection、未知 profile、错误 bundle 都明确拒绝。

helper IPC 定向检查 exit 0；受影响的 4 个小 race/并发/历史合同测试 exit 0，无 skip。正常 Agent 局部检查确实通过原 helper 进程 IPC：旧 profile 无 passive_execution，新 profile 同 PID/同 Stage 连续 Calls=1、2 且 IndexBuilds=1，再回历史 profile 仍是原输出；能力不符在启动前拒绝，未验证回复的 matches/active checkpoint 被丢弃。最后只针对该失败封闭处理重跑 Agent 小 race，exit 0。

2MiB 高命中字面量用例通过，额外 Go 分配小于测试上界 32MiB，没有 AC occurrence 列表；并发只读复用检查通过。这不是完整 2GiB 节点 RSS/峰值或速度证明。未重跑 embedded 全库构建、全量矩阵、原 181,764 行对拍、全模块 race、PG、浏览器或扫描基准；生产 embedded 冷启动及整机资源仍需最终集成后的真实复扫验证。首轮 fixture 把 `tag` 写成 `tags`，被原准备器拒绝 exit 1；原日志保留，修正 fixture 后通过，不当作产品语义差异。

自己的完整 argv、退出码、二进制、双方 helper IPC JSON 与 Agent 证明在忽略目录 `verification/http-ir-runtime/`；没有写入工作区外原证据或提交导出原文。

## 必须一起整合

来源 worker 已复用公共小契约，并在其控制面候选 `8ce3624d8c9d37b5d925723110e6b8678cbc2201` 接新 run 默认冻结及 claim 的能力门控。本分支不复制其 control/admin.go、agent.go 或更新事务改动；其控制面检查由该 worker 报告，不能记为本轮已跑。Agent 能力声明、helper 消费与控制面默认/claim 必须与最新 main 一起审核、一次上线；不能独立部署本分支 Agent 到尚不识别新 claim 字段的控制面，也不能先部署新默认。当前测试已证明普通 Agent→helper 路径，不是宣称现有云节点已启用；由协调方整合最新 main、独立复审并交唯一运维做真实复扫。
