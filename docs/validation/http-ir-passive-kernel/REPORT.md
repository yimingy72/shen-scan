# 统一被动内核：离线候选

从 main `53ddbd04d4c371b414bfc254377dfab2a3d42e19`、tree `27a96be808ab0ddff205cabc27be8fba37aa0d33` 的干净工作区新建本地分支 `yimingy72/http-ir-passive-kernel`。代码、依赖及测试 SHA 记录在 `validation.json`；最终 head/tree 随交接报告，可由 `git rev-parse HEAD HEAD^{tree}` 核对。本候选未推送、合并、上线或部署。

`httpfpir.CompilePassive(*Stage)` 校验每个来源、binding、输出计划、Program ID、SourceUnit 和 legacy UnitKey，按唯一 program 复用验证，按相同 regex 字符串共享一次编译。公开 `Stage.Validate` 及 `Evaluate` 的签名和语义不变；后者仍每次校验、编译，是本轮参考。没有改 IR、binding、unit 或快照的共享数据契约。内核深拷贝 AST、原始条目、输出计划、路径和全部 slice，不持有调用者的可变输入；返回值也独立拷贝。`SourceItem(id)` 可取回对应原字节。

`index.Match(Evidence)` 只收集已保存证据，按程序求值一次再逐来源单元扇出，保留完整 Outcome（状态、RuleIndex、版本、详情和诊断）、完整 Binding.Output、来源引用和 UnitKey。retained、catalog-only、rejected 各保留原分类/理由，并返回 Unsupported 边界，不转交执行。产品、候选、置信度、别名、implies 等仍由原输出计划和后续来源投影负责，本轮没有另写产品归一化策略。

AC 复用 fingerprint-worker 已锁定的 `github.com/chainreactors/utils/ahocorasick`，根模块新增同一 `v0.0.0-20260629043228-93bdd2142c9a` 直接依赖和两条校验和，没有引入另一引擎。索引按原证据 view 与 fold 分开；仅正向非空 word 作必要条件，每个 OR/有序 rule 分支都必须有保证的锚点，AND 可取一个必要正分支。NOT、负向、正则、纯状态/哈希、空字面量和 favicon 走保守 fallback。候选命中后仍执行原 AST；缺视图、完整性和 URL 资格先于过滤，避免 Unknown 被丢成 NotMatched。Hub 逐 icon、EHole icon、Nuclei 原视图以及 all 的顺序沿用同一求值代码。

正常离线入口新增重放模式，原来源转换调用保持：

```sh
go build -o "$HTTP_IR_BINARY" ./cmd/http-fp-offline
"$HTTP_IR_BINARY" --stage "$SAVED_STAGE" --evidence "$SAVED_EVIDENCE_JSON" \
  --compare-reference --out "$NEW_REPLAY_OUTPUT"
```

Evidence 文件是已有版本契约的 JSON 数组。输出 `replay.jsonl` 为每个输入保存证据、新完整结果和参考完整结果；`summary.json` 保存编译/匹配计数、对照分母、差异及各次耗时。输出目录必须新建，没有 transport、采集、浏览器或主动模板接口。

## 必要验证

全部大型读取、构建、回放和测试使用协调方同一 `flock --exclusive "$HTTP_IR_VALIDATION_LOCK"` 顺序执行，GOPROXY=off、GOMAXPROCS=2、Go 1.25.0。共享锁不表示整机独占。定向 race exit 0，8 个顶层测试和 18 个视图子例通过，无 skip：

```sh
go test -race ./internal/httpfpir ./cmd/http-fp-offline \
  -run 'TestPassiveCompiled|TestSavedPassiveReplay|TestRequiredViewsMissingVersusObservedEmpty|TestSharedProgramKeepsBindingsAndRawOccurrences|TestNegativeStatusDetailAndIncompleteRaw|TestMissingEmptyNegativeAndCaseViews' \
  -count=1 -v
```

新增边界包括同程序多来源绑定、无效程序/第二个绑定仍拒绝、全 Outcome 对照、AND/OR/负向、缺失与真实空字节、无效 UTF-8/NUL、大小写、重叠 AC 锚点、精确 URL、版本捕获、首 rule、Hub 图标逐个与聚合区别、输出与输入修改隔离、并发只读，以及正常重放保存双方完整结果/拒绝损坏 Stage。原有 Goby `eval` 使用者仍保留原接口。

一次代表性 CLI 回放使用第一阶段保存 Stage（SHA `941c3b224de806e941aba891cba2e270023922f3088f096c001b826f921401a7`），没有重新转换来源。3 份保存的 worker 响应由原有 `offlineViews` 生成视图，另复用原 Nuclei decoded-header 证据和 Wapp present/missing-header 证据，共 6 份合成完整样本。视图导出只调用原 helper，没有重跑 SDK 全库对拍或网络采集；这些不是云端真实报文。

30,294 个来源单元 × 6 = **181,764 条完整行对照，0 差异**。其中 equivalent binding 行 114,534，保留/仅目录/拒绝边界 67,230；不是 181,764 个产品、独立 SDK 判定或命中。状态合计：Matched 12、NotMatched 66,266、Unknown 48,256、Unsupported 67,230。缺少其他来源 view 的 Wapp/Nuclei 选样保持 Unknown，而不是填充伪造视图。

实际一次 Stage 编译：15,073 个 program、19,089 个 binding、30,294 个 unit、**488 次 regex 编译**、13 个 AC 表、21,908 个表内去重 pattern、379,521 个 state；13,826 程序可索引，1,247 fallback。编译含校验/拷贝/Stage hash/regex/AC，实测 3,023.591 ms。匹配路径不调用 ValidateProgram 或 regexp.Compile；以下次数是每次唯一程序求值及实际 regex 搜索，绑定仍全部返回。

| 保存输入 | 求值/过滤/资格边界程序 | regex 搜索 | 新调用 ms | Evaluate 参考 ms |
| --- | --- | ---: | ---: | ---: |
| worker 空 body | 1261/13750/62 | 382 | 150.723 | 121.255 |
| worker nginx title | 1261/13750/62 | 382 | 94.463 | 181.758 |
| worker NUL/无效 UTF-8 | 1261/13750/62 | 382 | 91.457 | 110.561 |
| Nuclei decoded headers | 803/117/14153 | 6 | 87.133 | 89.007 |
| Wapp present header | 680/0/14393 | 1 | 104.311 | 166.109 |
| Wapp missing header | 680/0/14393 | 0 | 78.513 | 80.900 |

每格仅执行一次；新调用含逐 binding/unit 返回和拷贝，不含 JSON/文件 IO/参考路径。参考每 binding 独立 Evaluate。首个新调用比参考慢；没有重复样本、中位数、稳定收益、内存/峰值或整链路结论。低层 AC 仍物化重叠命中列表，长响应/高命中量的内存与输入预算尚需实际启用前验证。未运行无关全模块 race、PG、真实浏览器、扫描基准、在线扫描或云端复扫。

自己的二进制、确切 argv、退出码、原样证据、完整双方 JSONL、视图导出 overlay 和检查脚本均位于忽略目录 `verification/http-ir-passive-kernel/`；精简哈希/计数在 `validation.json`。原始样本和工作区外证据未写入。

## 真实环境当前未启用及最小桥接点

当前生产 Agent/helper **没有调用本内核**。`internal/agent/web_full.go` 仍通过 `matchHTTPBundle` 给 fingerprint-worker；后者 `main.go` 的 evidence 分支仍调用原 `matchEvidence`；web-probe 的 `full.go` 仍调用原 Wapp。现在直接云端复扫不会验证新内核被实际使用。

后续最小接入需：在 fingerprint-worker 的冻结 bundle/任务加载点（`bundle.go:loadSnapshotEngine`、`main.go` 的 snapshot 加载）同时取得对应不可变 Stage 并缓存 `CompilePassive` 实例；将已有 `webevidence.MatchRequest` 经已审 source-view builder 转为 Evidence（现 `offlineViews` 仍只在测试文件）；在 `matchEvidence` 被动分支调用 Match，并用已有来源输出策略将 BoundOutcome 投影到 `webevidence.Match`。尤其需保持 Goby candidate、EHole 每图标输出次数、Wapp 置信/版本/implies、retained 通道与旧任务 checkpoint，不可把完整真值行直接当产品结果。Agent 还需输送冻结 Stage/profile 标识并按任务选择实例；不引入 transport、全局热切换或迁移 CompletedRuleIDs。此桥接与真实阿里云端到端复扫由后续工作接续，本轮仅交可审的内核/离线回放候选。
