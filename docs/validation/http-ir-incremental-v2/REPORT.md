# 审定 v2 格式上的离线增量更新复核

本轮以审定提交 `5a946900a09ee2f5caa9db64c191d052e45bb4c0`（tree `da617b038c5b31831562017fa339c72a42e14fba`）为父基线，在原工作区建立本地分支 `yimingy72/http-ir-incremental-reviewed-v2`。原增量候选 `1a0ea49c89117ecf7a6ed22c492a49272acc8f62`（tree `88c9cc64dced070237f1344418447ac2aee60270`）与旧证据均保留，没有改写、推送或合并已审历史。

原改动干净 cherry-pick 为 `3ce029ee2ea069871ca2cd34d7edac71fb0dda0b`，其父提交恰为审定基线；两份 patch-id 均为 `12eaf9d64fd96bdb8349ac79db2a2d8e307fcf3c`。没有文本冲突。兼容性修正与验证工具冻结在 `5c00086f36f673dcbbbb9abe62380248cb128d73`，tree `896913434175a493f2640554b3aeb8886c3c7457`；本轮全部实际构建和测试均在该干净冻结提交上执行。最后的证据提交只新增本目录文档/汇总，没有再改代码或审定的解析器、求值器、适配器。

这仍是离线 shadow 交付。没有控制面发布、默认指针切换、历史任务迁移、请求调度、主动模板、漏洞 PoC、浏览器采集或云节点操作。既有 Goby 拒绝仍使两份快照 `blocked_by_rejection=true`，未将离线导入成功解释为可发布。

## 格式核对与修正

| 项目 | 旧候选 | 本轮 |
| --- | --- | --- |
| IR schema / canonicalization | `shen-http-fp-ir-v1` / `json-struct-framed-v1` | 不变，复用审定契约 |
| Adapter | `offline-adapters-v1` | `offline-adapters-v2` |
| Evidence view | `http-offline-views-v1` | `http-offline-views-v2` |
| Semantics profile | `offline-baseline-9338281-v1` | `offline-baseline-9338281-v2` |
| 增量 ledger | `shen-http-fp-incremental-shadow-v1` | `shen-http-fp-incremental-shadow-v2` |
| 本次工具链 | Go 1.25.0 | Go 1.25.0，仍进入缓存依赖 stamp |

审定版本的精确 JSON 字段、必需 view 缺失给 Unknown、旧 view 拒绝、Hub regex 详情修复均由审定基线提供；本分支不重做它们。新增缓存边界回归检查精确字段名、v1 view 的 Unsupported、缓存程序的 v2 missing-view 行为和伪装成 v2 文件名的 v1 产物失效。Nuclei 独立 view 仍保留于审定库，但没有纳入本增量入口。

修前：旧增量层跟随库常量更新，但对历史快照的错误只是程序/产物校验失败，缺少明确的版本拒绝；只做单条 `Convert` 核对，没有输出可供外部逐字节比较的完整 Stage。修后：外层 ledger 升 v2，显式检查 schema/canonicalization/adapter/profile/view/regex/safety 契约；v1 `--previous` 返回清晰的 incompatible 错误，不生成新快照，不将不兼容的旧 last-good 产物混入 v2。`--write-stage` 从增量产物重建当前完整 source/program/binding/unit 投影，由单独的审定全量转换路径生成期望。

旧编译缓存只复制到仓外新目录中供试验，原目录不写入。23,140 个旧缓存对象的原始字节与试验后的复制件逐一 SHA 核对一致；27,516 个来源条目的 v2 cache key / candidate artifact 均与旧候选不相交，旧编译产物复用数为 0。来源 lineage 集合及逐条 raw SHA 在格式转换前后完全一致。这里的“旧上下文全部失效”是跨格式内容核对；v2 首次从原字节重新 bootstrap，没有伪造一次成功的 v1 快照迁移或把它计入运行时 `Stats.Invalidated`。

v1 快照自动迁移（含 overlay 状态）未实现，也不会静默忽略后继续。必须保留旧快照并明确重新导入原字节/审核本地覆盖；本轮本地修订、开关、tombstone、失败 last-good 的验证是 v2 快照之间的行为。数据库迁移和在途任务仍使用后续整合流程。

## 本轮实际验证

所有实际重构建、矩阵、race、CLI 和产物审计命令都由系统 `flock --exclusive "$HTTP_IR_VALIDATION_LOCK" <command>` 包住，共用协调方给定的锁文件；一组退出后自动释放。路径只在仓外命令日志记录。每组完整 argv、stdout、stderr、exit 均保存，没有清理公共 Go 缓存，也没有修改截图复审工作区。

| 检查 | 实际结果 |
| --- | --- |
| 根包/CLI 定向 race | exit 0；覆盖原审定契约回归、增量身份/重复/重排、别名/epoch/本地覆盖、损坏缓存、v1 缓存与快照拒绝；两个数据驱动测试在此命令显式 skip，随后分别执行 |
| 冻结矩阵（非 race） | exit 0；19,909 条四源两次完整 Stage 与审定 `ConvertBundle` 相等；15 个真实 EHole 场景全部通过，每个场景实际快照均保存 |
| 独立全量期望（非 race） | exit 0；只调用审定 `ConvertBundle` + `AddWapp`，不调用增量输入封装、缓存或 `ImportPassive`；27,516 items、18,903 bindings、14,887 programs |
| CLI 构建、旧缓存复制 | 各 exit 0；新缓存目录独立于原始证据 |
| v1 `--previous` 负例 | exit 1 **符合预期**；stderr 明确列出旧 ledger/adapter/view/profile，未生成快照，不当成功导入 |
| 第一次 v2 CLI | exit 0；使用装有全部旧缓存的目录，仍重新转换 v2 所需项，重复 occurrence 复用本轮新产物 |
| 同输入第二次 v2 CLI | exit 0；增量 adapter 调用 0，复用 27,515，重评原 Goby 拒绝 1 |
| 完整产物独立审计 | exit 0；两份实际 Stage 与独立期望逐字节 SHA 相同，核对输入/来源身份/逐条 action 与总计、版本、旧缓存隔离及失败 last-good 内容 |

每次 CLI 另有 27,515 次单条全量 oracle 调用，单独记录为 `FullVerificationCalls`，不冒充增量工作。四源 API 矩阵的每次完整输入另有 19,908 次单条 oracle 调用。完整 Stage 相等校验包含 exact bytes、所有 program、完整输出计划/绑定、legacy unit/result IDs、重复来源标注与 view/profile；没有只比较产品集合或汇总计数。

独立五源全量期望和两份实际 Stage 的 SHA256 均为 `88ce5e269547ea37a580cd9b3478fb0bd5fd25e4a84edd41630da178a008bf85`。四源独立期望 SHA256 为 `01bd9cf4f700702570282a0669d223e7cd77fbed24bcb96ed32387d7d98c8498`。完整引用、逐源数据、两份 snapshot SHA/ID 与前后 stamp 见 `validation.json` 和 `artifact-audit.json`。

### 逐源输入与去向

四源为 19,909 条；加入 Wapp 后为 27,516 条。alias 文件另行冻结，不将 39 条 alias 算作 detector。下面的 adapter 调用是本轮实际缓存路径事件；拒绝计数是候选状态，准入重评不会调用 adapter。

| 来源 | 输入 | 首次 adapter / 复用 | 第二次 adapter / 复用 | 拒绝 / 每次准入重评 | equivalent / retained / catalog-only |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fingers HTTP | 8,727 | 4,353 / 4,374 | 0 / 8,727 | 0 / 0 | 7,614 / 1,113 / 0 |
| FPHub HTTP | 3,139 | 3,138 / 1 | 0 / 3,139 | 0 / 0 | 3,133 / 6 / 0 |
| EHole | 958 | 958 / 0 | 0 / 958 | 0 / 0 | 958 / 0 / 0 |
| Goby | 7,085 | 7,084 / 0 | 0 / 7,084 | 1 / 1 | 7,083 / 1 / 0 |
| Wappalyzer v0.2.96 | 7,607 | 7,607 / 0 | 0 / 7,607 | 0 / 0 | 115 / 6,855 / 637 |
| 合计 | 27,516 | 23,140 / 4,375 | 0 / 27,515 | 1 / 1 | 18,903 / 7,975 / 637 |

19,909 条四源首次 adapter=15,533、复用=4,375，第二次 adapter=0、复用=19,908；两次均单独保留 Goby 拒绝 1。不能将这组数据与五源混用。

四源及 Wapp 均已纳入两次真实导入和完整产物比较；真实上游容器的修改、删除、反序、新增重复、converter/alias/policy/selection epoch、本地修订、失败重试和缓存修复矩阵使用 EHole 958 条样本。其他来源未各自重复整套真实变更矩阵。Wapp 图边/本地开关失效另有小型真实语法 fixture，不能说成全部 Wapp 应用依赖图运行回放。

7,975 个 retained 条目及 637 个 catalog-only 条目的原文、来源状态和投影均参与全库一致性核对，但没有运行其复杂 legacy/active/browser 通道，也不算新 IR matcher 已迁移。Nuclei 两目录没有接入本增量路径；审定第一阶段另有 2,778 个模板条目，这不是本轮输入或新测的增量覆盖。

### 失败与本地状态

15 个场景的实际快照在仓外 `matrix/` 保留，精简计数见 `corpus-scenarios.json`。单条修改只调用 adapter 1 次；删除首条调用 0 次且 957 个 selector 重建；反序 958 条调用 0 次；新增重复 occurrence 后 959 条全部复用，仍保留两个来源 occurrence。依赖 epoch 各自变更时 958 条失效并重新转换，本地正文首次修改 1 次、同覆盖再次导入 0 次；两个坏/缺失缓存只重建 2 条。

候选新增未知字段与再次失败各调用 adapter 1 次、保留同一份有效 last-good，原因和失败原字节可查。独立审计将 last-good 的实际 program 与审定全量期望中的原 EHole program 比较相等；原 source revision 为 `e870395e898422e43e271ec08f47ff2ccb4003ee`，候选明确标为 `local-test-sha256:...`，不伪装上游 commit。两个版本/产物 hash 与理由记录在 `artifact-audit.json`。

小型状态/race 测试还覆盖继承/显式清除 overlay、enabled override 不钉正文、custom 遇上游删除仍保留、deleted tombstone、pinned_enabled 与退休/拒绝冲突、空本地内容、损坏且重新计算自身 checksum 的缓存以及严格字段别名拒绝。没有把这些 fixture 数量塞入 19,909 或 27,516 的真实输入分母。

## 复现与剩余验证

Go 和系统 `flock` 必须在 PATH，证据输出目录必须在仓外且尚不存在。由协调者提供同一把锁，不能为每个命令另建锁。输入 bundle SHA256 为 `8a01e3b419b33a7c0350931d1c90d4a02a6defe7ecdfd6b508db4a523c765363`；Wapp SHA256 为 `349c5bd2daf5cb3cbdf96c814bfc8caa14af1ffd81aaaee4f4c6e9361409fdcc`。

```sh
python3 tools/http_ir_incremental_validate.py \
  --bundle "$HTTP_FP_BUNDLE" \
  --wapp "$WAPP_CORPUS/fingerprints_data.json" --wapp-revision v0.2.96 \
  --legacy-snapshot "$HTTP_IR_LEGACY_DIR/first/snapshot.json" \
  --legacy-cache "$HTTP_IR_LEGACY_DIR/cache" \
  --lock-file "$HTTP_IR_VALIDATION_LOCK" \
  --out "$HTTP_IR_REVIEW_OUTPUT"
```

`HTTP_IR_LEGACY_DIR` 指保留的 1a0ea49 原始验证输出；原始大型产物不随 Git 提交。无旧缓存时可省略两个 legacy 参数，但不能将该运行称作完成了旧格式隔离复验。独立审计入口是 `tools/http_ir_incremental_audit.py`，精确 argv 由脚本记录。旧目录、旧提交、原先因调度终止的 exit 1 / `signal: terminated` 日志仍保留；本轮成功重跑是新记录，没有覆盖或改写旧中止。

未运行根与两个独立 worker module 的完整 `go test -race ./...`、PG/事务/CAS/发布/默认指针/任务迁移、实际 Chrome/Obscura/隔离与外部扫描工具、主动模板/PoC/云资源、`bench/run_benchmark.sh` 和 `bench/diff_baseline.go`。本轮没有性能收益声明，缓存命中仍会做 digest/版本/正则校验；没有实现运行时 regex/AC 缓存或 O(1) 更新。仅证明本次冻结语料的转换复用、版本边界与完整产物一致，仍待独立复审后再决定数据库和执行侧接入。
