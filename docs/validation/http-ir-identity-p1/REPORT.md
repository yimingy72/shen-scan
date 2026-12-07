# 工作项 69 P1：同名成员的本地状态归属

本轮在原分支 `yimingy72/http-ir-incremental-reviewed-v2` 的 `eff31487dd8202326348d21f95a641c3284b92e5`（tree `63bbfee1dbf5116bb6db1523810c1180fb73a461`）追加修复。原候选、独立 REVIEW.md、两份原复现脚本及其结果均未修改；修前另以原二进制重放，副本只用 AST 改写输出目录。两份脚本 exit 0 表示成功复现旧错误，**不是修复通过**。

代码冻结点为 `237ed80fd1d78a2f1d034962269e7204e54fa026`，tree `f705b3d8b9e2f7888b838a6e501057670078855f`。本轮受影响测试、构建、正常 CLI 和普通语料核对都在该干净冻结提交上运行；随后仅补本文和精简证据。没有修改审定适配器、IR 契约/求值器、CLI 发布入口或生产状态。

## 共用修正

修改仅位于共用身份匹配和状态继承路径，不给单一来源补特殊分支：

1. 先匹配同一不可变容器 SHA、selector 和 exact item SHA；再匹配剩余成员中唯一的 exact bytes、唯一 canonical 内容。不能唯一配对的剩余组才使用顺序作账本占位，并标为未解决。只有一个旧/新剩余成员时，不误报成整个同名组有歧义。
2. 未解决标记从旧记录继承，即使重复输入、变成 unchanged/reused 或某个旧成员进入退休行也不会自动清除。
3. 在编译/cache I/O 前检查有效 overlay：正文、显式启停（包括 false）和 deleted 标记均受保护；已有 last-good 也受保护。有歧义则返回可行动的 `ambiguous passive source identity` 冲突，指出 source/path/upstream ID/lineage、输入 snapshot ID 和 parent ID，没有新 snapshot/summary。
4. 无 overlay 时也不能将某个旧有效产物当作猜配成员的 last-good。若新候选失败且该回退存在歧义，返回同一冲突，保留原可信快照，不把旧有效内容附到错误成员。

错误提示要求从可信的歧义前快照恢复，并保留唯一内容锚点或只清除受影响 lineage 的覆盖。没有引入新发布服务、显式身份猜测或“清空全部本地修改”的要求。没有改变 portable IR cache key 或转换器版本；本次改变的是状态归属准入。

## 正常 CLI 修前/修后

修前原脚本的正文与仅禁用两个变体都成功复现：A 的 lineage 自动关联 B-v2，正文 LOCAL-A/禁用开关被带给 B；退出 0，首次 ambiguous=true，下一次输入不变则 false。

修后由 `tools/http_ir_identity_check.py` 另作正确行为断言，实际调用新 CLI，不调用 matcher 的测试替身。除原两变体，还加入 deleted、无 overlay 的 last-good 失败、受影响覆盖的定向清除和无关本地编辑。

| 场景 | 实际结果 |
| --- | --- |
| 正文、仅禁用、deleted：两条同名成员均编辑并交换次序 | 三种变体各两次 exit 1；明确归属冲突；均未生成新 snapshot/summary；可信快照和缓存的全部文件字节不变 |
| 原持有者 | A lineage `92e6dd80927e10b7fabeebbbd3cc94e6ae07bf684dea20a1b4a9aa9caa0bea08` 仍保存在原 member-A 记录上；两个新候选没有实际状态，不会悄悄让 B-v2 承接它 |
| 唯一正例 | B 的原文仍唯一存在，A 是唯一剩余旧成员；交换后 A-v2 保留 A lineage，B 启用；A 正文仍 LOCAL-A/开关仍关闭/deleted 仍为 true，分别正确归属于 A |
| 唯一正例再导入 | 三种变体均 exit 0、增量 adapter=0；实际 program、enabled、deleted、lineage 与上一份相同 |
| 无关本地编辑 | Other 的 OTHER-LOCAL 正文和关闭状态在恢复、重复和仅清除 A 覆盖后均保留 |
| 只清除 A 覆盖 | exit 0；两份新规则按各自上游正文转换，无关修改保留；再次重复时未解决标记仍存在，没有洗成“确定归属” |
| 无 overlay，但猜配后的新候选转换失败 | exit 1；拒绝把旧有效 program 作为未知成员的 last-good，无新快照 |
| 唯一 canonical 内容正例（定向 race） | 原文仅格式变化、canonical 唯一的 B 可匹配；A 的状态正确更新，Other 不变 |

本地冲突检查发生在状态继承/转换前；冲突 CLI 没有成功的统计汇总，不能把这些失败调用写成一次“零 adapter 成功导入”。成功正例的逐条实际状态、冲突理由、持有者、前后文件 SHA 和 FullVerificationCalls 见 `cli-identity.json`；完整 bundle、overlay、命令、stdout/stderr/exit、所有快照保留在仓外。

## 已存在的 v2 实验结果

对原审核人的 `same-reordered-edited-content` 和 `same-reordered-edited-switch` 可见歧义快照，使用相同输入各重试两次，均 exit 1，原文件 SHA 不变。不能以“新输入与这份错误结果一致”当作所有者确认。

对原 `same-repeat-after-ambiguity-{content,switch}`，旧版本已经抹去标记并把状态记录在错误成员上；单靠这种 JSON 已无法证明原所有者。**这两份结果不可信，不应继续用作自动继承基线；本补丁不声称能从丢失的历史信息自动识别或修复它们。** 应恢复到审核材料里的 `same-local-content/snapshot.json` 或 `same-local-switch/snapshot.json`（首次猜配前），而非丢弃所有本地修改：

- 正文变体可信 snapshot SHA256：`0bef12e96bf86e66e1b1fdf5ec5f77fd89fc63ebf34f1988a46f8e34bae021df`。
- 仅禁用变体可信 snapshot SHA256：`a0e9d4343c1b689170639ceb23c2cb975fcca9a02ff47eb9d35f963ccc872364`。

本轮已使用这两份原始可信快照通过正常 CLI 恢复，并用 B 的唯一原文锚点完成 A-v2 更新。没有修改或重写原错误结果。若可信快照不再存在，应保留旧结果供人工核对，不猜历史身份或默默视作已解决。

## 实际验证与证据分层

全部受影响命令通过协调方同一系统 `flock --exclusive "$HTTP_IR_VALIDATION_LOCK"` 执行，单组结束自动释放；GOMAXPROCS=1、GOPROXY=off、Go 1.25.0。没有清理公共缓存。实际退出码在 `validation.json`：

- 定向 race：6 个增量状态测试（新增归属测试含正文/开关/deleted 子例）及 1 个 CLI 测试全部 PASS，无 skip。
- 新 CLI 构建、正常 CLI 正确行为脚本均 exit 0；脚本内部预期冲突单独记录 exit 1。
- 普通五源暖导入：沿用之前冻结的 27,516 条原始输入和已验证缓存复制件，使用新二进制 `--verify-full --write-stage` 实际执行，exit 0。
- 本轮独立只读核对：实际读取新完整 Stage 和全部新 snapshot 行，将 source lineage/cache key/artifact/legacy unit/result ID 与旧可信 first 快照逐条比较，并与旧审定全量期望比较完整 Stage bytes；exit 0，未解决行 0。

本轮普通输入实测增量 adapter=0、复用=27,515、既有 Goby 准入重评=1、显式单条全量验证=27,515；候选仍 blocked_by_rejection=true。所有 source→artifact 和 legacy ID 映射不变。完整 Stage SHA 仍为 `88ce5e269547ea37a580cd9b3478fb0bd5fd25e4a84edd41630da178a008bf85`，新 snapshot SHA 恰与旧普通第二次快照相同：`a083bbda2648c518d89bdec76c7f0949a4dbbd5438bb5413ec96e86fe7290e2e`。逐源计数见 `ordinary-audit.json`。

**沿用而非新执行：** 独立全量期望是先前 5c00086 的审定 `ConvertBundle + AddWapp` 生成物，本轮没有重新生成；19,909 条四源/15 场景大矩阵、原首次冷导入和 v1 缓存隔离证据仍为先前结果，不冒充本补丁新测。本轮新测的普通输入是一次实际五源暖导入和逐条全量验证/完整字节核对。五源含 Fingers 8,727、Hub 3,139、EHole 958、Goby 7,085、Wapp 7,607；不含 Nuclei 两目录，未执行 retained/active/browser 通道。

复验正常 CLI 的正确断言：

```sh
flock --exclusive "$HTTP_IR_VALIDATION_LOCK" \
  python3 tools/http_ir_identity_check.py \
  --binary "$HTTP_IR_BINARY" --out "$HTTP_IR_IDENTITY_OUTPUT" \
  --legacy-review-dir "$HTTP_IR_ORIGINAL_REVIEW"
```

输出目录须新建于仓外。完整冻结命令及普通输入的精确参数在仓外日志；原两脚本仅改输出路径的副本与 SHA 清单也保留。未运行完整根/两个独立 module race、PG、浏览器/隔离、外部扫描工具、bench/diff；未做发布、执行或性能收益声明。本轮仅处理 P1 的离线身份与状态关联，仍供原审核人独立复验。
