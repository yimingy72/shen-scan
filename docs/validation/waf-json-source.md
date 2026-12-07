# 工作项 67 R2-B2：完整 JSON 的证据来源修正

日期：2026-12-07。在 `feat/browser-https-waf-ui` 的 `2f0cc6e9aa23a10db07552785d18be31c0138940` 上修复完整 JSON 被记录成 HTML/DOM 的唯一剩余来源问题。状态：**本地集成代码定向验证通过，待原审核人复验**。原分支的修复提交与其“待集成验证”检查点保留，未改写历史；本报告后续只追加实际证据。

原独立报告提交为 `78c203dfc16f4ace2b04fbe7639df6e7c59fc084`；大正文 R2-B1 已获独立批准，原报告、历史失败与反例保持原样。原 JSON/HTML 成对断言只读复制为 [source-contract_test.go.txt](waf-json-source/repro/source-contract_test.go.txt)，SHA-256 为 `e09954aa5c5555bad7a90d18b369218eff19a7e1b3c449c3a3a4c3f5e2097757`。

## 修复边界

共享 `DetectWAF` 在完整非空字节之外，使用现有 `BrowserApplicable` 媒体类型契约决定能否记录 `response-html`：已知 JSON / text/plain 不生成 DOM、DOM SHA 或来源；HTML、XHTML 与已有的未知 MIME 适用语义保留。完整性与媒体类型分开判断。19 B 原始 JSON 继续放在兼容的 `response_html` Base64 字节字段中，`response_sha256`、`response_body_storage=inline`、截断信息、403 / partial / waf-blocked 保持原义。

修正共享正文身份测试和 Control/PG 测试中两条错误的 JSON wantDOM 预期。共享测试显式设置 JSON 媒体类型，并补充 JSON/带参数和大小写的 MIME、text/plain、HTML、XHTML、未知 MIME 的来源检查；原审核成对断言保留原始 HTML 与实际静态 DOM 的独立来源正例。没有改变 API 字段、大小限制、长正文摘要、截图/URL/准入逻辑或前端实现。

修前已持指定共享锁运行原审核成对断言：JSON 反例 FAIL、HTML / static-inert-dom 正例 PASS，Go exit 1。修后首先在集成代码上重跑同一对断言，两者均 PASS；随后同一锁内执行既有 WAF/Agent 压缩与 Control/PG 流程。原始局部输出见 [checks.txt](waf-json-source/checks.txt)，完整原始文件留在忽略目录 `.cache/waf-json-source/`。

## 修复提交、本地集成及账本冲突

| 本地代码节点 | Head | Tree |
| --- | --- | --- |
| 原分支 `feat/browser-https-waf-ui` 的 JSON 修复 | `fe4e36c8fd43c28945264e689f906c4aa3d1b445` | `98c95cfc967d49d1ee879c5c20179c35c74d5f74` |
| `integrate/browser-https-waf-ui-main-67` 的集成合并代码提交 | `44d9b79d8accef3c375e773ec9465d54132b9969` | `f8adb90a1abe4529e0775153d93fe8ee66832fc7` |

合并双亲按实际顺序为 `fe4e36c8fd43c28945264e689f906c4aa3d1b445` 和已核实的 main `ced0ba229f506e7f1100686ef9877d567034fd2c`（PR #32）。后续证据提交只保存本报告和读回材料，最终交付的分支 head/tree 另随收件消息给出；受测代码与以上集成合并树保持相同。

实际共同祖先为 `9338281fc501eb1b3e0d796dcec04da0afcf3c85`，两分支重叠文件仅为 `IMPOSSIBLE.md`。在新本地集成分支执行 `git merge --no-ff --no-commit ced0ba229f506e7f1100686ef9877d567034fd2c`，实际 exit 1，唯一冲突就是账本；没有采用宽泛的 ours/theirs 覆盖。逐字组合为“完整主线文件 + 截图分支相对共同祖先的 12 行追加”，从而保留主线 17 行追加的原有顺序。核对结果：

- 原共同前缀 SHA-256：`eb9e30d7402085b5a11c9c6bf56240a98a1814fbdf84776142c5554aeaf22592`。
- 主线 17 行追加 SHA-256：`a34677bf3795c005510a6fcfbf209b11b19297bbbbd2ba4dec17889446851b8c`。
- 截图 12 行追加 SHA-256：`84ebba50319a872ea0ccac5a931c67d15238bcfe3015b4cd24a040935cce75d5`。
- 合并账本 SHA-256：`b7e0e2c204fef0f2e515c03319691449ad821608b03ddec31200436ca71f5fd5`；主线完整前缀及截图完整尾部均逐字相同。

验证在解决冲突后的最终集成代码上执行；测试前暂存树与后来保存的集成合并 tree 均为 `f8adb90a…32fc7`。同时逐字核对修复提交与集成树中的共享证据、媒体类型契约、对应 Go 测试、Agent 压缩、Control 调度和 helper 文件，全部相同，清单见 [integration.json](waf-json-source/integration.json)。原分支仍停留在修复提交，没有被合并或移动。

## 实际命令与验证结果

本机编译、race、PG、浏览器和 UI 均使用协调方给定的同一共享 `validation.lock`，由 `REVIEW_VALIDATION_LOCK` 表示；不删除锁，不操作其他 worker 或公共缓存。复核准备与实际步骤：

```sh
python3 docs/validation/waf-json-source/repro/prepare.py

# 独立复核可单独执行不变的原审核 JSON / HTML 成对断言。
flock "$REVIEW_VALIDATION_LOCK" env GOMAXPROCS=1 go test -p=1 -race -count=1 -v -overlay .cache/waf-json-source/source-overlay.json ./internal/webevidence -run '^TestReview(JSONBodyIsNotHTMLDOM|HTMLBodyKeepsResponseAndStaticDOM)$'

# 复用既有实际 Agent 压缩及专有回环 PG runner；PG_BIN 与 Go 由环境/PATH 发现。
flock "$REVIEW_VALIDATION_LOCK" env PG_BIN="$PG_BIN" python3 .cache/waf-json-source/run-pg.py after

# helper 目录：仅受影响的非 HTML 与真实惰性 HTML 来源检查。
flock "$REVIEW_VALIDATION_LOCK" env GOMAXPROCS=1 go test -p=1 -race -count=1 -v -run '^TestBrowserWAFNonHTMLKeepsBlockReason$' .
flock "$REVIEW_VALIDATION_LOCK" env GOMAXPROCS=1 go test -p=1 -race -count=1 -v -run '^TestBrowserWAFStaticEvidenceNoChallengeExecution$/chrome$' .

# 根目录：只打开从本轮 PG 读回的 19 B JSON 这一条真实 observation。
flock "$REVIEW_VALIDATION_LOCK" python3 docs/validation/waf-json-source/repro/run-ui.py
```

准备脚本只生成本工作区忽略目录里的 overlay 和单记录 UI adapter：既有 PG 流程先实际执行 Agent 压缩并导出 observation，再经真实 Control 调度/存储及读回 handler；overlay 只增加完整 detail 导出，不修改断言或生产代码。UI 使用该读回 detail 的原始 evidence，应显示一个原始 JSON 正文区块，没有 DOM 区块或 `response-html` / `static-inert-dom` 标记。

本轮实际 after runner 的共享阶段先执行了原审核成对断言，再执行 WAF 局部检查与 Agent 压缩，然后才进入 PG；不以仅编译反例或复制预期代替运行。结果如下：

| 范围 | 实际结果 |
| --- | --- |
| 原审核成对断言，修前 | JSON FAIL / HTML 与静态 DOM PASS；Go exit 1 |
| 集成代码的原成对断言、WAF 分类/来源/边界定向 race | PASS；共享包输出 1.093s |
| 实际 Agent 压缩与已有 compaction 检查，race | PASS；包输出 1.097s，实际导出三条 observation |
| 原长摘要反例、既有小 JSON/空体与九个 PG 边界，race | PASS；Go exit 0，包输出 7.327s；私有 PG fast stop exit 0；无 skip |
| helper 非 HTML，race | PASS / exit 0，包输出 2.003s，不启动渲染器 |
| Chrome 真实静态 WAF，race | PASS / exit 0，包输出 6.601s；HTTP=1、permit=1、external_hits=0、solve_hits=0、4152 B WebP |
| 本轮 PG 单条 JSON detail 的界面检查 | PASS / exit 0，page errors=0，DOM 区块数 0，原始响应区块数 1 |

小 JSON 的实际读回见 [small-json-detail.json](waf-json-source/small-json-detail.json)：`response_html` 解码恰为 19 B `{"error":"blocked"}`，父/子摘要均为 `35a004e02cdeaeaf1c6d9049d95cbbd54019826616129232a5a32377a44ded04`，`response_body_storage=inline`，三个 DOM 字段均缺失，HTTP 403、partial/incomplete、waf-blocked、non-html-content-type 保留。长样本依然为 163872 B、131072 B excerpt、hash_only、父子摘要 `1816…f398c3d`，没有 WAF DOM/预览；本轮读回摘要见 [summary.json](waf-json-source/summary.json)。

界面仅加载该一条实际 PG detail 的原始 evidence。Chrome 已打开该记录，只有“原始 WAF 响应正文”及原 HTTP 报文，不出现 `response-html`、`static-inert-dom` 或 DOM 区块；已直接查看截图，文字与断言相同，见 [ui.json](waf-json-source/ui.json)。单记录 API adapter 的其他汇总数据来自既有固定夹具，没有把 adapter 当作生产 Control、完整扫描或汇总计数验收。fixture 在检查完成后由 runner 主动 SIGTERM 停止，exit -15 为已知清理，不是 UI 失败。

未修改前端代码。本轮复用本工作区已构建的相同 web tree `4f139e44ed2f0c5598518baabb83fc261638cf00`，已核对修复提交与集成代码 web tree 相同；dist 入口与 Results 资源摘要记录在 summary 中。没有重新构建或跑完整 npm 测试集，没有将此前通过算作本轮通过；本轮只对新 PG record 做界面来源验证。

原审核报告、反例和历史失败均保持原样。源码改动仅为共享 HTML 来源条件与测试修正；没有改动 API 字段或正文边界，没有重跑 TLS/401、其他四项、Obscura、全仓 race、性能基准或 PR #32 的离线大回放。本轮所有测试均为已知本机输入，没有公网扫描、认证输入或真实挑战交互。包用时只是测试输出，不构成性能宣称。

验证结束后，Go、私有 PG、Chrome 与 UI fixture 均已退出，本任务的 flock 持有已结束；没有删除共享锁或清理其他 worker / 公共缓存。没有 push 或创建 PR；新的冻结候选交原审核人验收后再由协调方处理 PR。
