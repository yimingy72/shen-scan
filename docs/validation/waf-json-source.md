# 工作项 67 R2-B2：完整 JSON 的证据来源修正

日期：2026-12-07。此检查点在 `feat/browser-https-waf-ui` 的 `2f0cc6e9aa23a10db07552785d18be31c0138940` 上修复完整 JSON 被记录成 HTML/DOM 的唯一剩余来源问题。当前状态：**原分支修复已准备，修后验证待本地集成指定 main 后执行**。

原独立报告提交为 `78c203dfc16f4ace2b04fbe7639df6e7c59fc084`；大正文 R2-B1 已获独立批准，原报告、历史失败与反例保持原样。原 JSON/HTML 成对断言只读复制为 [source-contract_test.go.txt](waf-json-source/repro/source-contract_test.go.txt)，SHA-256 为 `e09954aa5c5555bad7a90d18b369218eff19a7e1b3c449c3a3a4c3f5e2097757`。

## 修复边界

共享 `DetectWAF` 在完整非空字节之外，使用现有 `BrowserApplicable` 媒体类型契约决定能否记录 `response-html`：已知 JSON / text/plain 不生成 DOM、DOM SHA 或来源；HTML、XHTML 与已有的未知 MIME 适用语义保留。完整性与媒体类型分开判断。19 B 原始 JSON 继续放在兼容的 `response_html` Base64 字节字段中，`response_sha256`、`response_body_storage=inline`、截断信息、403 / partial / waf-blocked 保持原义。

修正共享正文身份测试和 Control/PG 测试中两条错误的 JSON wantDOM 预期。共享测试显式设置 JSON 媒体类型，并补充 JSON/带参数和大小写的 MIME、text/plain、HTML、XHTML、未知 MIME 的来源检查；原审核成对断言保留原始 HTML 与实际静态 DOM 的独立来源正例。没有改变 API 字段、大小限制、长正文摘要、截图/URL/准入逻辑或前端实现。

修前已持指定共享锁运行原审核成对断言：JSON 反例 FAIL、HTML / static-inert-dom 正例 PASS，Go exit 1。原始输出在忽略目录 `.cache/waf-json-source/before/`；修后应在最终集成代码上首先重跑同一对断言。

## 本地集成与待执行验证

协调方补充的已核实 main 为 `ced0ba229f506e7f1100686ef9877d567034fd2c`（PR #32）。已只读核对共同祖先 `9338281fc501eb1b3e0d796dcec04da0afcf3c85`，与截图分支的重叠文件仅有 `IMPOSSIBLE.md`。按指示先保留原分支修复提交，再创建 `integrate/browser-https-waf-ui-main-67`，合入该固定 main；账本保留主线已有顺序，将截图分支追加内容逐字放在其后，不删除旧记录。

本机编译、race、PG、浏览器和 UI 均使用协调方给定的同一共享 `validation.lock`，由 `REVIEW_VALIDATION_LOCK` 表示；不删除锁，不操作其他 worker 或公共缓存。复核准备与实际步骤：

```sh
python3 docs/validation/waf-json-source/repro/prepare.py

# 先核对不变的原审核 JSON / HTML 成对断言。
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

修后验证、集成账本字节核对、修复与集成 head/tree 及合并双亲将由集成提交补充。尚未执行的项目不算通过；没有全仓或性能结论，未 push 或创建 PR，最终交原审核人复验。
