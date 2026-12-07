# R2-B1：hash_only WAF 响应身份修复

日期：2026-12-07。范围仅为最终独立复审提交 `25921d9d351f1179430148cd095ef220f5798f3b` 的 R2-B1。基于原开发分支 `feat/browser-https-waf-ui` 的 `2d7f0ca0c9ad4a8acc192dc0f2dfe83fd8246a33`（tree `25c2a984fe5310315b5cee350ed557700e5e019d`）追加，没有修改原审核资料或其他 worker 分支。R1/R3/R4/R5 不在本轮重跑范围，不把上一轮通过移植成本轮验收。

## 修复与证据含义

根因是 `DetectWAF` 无条件对 `Response.Body` 求摘要。Control 收到 `compactProbe` 的 hash_only 主响应时，只有恰好完整、摘要相同的 excerpt 才会恢复字节；长正文留下 nil Body，旧逻辑因此写出 SHA-256(empty) 和并未取得的 `dom_source=response-html`。

本次只在共享 WAF 证据生成处修正正文身份，并给浏览器已确认完整的文档响应补齐实际长度、摘要和完整性元数据：

- `response_sha256` 继承同一已接受父响应中的合法 SHA-256；无可信摘要时留空，不从缺失字节或 fragment 重算。
- 只有 `completeness=full`、长度相同、实际字节的 SHA-256 与父摘要相同，且不是显式 prefix/truncated 数据，才视为已取得完整正文。真正的零字节响应也必须满足这组条件；不会因为 nil Body 或默认长度 0 就推断空体。
- 新增可选 `response_body_storage`，区分 `inline`、`inline_truncated`（完整来源的预览被 64 KiB 限制截断）、`prefix`（仅取得片段）、`hash_only`（只有父摘要）和 `unknown`。应结合该字段与是否有字节理解保留状态，不能将缺失的 `response_truncated` 字段等价于取得完整正文。
- 未取得完整正文时，不生成 DOM 字符串、DOM 摘要或 `dom_source=response-html`。已知片段只保留实际字节的有界预览，并标记 `response_truncated=true`、`response_body_storage=prefix`；其摘要仍属于父响应，不是片段散列。真实空体没有 DOM 声明。
- 现有 Agent 128 KiB excerpt 与 WAF 64 KiB 预览/DOM 上限保持不变；长 hash_only 反例没有新增 WAF 预览，仍只在父 observation 保存原 excerpt。没有补抓、额外请求或改变 Control 调度、覆盖、拦截、准入、截图存储与 URL 规则。

## 原反例修前 / 修后

原复审测试源只读复制到 [hash-only-review_test.go.txt](waf-body-identity/repro/hash-only-review_test.go.txt)，与 `25921d9d` 的原文件逐字节相同，SHA-256 为 `443fd6f2a0ee96ce1b1916c81580a3425d90dceab6699df2d24e7f7879234dc0`。新 runner 通过 Go overlay 注入，不编辑候选或原审核文件。

已知本地 JSON 原文为 `{"error":"blocked","padding":"` + 160 KiB 的 `x` + `"}`，163872 B；同一输入的完整摘要为 `1816d0913f08c3451c2117947de42d355c1630092d868922fdae0e8b4f398c3d`。修前在 `2d7f0ca` 上实际 PG 调度、提交、列表/详情读回后，子摘要为 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`；原反例 Go exit 1，专有 PG stop exit 0。

修后不是手工猜测压缩形状：`TestWAFCompactedParentFixtures` 实际调用 Agent 的 `webProbeObservation`、`fullWebObservation` 与 `compactProbe`，导出三条父 observation 到忽略目录；PG 回归明确加载这些输出，经过真实 `deriveBrowserTasks`、事务提交、详情与列表 handler 再读回。它是已知离线响应的真实压缩与存储链路，不是现场 Agent 扫描。

| 读回场景 | 父 / WAF 摘要 | 父 excerpt / WAF 预览 | WAF 保留状态 / DOM 来源 |
| --- | --- | --- | --- |
| 原长 JSON，经实际 Agent 压缩 | 两者均为 `1816…f398c3d` | 131072 B / 0 B，decoded_bytes=163872 | `hash_only`，DOM 字符串、摘要与来源均缺失 |
| 小 JSON，经实际 Agent 压缩后完整恢复 | 两者均为 `35a004e02cdeaeaf1c6d9049d95cbbd54019826616129232a5a32377a44ded04` | 19 B / 19 B | `inline`，`response-html`，摘要与实际完整字节一致 |
| 真空体，经实际 Agent 压缩 | 两者均为合法空体摘要 `e3b0…b855` | 0 B / 0 B，decoded_bytes=0 | `inline`，没有虚构 DOM |
| 小正文缺字节 / 长正文只有 32 B excerpt | 保留对应父摘要 | 0 B 或 32 B / 0 B | `hash_only`，无 DOM 或预览声明 |
| 缺摘要、非法摘要、默认零长度且无摘要 | WAF 摘要缺失 | 父既有 excerpt 不变，WAF 无预览 | `unknown`，不生成空体摘要或 DOM |
| 显式保存片段 | 保留完整父摘要 `1816…f398c3d` | 131072 B / 65536 B | `prefix` 且 `response_truncated=true`，无完整 DOM 声明 |

以上九个 PG 子场景提交后均为 HTTP 403、`coverage=partial`、`outcome=incomplete`，`browser.stop_reason=waf-blocked`，截图不适用，浏览器子任务为 0。父响应摘要和 decoded_bytes 原样保留；正文 excerpt 没有被删改或提升为完整正文。

逐项读回摘要与预览来源见 [summary.json](waf-body-identity/summary.json)，实际完整局部命令输出与原始日志 SHA-256 见 [checks.txt](waf-body-identity/checks.txt)。公开文本只替换本机路径并清理行尾空白；原始日志、实际 Agent observation 与 PG 读回记录留在忽略目录 `.cache/waf-body-identity/`。第一次在原提交上复现以及随后通过冻结 overlay 再现的失败均保留，没有删除旧失败或改写原审核断言。

## 实际验证与命令

所有编译、race、PG 和浏览器单例均持有协调方指定的同一 `validation.lock`，与指纹离线回放串行。工具通过 PATH 和 `PG_BIN` 发现；以下用环境变量表示本机路径。Go 根模块为 1.25.0，独立 Web helper 为 1.26.0，专有 PG 为 16.2。

```sh
# REVIEW_VALIDATION_LOCK 指向协调方指定的共享 validation.lock。
# PG_BIN 仅为自己的 PostgreSQL bin 目录，不使用生产数据库。
flock "$REVIEW_VALIDATION_LOCK" env PG_BIN="$PG_BIN" python3 docs/validation/waf-body-identity/repro/run-pg.py before
flock "$REVIEW_VALIDATION_LOCK" env PG_BIN="$PG_BIN" python3 docs/validation/waf-body-identity/repro/run-pg.py after
```

`before` 将受影响源和测试冻结为 `2d7f0ca` 再注入原审核反例；有意得到 FAIL。`after` 在同一锁内先实际运行下列共享/Agent 测试并生成父 observation，然后启动新专有随机回环端口 PG，运行原反例与新增边界测试，并在 finally fast stop：

```sh
GOMAXPROCS=1 go test -p=1 -race -count=1 -v ./internal/webevidence ./internal/agent -run '^Test(WAF.*|CompactProbeDoesNotDiscardMatcherInput)$'

# CONTROL_TEST_DATABASE_URL、WAF_PARENT_FIXTURES、WAF_BODY_RESULT_DIR 由 runner 指向其自有 PG 与忽略目录。
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -overlay .cache/waf-body-identity/review-overlay.json ./internal/control -run '^Test(ReviewNonHTMLHashOnlyEvidence|PostgresWAF(NonHTMLDispatchEvidence|CompactedBodyIdentity))$'

# helper 模块目录，每条仍由同一共享 flock 包住。
flock "$REVIEW_VALIDATION_LOCK" env GOMAXPROCS=1 go test -p=1 -race -count=1 -v -run '^TestBrowserWAFNonHTMLKeepsBlockReason$' .
flock "$REVIEW_VALIDATION_LOCK" env GOMAXPROCS=1 go test -p=1 -race -count=1 -v -run '^TestBrowserWAFStaticEvidenceNoChallengeExecution$/chrome$' .
```

| 范围 | 实际结果 |
| --- | --- |
| 原独立长 JSON 反例，修前 PG | FAIL / Go exit 1；PG stop exit 0 |
| 共享 WAF 分类、正文身份、UTF-8/字节上限定向 race | PASS / 包输出 1.093s |
| 实际 Agent 压缩形状与原 compaction 回归，race | PASS / 包输出 1.088s，输出三条实际压缩记录 |
| 原反例 + 既有小 JSON/空体 + 新九个边界，Control/PG race | PASS / Go exit 0 / 包输出 7.549s；PG stop exit 0；无 skip |
| helper 非 HTML WAF 回归，race，不启动引擎 | PASS / exit 0 / 包输出 1.909s |
| Chrome 静态 WAF，race | PASS / exit 0 / 包输出 6.008s；HTTP=1、permit=1、external_hits=0、solve_hits=0、4152 B WebP |

包用时仅为实际测试输出，不是性能基准或加速宣称。未跑全仓 race、指纹离线大套件、TLS/401/HTTPS 升级、其他四项 UI 回归或 Obscura；它们不是本轮摘要修复的新增验证。静态 WAF 单例因共享取证函数的完整响应调用方补齐元数据而运行，沿用已知本机页面，不访问或交互真实挑战。

独立复验优先运行上述 `after` runner：未提供 `WAF_PARENT_FIXTURES` 时，普通 PG 测试只使用相同压缩 wire shape 的固定数据，不能声称跑过真实 Agent 压缩桥接；该 runner 的实际导出/载入步骤才是本轮贯通证据。原审材料与旧失败全部保留，等待原审核人对新冻结 head/tree 独立复验。

本轮全部验证进程与本任务的 flock 持有进程已退出；两个专有 PG 均 fast stop exit 0，Chrome launcher 已关闭。没有删除共享锁，也没有停止、清理或写入其他 worker 的进程、数据库、分支或公共缓存。窗口按锁序留给其他验证者。
