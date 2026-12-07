# HTTPS 截图与拦截原因：独立审核

日期：2026-12-07。阶段结论：**REQUEST_CHANGES**。

冻结候选：`4660d29c4f17bef051b49f4a2900e9fcf5b23624`；tree：`2faf4d17c5f669bf2b56efa2dd13cc744c899131`；父提交：`9338281fc501eb1b3e0d796dcec04da0afcf3c85`。独立工作区开始和取证结束时均核对上述 commit/tree。未修改候选代码；本提交仅增加本报告、审核复现源及证据。开发方记录为 [browser-https-waf-ui.md](browser-https-waf-ui.md)，以下不把该记录中的通过当作独立通过。

## 用户看到的结果

列表与展开详情已经独立用冻结前端构建、回环 API fixture 和真实 Chrome/Playwright 操作核实：同一条成功结果，列表称“主动指纹未完成”，展开后称“主动指纹完成”。无效截图被控制面拒绝后，列表正确说“未保存”，详情却改成“已截留拦截页截图”。这些不是文字偏好，而是列表投影与详细证据、worker 摘要与持久化元数据之间的语义不一致。

后端另有两个主要阻塞：实际 Agent 的浏览器准入仍拒绝新增 HTTPS 升级；明确 WAF 挑战的非 HTML/空响应，在 Control 提前跳过浏览器时丢失 WAF 标记并提升为完整站点结果。最终截图文档的地址也没有稳定写入结果协议。

## 阻塞项

### R1 · P1：真正的 Agent 回环准入拒绝 HTTPS 升级

- **影响**：helper 和 Control 接受 HTTP→HTTPS 后，实际任务仍在网络请求前收到 `local admission returned 400 Bad Request`，无法取得升级后的截图。helper 用无条件成功的 mock admission 得到的升级截图不能证明 Agent 链路可用。
- **位置**：`internal/agent/web_browser.go:176` 调用 `startWebAdmissionLimited(..., false, ...)`；`internal/agent/http_budget.go:336` 要求相同 authority 和 scheme。新增的 `cmd/web-probe-worker/browser_transport.go:35` 则允许升级。已有支持升级和单调锁的 `startWebProbeAdmission` 并没有被浏览器任务调用。
- **独立局部证据**：[admission-review_test.go.txt](browser-https-waf-review/repro/admission-review_test.go.txt) 使用与 `runBrowserTask` 相同的工厂和参数，仅访问本机 admission，不打开目标 socket。HTTP 基础 URL 得到 200；默认 80→443 和 8080→8080 的 HTTPS 均得到 `400 outside entry`，见 [agent-admission.txt](browser-https-waf-review/agent-admission.txt)。
- **预期**：在真实 Agent 准入路径放行明确允许的固定主机/固定 IP 升级，仍拒绝第三方主机、其他端口、用户信息与升级后的 HTTP 降级；逻辑序号、按实际 IP 的许可计费及续期语义不变。补的回归应经过 Agent 回环准入，而非只测返回成功的许可 fixture。

### R2 · P1：Control 提前跳过非 HTML/空 WAF 响应，丢失拦截原因并误报完整覆盖

- **影响**：即使响应有 `CF-Mitigated: challenge`，用户也只能看到“非 HTML 响应，跳过渲染”或“未返回有效 HTML”，存储结果甚至变为 `coverage=complete, outcome=identified`；未覆盖真实站点的事实被掩盖。
- **位置**：`internal/control/web_browser.go:181` 在 WAF 证据写入前执行 `RenderSkipReason` 并 `continue`；`internal/webevidence/render.go:40` 先判断空/非 HTML，再到 WAF 分支；`internal/control/web_browser.go:569` 的 `markBrowserNotApplicable` 可提升完整覆盖。helper 的 `TestBrowserWAFNonHTMLKeepsBlockReason` 没有经过这个调度入口。
- **独立局部证据**：隔离 PostgreSQL 上运行 [control-review_test.go.txt](browser-https-waf-review/repro/control-review_test.go.txt) 的 `TestReviewWAFNonHTMLDispatch/json` 和 `/empty`。同一响应先由 `DetectWAF` 确认为 block，再经真实 `deriveBrowserTasks`，读回分别为 `not_applicable/non-html-content-type` 和 `not_applicable/empty-response`，两者均 `complete/identified`，且没有 `browser.waf`。完整输出在 [control.txt](browser-https-waf-review/control.txt)。
- **预期**：无需为非 HTML 启动浏览器，但必须持久保留已识别的 WAF 原因、HTTP 状态和响应证据，保持受阻/部分覆盖；“不适用渲染”不能等价于“已完整识别站点”。覆盖调度跳过路径、JSON 和空体，不仅验证 helper。

### R3 · P2：正常完成的主动指纹在 HTTP 列表被统一误报未完成

- **影响**：默认开启主动指纹的正常成功结果也出现警告；同一行展开后又显示“主动指纹完成”，用户无法判断哪一个可信。
- **位置**：`web/src/webCollectionReasons.ts:55` 将没有 `evidence.fingerprint.active` 视为未返回执行记录；`internal/control/results.go:160` 的 HTTP 列表投影明确删除 `evidence`，而 `web/src/Results.tsx:63` 直接将该轻量行传给新原因函数。
- **独立局部证据**：对完整成功 observation 和仅去掉列表 API 不返回的字段的同一 observation 分别调用原因函数，前者 `[]`，后者为 `主动指纹未完成：尚未返回主动规则执行记录`，见 [reasons-review.json](browser-https-waf-review/reasons-review.json)。真实构建前端的 [列表截图](browser-https-waf-review/ui-list.png)、[展开截图](browser-https-waf-review/ui-expanded.png) 与 [提取文本](browser-https-waf-review/ui-review.json) 重现相同矛盾；API fixture 保持实际轻量投影规则。
- **预期**：缺少未加载的详细 evidence 不能证明执行未完成。列表使用可靠的轻量阶段摘要，或只说明详情尚未加载；完整/部分/未执行与展开详情保持一致，不为此传输全部原始报文。

### R4 · P2：被拒绝、未持久化的 WAF 截图仍被称为“已截留”

- **影响**：详情承诺有拦截页图片，实际没有可加载图片；列表与详情还会对“是否保存”给出相反结论。
- **位置**：`web/src/webCollectionReasons.ts:42` 回退到 `evidence.browser.screenshot.sha256` 判断 captured。`internal/control/web_screenshot.go:95` 拒绝无效图片时清除 PNG 并返回无 digest 的元数据，但 worker 提供的 `SHA256` 留在 `b.Screenshot` 中，随后由 `internal/control/web_browser.go:465` 序列化进 evidence。
- **独立局部证据**：`TestReviewRejectedWAFImageEvidence` 调用真实存储校验，得到 `metadata.sha256` 为空、`invalid-screenshot`、PNG 已移除，而 indexed screenshot 保留原 SHA，见 [control.txt](browser-https-waf-review/control.txt)。把同一形状送入原因函数得到“已截留拦截页截图”；真实前端详情也如此，见 [无图片详情截图](browser-https-waf-review/ui-waf-invalid.png) 和 [ui-review.json](browser-https-waf-review/ui-review.json)。列表没有 evidence，因此反而正确显示“未保存”。
- **预期**：以持久化、可读取的截图元数据判断是否有图片，不能以未经存储确认的 worker digest 证明已保存；WAF 原因与图片失败原因可同时保留。增加无效图片及缺失 reference 的回归。

### R5 · P2：最终截图文档 URL 丢失，图片仍冠以原入口地址

- **影响**：截图可以是升级后、重定向后、SPA 或 WAF 页面，但用户打开图片只看到原入口 URL/标题，不能可靠知道截到了哪一页。没有 JS 匹配的 screenshot-only 任务尤其无法借指纹证据找回最终地址；fragment 不能从真实 HTTP attempts 恢复。
- **位置**：`cmd/web-probe-worker/browser_protocol.go:310` 只在正向 JS 匹配 evidence 中写 `observed.FinalURL`；`internal/webevidence/protocol.go:199` 的 `BrowserResult` 及 `BrowserScreenshot` 没有最终文档地址；存储元数据不填最终地址。`web/src/HTTPScreenshot.tsx:60` 图片弹窗使用 `asset.url || asset.target`。
- **独立局部证据**：[document-review_test.go.txt](browser-https-waf-review/repro/document-review_test.go.txt) 的 screenshot-only 本地 302→403/WAF 用例，在截图 hook 直接读取真实 `location.href` 为 `/captured#actual-fragment`，WebP 落盘、重读、hash 和尺寸/背景像素校验通过；`BrowserResult` 不含最终 URL，attempt 也只有 `/captured`。见 [真实 helper 结果](browser-https-waf-review/redirect-waf.json)、[保存的 WebP](browser-https-waf-review/redirect-waf.webp)、[局部日志](browser-https-waf-review/document-identity.txt)。前端弹窗在 fixture 中仍显示原 `/start`，见 [地址截图](browser-https-waf-review/ui-screenshot-address.png)。同次普通成功页子用例发生超时，未计为通过。
- **预期**：把截图时验证过的最终文档 URL（含 fragment）作为独立、受范围约束的截图证据写入、合并并读取；UI 分别呈现入口和实际截取页面，不能依赖是否有正向技术匹配。WAF/未认证页也应能准确归属。

## 独立验证范围

| 场景/链路 | 本轮独立结论 |
| --- | --- |
| 成功结果、HTTP 与 JS/DOM 分开显示 | 本地真实前端 fixture 的列表、展开详情与弹窗已操作；R3 为稳定反例。fixture 不冒充真实 TLS 端到端结果。 |
| 自签名、过期证书、401 未认证页面 | 自签名用例虽超时，返回的真实页面 WebP 已独立恢复、校验摘要并查看，页面内容正确；JS/DOM 仍失败，完整用例未通过。过期证书/401 在已回收 runtime 缺生产 launcher 时失败，没有独立渲染成功证明。 |
| HTML WAF 静态取证 | 候选原有 Chrome WAF 定向测试独立通过：真实 HTTP=1、许可=1、外部命中=0、验证端点命中=0、WebP=4152 B；测试检查原始响应、惰性 DOM、脚本执行标记及图片重读/解码。 |
| WAF JSON/空响应 | helper 非 HTML WAF 测试通过，但 Control 的真实 PG 调度分支失败（R2），不是端到端通过。 |
| WAF 无图/失败图 | 真实存储拒绝 + 原因函数 + 构建后的详情复现 R4；没有把非空摘要当作图片落库证明。 |
| 未执行、内存暂缓、失败、超时、无响应 | 原有 4 个原因单测通过；前端 fixture 确认 pending-memory、failed-timeout 的可见原因。无响应理由由原因函数定向测试核实，未声称真实目标超时端到端测试通过。 |
| 旧记录缺字段 | 离线读取仓库已保存的 `web-enrichment/http/smoke-http-results.json` 中 observation，原因解析不抛错且不捏造浏览器阶段；真实 UI 的缺字段/坏历史 evidence fixture 显示截图 `—`，无 JS 完成声明，浏览器错误数为 0。 |
| 固定 IP、Host、端口、HTTPS 锁 | helper 升级/锁测试、共享 URL 策略测试、Control network scope 测试独立通过，覆盖第三方、变化 IP/Host/端口、降级、userinfo、无效端口。实际 Agent 升级入口独立失败（R1）。 |
| 状态机与落库读取 | 隔离 PostgreSQL：`TestPostgresBrowserPhaseMergeBudgetAndFence` 六场景（含 WAF）、`TestPostgresBrowserUnsupportedRulesAndCrossOriginNotApplicable`、`TestPostgresRenderReuseSourceFences`、`TestPostgresScreenshotArtifactServing` PNG/WebP 均独立通过，未 skip。后者含图片未授权 401、授权 200、过期父 attempt 404。 |

静态审核确认：实际 Go dial 使用固定 `ConnectIP`，Host/SNI 来自冻结 assignment；Fetch 在复制请求头前检查 URL/方法，阻止跨站、其他端口和用户信息；初始 Go 重定向只构造 GET，不复制页面认证头。确认 WAF 后，script/iframe/frame/object/embed 置惰性，事件处理器、srcdoc 和 Refresh 被去除，后续 document/script/XHR/fetch 在 Fetch gate 终止。静态声明携带 `source=static-declaration`，真实请求计数取 attempts，不以 HTML 引用数代替。证据预览有大小约束，WAF 不能进入成功静态截图复用。这是代码链路核对及所列局部测试的结论，不是生产隔离或全局无逃逸证明。

## 环境、失败记录与未证明事项

- Go 根模块使用 1.25.0，独立 Web helper 使用 1.26.0，定向 Go 命令均 `GOMAXPROCS=1 -p=1 -race -count=1`。前端最终用 Node 22.23.5 安装依赖、构建；最初 PATH 下 Node 12 导致可选 TypeScript native 包缺失，已换正确运行时解决，未修改 lockfile。
- `npm run build` 独立通过（保留已有大 bundle 提示）；`web/tests/web-collection-reasons.test.mjs` 独立 4/4 通过。本轮未执行完整 `npm test`，开发记录的 24/24 不移植为本轮结论。
- Orca 内置浏览器返回 `browser_unavailable`，因此沿用仓库已有 Chrome/Playwright 路径。最终 UI harness 完成，page error 为 0；第一次 harness 使用了不匹配的 Drawer CSS selector，属于取证脚本失败，修正脚本后复验，未改产品代码。
- 本机专有 PG 16.2 使用新 data 目录、随机回环端口及独立测试 schema；测试后已停止，没有读取或修改生产数据库/配置。PG 包整体 exit 1 来自 R2 的两个审核断言；不能把整个命令写成通过，以上既有用例是逐项通过。
- 初轮 helper 包整体失败：Chrome 第一条 TLS 用例超时，之后依赖已回收 runtime 的其他 TLS 子用例出现生产 launcher 缺失；重定向测试的跨站分支记录 outside=0，但第二分支超时，不能声称整组通过。Chrome WAF 三项及升级锁项单独通过；Obscura 在未设置 launcher 时实际 skip。所有这些失败保留，没有放宽产品超时、隔离、地址守卫或更换引擎。
- 缩小至 Chrome 的 self-signed-tls13 / expired-tls12 / unauthenticated-401 后，仍为 FAIL：首条在 10.88s 超时（保留了 1280×720 WebP 字节，但 JS/DOM 失败、不能通过用例），其余两条在缺 launcher 时失败。见 [tls-focused.txt](browser-https-waf-review/tls-focused.txt)；首轮日志见 [browser-first-pass.txt](browser-https-waf-review/browser-first-pass.txt)。附近主机观测 CPU PSI avg10=97.31%、memory PSI some avg10=14.03%，但这**不能单独证明超时根因是环境**。TLS/401 的完整成功验证仍未证实，需要在集成窗口排除环境影响或修复真正问题；开发报告中的通过尚未独立复现。
- 从该失败用例返回的数值字节数组恢复了 [selfsigned-partial.webp](browser-https-waf-review/selfsigned-partial.webp)：5172 B，SHA-256 `e2b3d3516480dead9b83ab1c63e01faa6e2fb035bcc0bf8bd24841bb1afd9160` 与返回 metadata 一致。独立打开可见 1280×720 的本地 “Unauthenticated TLS evidence / ready” 页面，不是证书错误页。这里仅证明自签名页面截图内容已取得，不能把失败的 JS/DOM、完整覆盖或后续过期证书/401 一并升级为通过。
- screenshot-only 复现中普通页超时，WAF 页成功取图后按“最终 URL 丢失”断言失败；不能把整个审核测试或普通页计为成功。
- 本地可见 Obscura 二进制只报告 `0.2.8`，不能据此证明开发报告的生产 pin/补丁与 root/UID/firewall launcher。默认 80→443 的真实双端口网络截图、生产 deny proxy/OS 出站隔离、全量独立 module race 与性能基线均未跑。没有生产目标访问、验证码交互、求解、点击验证或云资源操作。
- 没有性能提升宣称；大型套件、正式 benchmark、生产隔离集成继续留给集成窗口。上述五项应由原开发者修订，再在同类局部 fixture 和 Agent/Control 真实链路回归后重新审核。

## 局部复现命令

从仓库根目录运行，Go/Node/Chrome 通过 PATH 或 `CHROME_BIN` 发现。Go overlay 只映射审核测试，不写候选源文件；失败断言在当前候选上是预期的审核证据。

```sh
python3 docs/validation/browser-https-waf-review/repro/make-overlays.py
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -overlay .cache/browser-review/agent-overlay.json ./internal/agent -run '^TestReviewBrowserAdmissionHTTPUpgrade$'

# CONTROL_TEST_DATABASE_URL 必须指向自己的专有回环测试 PG，禁止使用生产 DSN。
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -overlay .cache/browser-review/control-overlay.json ./internal/control -run '^TestReview(WAFNonHTMLDispatch|RejectedWAFImageEvidence)$'
node docs/validation/browser-https-waf-review/repro/reasons-review.mjs

GOMAXPROCS=1 go test -p=1 -race -count=1 -v ./internal/webevidence -run '^Test(BrowserFixedHTTPSUpgradePolicy|WAF.*|Render.*)$'
GOMAXPROCS=1 go test -p=1 -race -count=1 -v ./internal/control -run '^Test(BrowserHTTPSUpgradeDispatchAndMergeScope|PostgresBrowserPhaseMergeBudgetAndFence|PostgresBrowserUnsupportedRulesAndCrossOriginNotApplicable|PostgresRenderReuseSourceFences|PostgresScreenshotArtifactServing)$'

export REVIEW_CAPTURE_DIR="$PWD/.cache/browser-review"
cd cmd/web-probe-worker
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -overlay ../../.cache/browser-review/browser-overlay.json -run '^TestReviewScreenshotDocumentIdentity$' .
```

UI 复现先在 `web` 下 `npm ci`、`npm run build`；回到仓库根目录，在一个终端运行 `node docs/validation/browser-https-waf-review/repro/ui-fixture.mjs`，另一个运行 `node docs/validation/browser-https-waf-review/repro/ui-review.mjs`。该 fixture 只提供已知本地数据，截图 API 使用仓库现有静态示例图片来检验显示状态，不代表它现场扫描了 TLS/WAF 站点；真实 helper WebP 另行保存。输出全部在忽略的 `.cache/browser-review`，结束后停止自己启动的 fixture 服务。
