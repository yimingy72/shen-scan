# 截图证据五项退修：本地定向验证完成，待独立复审

日期：2026-12-07。分支：`feat/browser-https-waf-ui`。状态：**五项本地定向回归通过，待独立复审**。修复代码候选为 `6307f639072a7b27135c465ab8e7bad86edf37dd`，tree `c7ca34406a565d3f629007a5396eceabdd67347c`；该提交真实保留“待验证”检查点，后续证据提交不改写其历史状态。没有性能结论，也不声称全仓或生产隔离验收。

基于冻结候选 `4660d29c4f17bef051b49f4a2900e9fcf5b23624`（tree `2faf4d17c5f669bf2b56efa2dd13cc744c899131`）。原始 [独立报告](browser-https-waf-independent-review.md) 与 [审核资料](browser-https-waf-review/) 从报告提交 `e97bd0f3c8b1a29f2eff390ce9725595a951b9cc` 原样保留。本次没有改写其失败或限制。

## 五项修前 / 修后证据

| 问题 | 修改 | 修前实际结果 | 修后实际结果 |
| --- | --- | --- | --- |
| R1 Agent 升级准入 | 实际 `runBrowserTask` 改用既有 `startWebProbeAdmission`；固定 IP、原 assignment 端口计费、逻辑序号、续期及 HTTPS 单调锁保持原约定 | 本地 admission 对 80→443 和 8080 同端口升级均返回 400；基础 HTTP 为 200 | `TestBrowserTaskHTTPSUpgradeAdmission` 两场景 PASS：经实际 Agent task 与回环准入，2 个逻辑请求 / 3 次许可（含续期），所有第三方、端口变化、userinfo、fragment、降级、改写序号及错误 token 均拒绝，拒绝不增加许可；已有续期、重试和取消三场景 PASS。此处 helper 是只调用准入的本地协议夹具，没有打开目标 socket，不冒充真实双端口截图 |
| R2 空体 / JSON WAF | 提前跳过渲染时保留 `browser.waf`、响应状态/摘要和部分覆盖；JS/DOM、截图的不适用原因与阻断原因分开；UI 不把原始响应正文称作已渲染 DOM | 独立 PG 调度复现两个样本均变为 `complete/identified`，丢失 WAF；两条审核断言均失败 | `TestPostgresWAFNonHTMLDispatchEvidence` 两个同样样本 PASS：提交事务后读取列表/详情仍为 `403/partial/incomplete`，WAF、响应摘要保留，渲染为 `empty-response` 或 `non-html-content-type`，浏览器子任务为 0；真实构建 UI 同时显示拦截与跳过原因 |
| R3 主动阶段一致性 | 列表只补回既有 `http_progress.complete/stop_reason`；列表与详情共用状态解释；缺摘要明确未知，未开启单独显示 | 同一完成结果：详情原因空，轻量列表误称“主动指纹未完成” | PG 投影 PASS，只含两个摘要字段，无 raw evidence / 规则数组；原因单测、列表与真实展开详情均显示“主动指纹完成”；部分显示预算原因，未开启不报未完成，缺摘要明确未知，坏历史 evidence 不崩溃 |
| R4 图片实际存储状态 | 展示只认存储元数据 `id + sha256 + bytes` 与可显示阶段；拒绝图像/缺失内容/失效引用清除 worker SHA；WAF 与图片失败原因并列保留 | 真存储拒绝无效 WebP，metadata 没有摘要，但 indexed worker SHA 仍在，详情错误宣称“已截留” | 真存储拒绝测试 PASS；PG 的真实图 / 无效图 / 摘要-only / 缺图 / 旧 URL 五场景 PASS，列表详情一致，真图 API 200 且 digest 相同，其余 API 404；既有 missing-reference、父围栏与 PNG/WebP 鉴权 PASS。真实 React 组件与构建 UI 对缺制品状态不提供图片入口，WAF 原因和图片失败原因同时可见，未请求无效图片 endpoint |
| R5 实际截图页 URL | 在截图命令前后核对实际文档 href；独立 `BrowserResult.final_url` 经固定范围与 HTTPS 锁校验、共享敏感键脱敏，再写入 `screenshot.url`；弹窗分列入口和截图页；旧结果明确未记录；复用图片校验实际来源的冻结范围 | screenshot-only 本地 302→WAF 得到真实 WebP，hook 读到 `/captured#actual-fragment`；协议没有 `final_url`，审核按预期失败 | 真实 helper screenshot-only WAF 单例 PASS：2 次实际 HTTP，JS matches 为空，协议 URL 与截图 hook 的真实 href 一致。4544 B WebP 进入 PG，重新读取图片 API 并校验 digest 后，将读回 observation 交给构建 UI；弹窗分列 `/start` 和 `/captured#actual-fragment`。脱敏、第三方、其他端口、userinfo、降级负例及旧 URL 兼容均 PASS |

本轮修前重新运行的输出见 [before.txt](browser-evidence-fixes/before.txt)，修后实际输出见 [after.txt](browser-evidence-fixes/after.txt)，UI 文本与请求记录见 [ui.json](browser-evidence-fixes/ui.json)，贯通摘要见 [summary.json](browser-evidence-fixes/summary.json)。R1、R2 和 R5 的修前 FAIL 是冻结候选反例。完整本地输出、构建产物、UI 截图和新 WebP 留在忽略目录 `.cache/browser-evidence-fixes/`；没有用 mock 图片冒充现场 WAF 图片。

截图 helper、PG 可读图片和 UI 使用同一 SHA-256：`6e3b7fc3e127fa2c385b036f7ae5077d3cd765f5f7c4e86fc5d9236ef7cd7ed1`，1280×720，4544 B。hook / 协议 / 持久化 / 弹窗一致的文档是本机 `http://127.0.0.1:46461/captured#actual-fragment`，入口为同端口 `/start`。已直接查看 WebP，内容为已知本地 “Actual captured document” 蓝色页面。

## 实际验证结果

| 命令范围 | 实际结果 |
| --- | --- |
| Web helper screenshot-only WAF 文档单例，race | PASS，包输出 6.801s；实际图片重新读盘、解码、尺寸、摘要和背景像素断言通过 |
| 共享 webevidence 定向 race | PASS，包输出 1.104s |
| 实际 Agent 任务准入 / 续期 / 取消定向 race | PASS，包输出 2.609s |
| Control 定向 race，专有 PG 16.2 | PASS，包输出 17.342s；没有 PG skip，含原有六场景合并预算围栏、来源复用、unsupported/cross-origin、PNG/WebP 图片鉴权与旧父 attempt |
| 自签名 TLS 1.3，独立 Chrome launcher | PASS，包输出 7.581s，HTTP=1 / permit=1 / WebP=5172 B |
| 过期证书 TLS 1.2，独立 Chrome launcher | PASS，包输出 5.985s，HTTP=1 / permit=1 / WebP=5172 B |
| 未认证 401，独立 Chrome launcher | PASS，包输出 5.560s，HTTP=1 / permit=1 / WebP=5172 B |
| `npm run build` | PASS，TypeScript 与构建成功；已有 bundle 大于 500 kB 提示保留 |
| `npm test` | PASS，31 通过 / 0 失败 / 0 skip，包含真实 React 组件的 14 项图片/地址/缺制品子检查 |
| 构建 UI + 本地 API fixture / Chrome harness | PASS，page errors=0；完成/部分/未开启/未知/历史、WAF 双原因、缺图与实际 URL 断言通过 |

以上是正确性测试输出中的包用时，不是性能基线或加速宣称。TLS/401 三项均在各自独立 Go 调用中创建新的本地 Chrome launcher，检查完整结果、选定 DOM 指纹命中及 `js_dom=complete`，并实际写盘、读回、解码和检查 WebP；没有把单独图片当作 DOM 完整通过，也没有声称所有 JS 规则或其他渲染引擎通过。Chrome 为本机 PATH 上的 `158.0.8127.107`，Node 为 `22.23.5`。

## 串行验证命令与独立复核入口

所有目标仅为本机 fixture。必须由执行者设置自己的回环 `CONTROL_TEST_DATABASE_URL`，禁止借用生产 DSN。Go、Node 22 与 Chrome 从 PATH 或标准环境变量发现；根模块 Go 1.25，Web helper 模块 Go 1.26。每次只运行一个验证进程。

```sh
# 独立重建修前 overlay；不会修改候选或原审核文件。
python3 docs/validation/browser-evidence-fixes/repro/frozen-overlays.py
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -overlay .cache/browser-evidence-fixes/frozen/agent-overlay.json ./internal/agent -run '^TestReviewBrowserAdmissionHTTPUpgrade$'
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -overlay .cache/browser-evidence-fixes/frozen/control-overlay.json ./internal/control -run '^TestReview(WAFNonHTMLDispatch|RejectedWAFImageEvidence)$'
# 上述是有意复现修前 FAIL，不应与修后命令混为一组绿灯。

# R5：先取得真实 helper 文档/图片，再提供给 Control 和 UI。
export REVIEW_CAPTURE_DIR="$PWD/.cache/browser-evidence-fixes/after"
export BROWSER_DOCUMENT_EVIDENCE_DIR="$REVIEW_CAPTURE_DIR"
cd cmd/web-probe-worker
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -run '^TestScreenshotDocumentIdentity$/redirect-waf$' .
cd ../..

# 根模块：实际 Agent 准入、PG 写入读取、图片 API、既有父 attempt/预算/复用围栏。
GOMAXPROCS=1 go test -p=1 -race -count=1 -v ./internal/webevidence ./internal/agent ./internal/control -run '^Test(BrowserTaskHTTPSUpgradeAdmission|BrowserRenewedPermitsKeepLogicalRequestCount|BrowserHTTPSUpgradeDispatchAndMergeScope|BrowserFixedHTTPSUpgradePolicy|DocumentURLPrivacy|RejectedWAFImageEvidence|RunExportEncoding|Postgres(WAFNonHTMLDispatchEvidence|HTTPStageSummaryProjection|ScreenshotDocumentAndArtifactEvidence|ScreenshotArtifactServing|BrowserPhaseMergeBudgetAndFence|BrowserUnsupportedRulesAndCrossOriginNotApplicable|RenderReuseSourceFences)|WAF.*|Render.*)$'

# 上一条实际在 webevidence、Agent 均 PASS 后收到 SIGTERM（exec 会话 143），
# 没有产生 Control 结果；保留原日志，单独执行剩余包如下并实际通过。
GOMAXPROCS=1 go test -p=1 -race -count=1 -v ./internal/control -run '^Test(BrowserHTTPSUpgradeDispatchAndMergeScope|RejectedWAFImageEvidence|RunExportEncoding|Postgres(WAFNonHTMLDispatchEvidence|HTTPStageSummaryProjection|ScreenshotDocumentAndArtifactEvidence|ScreenshotArtifactServing|BrowserPhaseMergeBudgetAndFence|BrowserUnsupportedRulesAndCrossOriginNotApplicable|RenderReuseSourceFences))$'

# 各次启动独立 launcher，不把失败后回收 runtime 的后续子用例当独立证明。
cd cmd/web-probe-worker
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -run '^TestBrowserTLSCertificatesAndUpgradeScreenshots$/chrome$/self-signed-tls13$' .
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -run '^TestBrowserTLSCertificatesAndUpgradeScreenshots$/chrome$/expired-tls12$' .
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -run '^TestBrowserTLSCertificatesAndUpgradeScreenshots$/chrome$/unauthenticated-401$' .
cd ../..

cd web
npm run build
npm test
cd ..
# 两个终端：fixture 与 harness；仅访问已知回环地址。
node docs/validation/browser-evidence-fixes/repro/ui-fixture.mjs
node docs/validation/browser-evidence-fixes/repro/ui-review.mjs
```

独立复核入口为上述永久 Go/前端测试及 [本地 UI harness](browser-evidence-fixes/repro/ui-review.mjs)。UI fixture 本轮实际读取了真实 helper→PG 合并/读取的 `persisted-document.json` 和对应 WebP；其他行是已知状态夹具，不能冒充真实站点扫描。原审核入口仍可用 frozen overlay 对原候选复现，不应把调用旧 admission 工厂的审核 probe 当作新任务入口的修后回归；原轻量 fixture 没有新增的两个摘要字段时，正确结果应为未知，而非完成或未完成。独立复审应同时使用真实 PG 投影测试和新 UI fixture。

## 检查点与限制

- `git diff --check` 已通过；原审核资料保持原样；未修改 AGENTS、bench、生产配置、其他工作区或公共缓存。
- 本轮按协调方恢复指令串行运行上述验证。当前所有验证进程已退出，本任务 UI fixture 已停止，专有回环 PG 已 fast stop；重验证窗口已释放。没有停止或清理其他工作区、公共缓存或公共服务。
- 首轮前端测试发生图片 fixture 等待超时：17 项中 16 通过、1 失败、0 skip；当时旧 fixture 仅有 worker digest，不满足新增 durable metadata 条件。补齐存储元数据并增加实际状态/地址断言后，重新执行 `npm test` 为 31/31 通过；不是删除失败断言或放宽超时。原始失败与后续结果分开保留，不能以宿主压力解释其原因。
- 中途一次未冻结全部生产源码的 Control 命令读到了编辑后代码，另有两个 overlay/编辑并发导致的构建失败；这些诊断保留，不计入修前或修后验收。有效的修前 Control 重跑使用逐文件冻结 overlay，两个 WAF 样本均失败。
- 修后根聚合命令的 exec 会话返回 143，未生成 shell 的退出记录，信号来源/原因未知；已有两包 PASS 输出保留，剩余 Control 已单独 PASS。不把该聚合命令写成 exit 0。编辑期与首轮前端的失败诊断另见 [failures.txt](browser-evidence-fixes/failures.txt)。
- 内置 Orca 浏览器返回 `browser_unavailable`。后续 UI 验证拟沿用仓库既有 Chrome/Playwright 本地路径；没有因此更换产品渲染引擎。
- 本轮没有任何性能提升宣称，没有运行 benchmark、全仓 race、独立 fingerprint helper 的大型套件、生产 root/UID/firewall/deny-proxy 集成或真实默认 80→443 双端口网络截图。Obscura、SAN mismatch、TLS 1.0/1.1 与普通 screenshot-only redirect-success 子例未在本窗口运行，不移植旧报告的通过。仅有图片不能证明 JS/DOM 或完整 TLS/401 用例成功。
- 没有公网扫描、真实挑战交互、认证输入、云操作、push 或 PR；最终修后结果需交独立复审后，由协调方处理 PR。
