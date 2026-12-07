# 截图证据五项退修：待验证候选

日期：2026-12-07。分支：`feat/browser-https-waf-ui`。状态：**代码与回归已保存，修后验证排队，尚未验收**。本文件会在获准的串行窗口执行后追加实际结果；排队用例不算通过，没有性能结论。

基于冻结候选 `4660d29c4f17bef051b49f4a2900e9fcf5b23624`（tree `2faf4d17c5f669bf2b56efa2dd13cc744c899131`）。原始 [独立报告](browser-https-waf-independent-review.md) 与 [审核资料](browser-https-waf-review/) 从报告提交 `e97bd0f3c8b1a29f2eff390ce9725595a951b9cc` 原样保留。本次没有改写其失败或限制。

## 五项修改与待验证入口

| 问题 | 修改 | 修前实际结果 | 修后回归（待运行） |
| --- | --- | --- | --- |
| R1 Agent 升级准入 | 实际 `runBrowserTask` 改用既有 `startWebProbeAdmission`；固定 IP、原 assignment 端口计费、逻辑序号、续期及 HTTPS 单调锁保持原约定 | 本地 admission 对 80→443 和 8080 同端口升级均返回 400；基础 HTTP 为 200 | `TestBrowserTaskHTTPSUpgradeAdmission` 经实际 Agent task 与回环准入，检查 2 个逻辑请求 / 3 次续期许可，并拒绝第三方、端口变化、userinfo、fragment、降级、改写序号及错误 token；已有许可取消回归 |
| R2 空体 / JSON WAF | 提前跳过渲染时保留 `browser.waf`、响应状态/摘要和部分覆盖；JS/DOM、截图的不适用原因与阻断原因分开；UI 不把原始响应正文称作已渲染 DOM | 独立 PG 调度复现两个样本均变为 `complete/identified`，丢失 WAF；两条审核断言均失败 | `TestPostgresWAFNonHTMLDispatchEvidence` 对同样两个样本提交事务后读取列表/详情，检查状态 403、WAF、正文摘要、部分覆盖及没有浏览器子任务 |
| R3 主动阶段一致性 | 列表只补回既有 `http_progress.complete/stop_reason`；列表与详情共用状态解释；缺摘要明确未知，未开启单独显示 | 同一完成结果：详情原因空，轻量列表误称“主动指纹未完成” | `TestPostgresHTTPStageSummaryProjection`、原因单测和本地 UI 的完成/部分/未开启/未知/历史记录 |
| R4 图片实际存储状态 | 展示只认存储元数据 `id + sha256 + bytes` 与可显示阶段；拒绝图像/缺失内容/失效引用清除 worker SHA；WAF 与图片失败原因并列保留 | 真存储拒绝无效 WebP，metadata 没有摘要，但 indexed worker SHA 仍在，详情错误宣称“已截留” | `TestRejectedWAFImageEvidence`、`TestPostgresScreenshotDocumentAndArtifactEvidence`、已有 PNG/WebP artifact/reference/fence 回归，以及真实组件的 digest-only/invalid/missing/reference-missing 状态 |
| R5 实际截图页 URL | 在截图命令前后核对实际文档 href；独立 `BrowserResult.final_url` 经固定范围与 HTTPS 锁校验、共享敏感键脱敏，再写入 `screenshot.url`；弹窗分列入口和截图页；旧结果明确未记录；复用图片校验实际来源的冻结范围 | screenshot-only 本地 302→WAF 得到真实 WebP，hook 读到 `/captured#actual-fragment`；协议没有 `final_url`，审核按预期失败 | `TestScreenshotDocumentIdentity`、`TestDocumentURLPrivacy`、Control 文档范围负例；真实 helper 图片输入 PG 合并/存储/图片 API 后，将读回 observation 交给本地 UI fixture |

本轮修前重新运行的选择性输出见 [before.txt](browser-evidence-fixes/before.txt)。R1、R2 和 R5 的 FAIL 是冻结候选反例，不能解释成修后失败或修后通过。完整本地运行输出与 WebP 留在忽略目录 `.cache/browser-evidence-fixes/`。

## 串行验证命令（尚未运行）

所有目标仅为本机 fixture。必须由执行者设置自己的回环 `CONTROL_TEST_DATABASE_URL`，禁止借用生产 DSN。Go、Node 22 与 Chrome 从 PATH 或标准环境变量发现；根模块 Go 1.25，Web helper 模块 Go 1.26。每次只运行一个验证进程。

```sh
# 独立重建修前 overlay；不会修改候选或原审核文件。
python3 docs/validation/browser-evidence-fixes/repro/frozen-overlays.py

# R5：先取得真实 helper 文档/图片，再提供给 Control 和 UI。
export REVIEW_CAPTURE_DIR="$PWD/.cache/browser-evidence-fixes/after"
export BROWSER_DOCUMENT_EVIDENCE_DIR="$REVIEW_CAPTURE_DIR"
cd cmd/web-probe-worker
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -run '^TestScreenshotDocumentIdentity$/redirect-waf$' .
cd ../..

# 根模块：实际 Agent 准入、PG 写入读取、图片 API、既有父 attempt/预算/复用围栏。
GOMAXPROCS=1 go test -p=1 -race -count=1 -v ./internal/webevidence ./internal/agent ./internal/control -run '^Test(BrowserTaskHTTPSUpgradeAdmission|BrowserRenewedPermitsKeepLogicalRequestCount|BrowserHTTPSUpgradeDispatchAndMergeScope|BrowserFixedHTTPSUpgradePolicy|DocumentURLPrivacy|RejectedWAFImageEvidence|Postgres(WAFNonHTMLDispatchEvidence|HTTPStageSummaryProjection|ScreenshotDocumentAndArtifactEvidence|ScreenshotArtifactServing|BrowserPhaseMergeBudgetAndFence|BrowserUnsupportedRulesAndCrossOriginNotApplicable|RenderReuseSourceFences)|WAF.*|Render.*)$'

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

独立复核入口为上述永久 Go/前端测试及 [本地 UI harness](browser-evidence-fixes/repro/ui-review.mjs)。UI fixture 可读取真实 helper→PG 合并/读取的 `persisted-document.json` 和对应 WebP；其他行是已知状态夹具，不能冒充真实站点扫描。原审核入口仍可用 frozen overlay 对原候选复现，不应把调用旧 admission 工厂的审核 probe 当作新任务入口的修后回归。

## 检查点与限制

- `git diff --check` 已通过；原审核资料保持原样；未修改 AGENTS、bench、生产配置、其他工作区或公共缓存。
- 修后根模块定向 race、真实图片贯通、TLS/401、最终前端构建和 UI 全部待运行。协调方已安排串行窗口，等待恢复指令；当前没有运行的 Go、Node 或 Chrome 验证进程，仅本任务专有回环 PG 空闲保留。
- 首轮前端测试发生图片 fixture 等待超时：17 项中 16 通过、1 失败、0 skip；当时旧 fixture 仅有 worker digest，不满足新增 durable metadata 条件。已修 fixture 并补实际状态/地址断言，但尚未复跑，不能将预期修复写成通过。原始失败日志保留在忽略目录，尚不能以宿主压力解释其原因。
- 中途一次未冻结全部生产源码的 Control 命令读到了编辑后代码，另有两个 overlay/编辑并发导致的构建失败；这些诊断保留，不计入修前或修后验收。有效的修前 Control 重跑使用逐文件冻结 overlay，两个 WAF 样本均失败。
- 内置 Orca 浏览器返回 `browser_unavailable`。后续 UI 验证拟沿用仓库既有 Chrome/Playwright 本地路径；没有因此更换产品渲染引擎。
- 本轮没有任何性能提升宣称，没有运行 benchmark、全仓 race、独立 fingerprint helper 的大型套件、生产 root/UID/firewall/deny-proxy 集成或真实默认 80→443 双端口网络截图。仅有图片不能证明 JS/DOM 或完整 TLS/401 用例成功。
- 没有公网扫描、真实挑战交互、认证输入、云操作、push 或 PR；最终修后结果需交独立复审后，由协调方处理 PR。
