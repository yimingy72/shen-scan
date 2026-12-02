# Obscura 与最终 main 本地整合验证

**本地整合通过，无新增生产代码修复；待协调者对固定候选独立审查。** 没有 push、创建 PR、合并远端或部署。Chrome 默认、Obscura 显式选择、无自动 fallback；CSS redirect 在 Obscura 上仍为 partial。

## 输入、普通合并与最终候选

| 来源 | HEAD | tree |
|---|---|---|
| 进入本工作区的已审 Obscura | `dac907d358bc257844a9cecb5c853157168bf159` | `424a8c8b98a919022098287570651232c0488437` |
| fetch 后精确核对的 main | `1674420060e01fd071c30ac70f444e2850f3fa53` | `61007b4b005ba17ad1e78b512c8b9bcbb566ed3c` |
| 普通 merge，生产代码最终状态 | `e483cc04dd85ddb63449377a888ca9afa80384a0` | `62492efa275baf309ab96e4e6bd589a5a8907325` |
| 最终代码、测试及复跑脚本 | `02179b5ac964b2adf8936238200cb9ef8a378ce5` | `ca7adcaa50e0f0157b822f6b7784906e36aa04dd` |

main 的父节点精确为 `a9039f7cafdbb313c38e18e42fbb63446eded63d` 和 `b52d5efd3e4e65295602653f1d8e76268fa19abd`。工作区为 `/var/lib/orca/orca/workspaces/shen-scan/obscura-integration`，初始状态干净，工作区及祖先未发现适用 AGENTS.md。仅执行 `git fetch origin main`、`git merge --no-ff --no-commit 1674420...` 和本地提交，没有 reset/rebase/cherry-pick；未引入未知 main 变化。

```text
                      dac907d (已审 Obscura) ─┐
                                             ├─ e483cc0 ─ 02179b5 ─ 本报告/证据提交
 a9039f7 ─┐                                  │
         ├─ 1674420 (main / HTTP+Nuclei) ──────┘
 b52d5ef ─┘
```

最终交付 HEAD/tree 在 worker_done 中固定；它是上述代码提交之后**仅添加本报告和证据**的提交。为避免把文档提交自身的散列循环写入自身，报告所属最终提交可精确取得：

```sh
candidate=$(git log -1 --format=%H -- docs/validation/obscura-integration/REPORT.md)
git show -s --format='HEAD=%H%ntree=%T%nparents=%P' "$candidate"
git diff --name-only 02179b5ac964b2adf8936238200cb9ef8a378ce5 "$candidate"
```

[普通合并图](merge-graph.txt)、[逐路径/mode/blob 审计](source-audit.json)、[共享差异](shared-vs-main.diff) 和 [来源/产物摘要](provenance.json) 可交叉核对。

## 共享触点保真

自动合并无文本冲突，无 ours/theirs 替换。相对共同基线，真正双方修改的文件只有下面前四项；所有单边路径逐项核对到来源 blob/mode。

| 触点 | 核对结果 |
|---|---|
| `internal/webevidence/protocol.go` | main 的 manifest/旧索引兼容、原文 `FingerprintTemplate`、RuleID/Source 与 Obscura 的 JSDOM/Screenshot 嵌套能力均保留 |
| `internal/control/agent.go` | 注册/heartbeat 共用校验、五键先删除再替换、absent/null 保留 spec 与 main 的 PoC defense-in-depth 共存；会话、metrics、领取/上传代码未被覆盖 |
| `web/src/Workers.tsx` | 相对 main **仅三处文本替换**：浏览器/页面采集、RSS 说明、页面渲染器；usePageActive、AbortController、迟到结果检查、凭据更新全部保持 |
| `README.md` | Obscura 截图限制和 HTTP/Nuclei 新用途/目录说明同时保留 |
| Agent | `agent.go`、`browser_capability.go`、`web_browser.go` 与已审 Obscura 逐 blob 相同；main 的 HTTP 原文、环境过滤、上传和快照子树照常合入；缓存复制与冻结选项更新通过定向测试 |
| helper | `cmd/web-probe-worker` 全部原产品文件与 Obscura 相同：持续 Fetch、请求身份/预算、取消回收、当前 page `Runtime.exceptionThrown`、PNG 验证未变；fingerprint-worker 全部原产品文件与 main 相同，HTTP 唯一主动指纹执行工具未变 |
| cloud/分类/旧合同 | `internal/cloud`、`internal/pocpolicy`、`internal/rulelib`、`internal/rulesource` 与 main 逐 blob 相同；没有改写分类器/PoC 策略或旧包合同 |
| 打包/文档 | `build-release.sh`、browser/network、Obscura 安装/launcher/runtime/patch、`WEB_HELPERS.md` 与已审 Obscura 相同；已有 Agent/helper 打包和 HTTP 文档保留，没有默认启用或放宽生产前置条件 |

## 本轮实际执行

每个 Go/npm/browser/PG 重型段分别取得并释放 `flock /tmp/shen-scan-heavy-build.lock`，Go `GOMAXPROCS=2 -p=1`、`GOMEMLIMIT=1500MiB`。各命令、原始输出和退出码在 `logs/<name>.{command,txt,exit}`。以下是本工作区实际执行，不是引用作者日志。

| 验证段 | 退出码 | 覆盖 |
|---|---:|---|
| build-server / agent / web-probe / fingerprint | 各 0 | 四个当前合并源码产物，非复用旧 Go 二进制；[toolchain-and-binaries](logs/toolchain-and-binaries.txt) |
| root-compile / web-probe-compile / fingerprint-compile | 各 0 | 根模块和两个 helper 全 package 的类型/测试编译，`-run '^$'` 不冒称全套测试执行 |
| pg-capability-chain | 0 | 双运行时注册→heartbeat；恢复清原因、legacy 清版本、absent/null/无关 spec；生产 checkpoint/预算/fence；HTTP→PoC 三场链；旧图片存储/鉴权和四种独立阶段隔离 |
| pg-replacement-contract | 0 | 逐字复制 ROUND3 测试探针，仅 overlay 测试文件；both-ready、无版本 legacy、显式空对象与新注册结果一致；嵌套对象/数组/布尔/null 及 absent/null 完整保留 |
| agent-with-snapshot | 0 | 8 顶层测试：运行时局部更新/快照复制/共享 Chrome/旧 helper/注册心跳一致、配置及环境透传、PNG 保留、独立槽；含实际冻结原文五种主动/被动/禁用组合 |
| browser-key-pages | 0 | Chrome/Obscura 普通页与 CSS redirect，4 案例 |
| browser-modules | 0 | 两引擎 × static/dynamic × 初始化完成/预算耗尽，8 案例 |
| browser-exception | 0 | 两引擎同步异常 partial → 同进程新 context 恢复 complete，4 案例 |
| browser-cancel | 0 | 两引擎 × static/dynamic 取消，400ms 无迟到请求、回收后正常恢复；队列取消；7 组合能力矩阵 |
| web-install / web-build | 各 0 | Node22.23.5 离线依赖、TypeScript、Vite、compress；仅已有大 chunk 提示，lockfile 未改 |
| ui-login | 0 | 原 Aliyun mock 脚本 13 项检查，含隐藏页取消、迟到响应不显示成功、重复请求去重、凭据清空、409/500 保留输入；pageErrors=0，无真实云调用 |
| screenshot-chain-final | 0 | 下述四组合真实 Agent/helper/PG/API/浏览器接缝，58.397s |
| screenshot-ui-capture | 0 | Chrome complete / Obscura partial 在弹窗动画完成后补存可见图像；复验相同链与 UI |
| resources | 0 | shell/Python 语法、固定 native pins、有/无可选 binary 的精确 release 资源 staging、tar 内容/mode/SHA、当前 Agent+双 helper 同包 |

未重跑已记录七项失败的完整 Control 套件；没有将新的失败归为基线。根模块编译通过不等于全库测试通过。

### 请求、初始化与取消

| 页面 | 真实观测 |
|---|---|
| 普通静态 | 两引擎各 2 请求；PNG 解码、红色图像及 CSS 背景像素通过 |
| CSS redirect | Chrome 4 请求 complete；Obscura 3 请求 partial、blocked=1，不自动换引擎 |
| static/dynamic module | 两引擎 HTTP=permit=Requests=3，JS 初始化匹配=1，绿色 DOM 像素与截图 complete |
| module 预算=2 | HTTP=permit=Requests=2，初始化匹配=0、两阶段 partial，无跨源请求 |
| 同步异常/恢复 | HTTP=permit=Requests=1；异常匹配=0、两阶段 partial；恢复匹配=1、两阶段 complete、无残留错误 |
| 取消/恢复 | 每例 HTTP=permit=Requests=3，返回后观察 400ms 无迟到/跨源请求；renderer 已回收，重建后初始化和像素通过 |

普通/CSS 用例的 fixture 验证 UA 与实际路径，原探针没有单独累加 permit 数，故这里不把这些数声称为独立 permit 计数。模块、异常、取消及下述上传链有独立 permit 断言。全部是显式本地 fixture，不是生产内核隔离证明。

### HTTP → PoC 与截图接缝

复用并实际重跑已提交 `TestIntegrationHTTPToNucleiClosure`。当前两个重建 helper 与真实 Agent Run 循环产生 HTTP 观测，上传后 Control 派发 PoC，再执行固定 Nuclei 3.11.1。两正场景实际路径恰为 `/`、`/favicon.ico`、`/login`、`/positive`、`/negative` 各 1，permit=5；无产品场景仅前三条，PoC tasks/findings=0。源 YAML、RuleID/Source、Upstream、冻结快照与 positive/negative finding 合同均按原测试严格断言；[实际三场产物](chain-summary.json) 没有额外请求。Agent 开关用例消费的是本轮真实链 `http_snapshot` 导出的 [frozen-http-rules.json](artifacts/frozen-http-rules.json)。

新增 `TestIntegrationRendererAgentControl`：仅种入已接受的 HTTP 父任务/观测，调用生产 `deriveBrowserTasks`，此后的 Agent 注册/claim、实际 `serveBrowser` IPC、真实引擎抓图、batch/complete、Control 验证/存储及鉴权 API 都运行当前源码。四组合为 Chrome/Obscura × 正常 complete/同步异常 partial：

- 每例实际 HTTP=permit=Requests=1；PNG 像素为真实 DOM 背景，1280×720 原图与 240×135 缩略图全解码；下载摘要与存储 metadata 一致。
- 未登录原图/缩略图均 401；登录返回 private/no-store PNG；索引 evidence 无 PNG bytes；父 accepted attempt 改变后读取 404。
- 10 秒真实 heartbeat 把实际执行结果写回所选 runtime，恢复后旧 unavailable reason 为空；Chrome 共享 runtime 更新，Obscura 截图不会将未运行的 Chrome 误报 ready。
- 当前生产前端实际显示缩略图/原图和 partial 通用提示；图片请求都携带鉴权，Workers 显示通用渲染器文案及实际 Chrome/Obscura 版本；四次 pageErrors=0。截图仅开启时 JS/DOM 区域隐藏，执行版本在 Worker 详情核对。

原图/元数据与浏览器请求断言在 [artifacts](artifacts/)，可见弹窗见 [Chrome complete](artifacts/ui-chrome-complete.png)、[Obscura partial](artifacts/ui-obscura-partial.png)。宿主缺中文字形，人工看图确认存在方框；中文功能判断依赖真实 DOM/API，不声称完整中文排版验收。

**注入边界：** 截图 helper 是当前模块的 Go test executable，经测试专用 entry point 先使用既有 `localScreenshotRuntime` 初始化，再进入未改的生产 `serveBrowser`。仅替代 root/UID/firewall preflight，不修改 Fetch、请求/身份/预算或 PNG 实现；不是声称独立发布二进制已通过生产 wrapper。Agent 是当前真实 Go Run 循环，非通过模拟 observation 上报替代。两个链的独立 loopback permit 路由只接受自己的精确 IP/host/随机端口，先验证未改生产 Handler 仍拒绝 `400 connect IP is not authorized`，才返回本地短期许可。截图的父 HTTP 观测是构造的；HTTP→PoC 的父观测是真 helper 产生。生产 quota/fence 由另一个定向 PG 测试验证，不能混称同一生产目标端到端授权链。

## 初次失败、修正与复跑

本轮无产品修复；下列日志保留，修正仅涉及测试/运行顺序：

1. `agent-capabilities`、`agent-final` 退出 1：缺少 `frozen-http-rules.json`。旧三场链只写包含 `http_snapshot` 的综合 artifact，不自动生成该独立文件；加入显式导出步骤后 `agent-with-snapshot` 通过。
2. `screenshot-chain-first` 退出 1：新 fixture 的父 Probe 漏了 SHA256(nil)，helper 正确计算空 CFF 摘要，Agent 正确拒绝身份不一致。fixture 补上与真实 HTTP helper 相同的摘要，保留生产校验不变。
3. `screenshot-chain-ui` 退出 1：测试误要求 partial 弹窗展示原始 JS exception；既有 UI 按 `screenshot-partial` 显示通用资源不完整提示。修正断言为真实合同，四组合最终通过。初版读取 capability 重复 Unmarshal 到同一个结构导致日志中省略字段留下旧原因，改为每轮解码全新结构并明确断言实际存储原因清空；不是 Control 残留。
4. 首轮截图捕获时弹窗入场动画未结束；增加动画完成等待，补存两张可见截图。实际鉴权下载及尺寸断言已在之前四组合通过。
5. 初始 merge diff-check 退出 2，只为 main 原有 Goby CRLF 文件，逐 blob 等于 main，未擅自转换。新增文件 diff-check 通过；原始输出见 `logs/merge-diff-check.txt`。

完整复跑入口：`bash docs/validation/obscura-integration/scripts/run-checks.sh`。它逐段持锁，将新证据写入被忽略的 `.cache/obscura-integration-rerun.*`，不覆盖本报告/旧证据。机器路径配置见 `scripts/env.sh`；需要预备同 SHA 的 `bin/obscura`、既有 Go/Node 离线依赖、`.cache/ui-check` 的 Playwright-core 和固定 Nuclei。没有安装系统用户或 firewall 的步骤。所有 PG 使用独立 mktemp 目录/Unix socket，关闭 TCP listener、UTF8、每例独立 schema，EXIT trap 停库，日志记录所有本轮 cluster 已停止。

## 来源复用、交付范围与部署限制

固定 native 复用作者 `bin/obscura`，已复制到本工作区忽略目录并核对：

- Obscura **0.2.8-shen.2** binary SHA256 `bf95dbbc3e102415b7441074cdbb888499c2861e3bed7d003e2f1847701034c5`。
- patch SHA256 `46b9681c44f5efdd4385110625915e155b44b2fe307db199f35f11ae2e2e489c`；runtime manifest、launcher 与已审源码逐字节相同，verify.sh 退出 0。
- 未改 Rust/patch、未重编 Rust/nextest。来源、许可证、模块请求前 gate/consumer/resolver/future cancel/guard 原生证明沿用 Obscura [ROUND2](../../../../obscura-review/review-evidence/OBSCURA_REVIEW-ROUND2.md) 和 [ROUND3](../../../../obscura-review/review-evidence/OBSCURA_REVIEW-ROUND3.md)（完整绝对路径和摘要见 provenance）；44 模块/24 异常矩阵的未重跑部分沿用，不能标为本轮执行。
- HTTP/Nuclei 的全量并发/UTF8/14.5k 语料/旧公开包恢复合同沿用 [独立整合报告](../../../../http-review/review-evidence/HTTP_NUCLEI_INTEGRATION_REVIEW.md) 及其引用的 HTTP ROUND2/Nuclei ROUND4；相关产品子树未变。
- 没有新增性能基准或加速结论；旧 shen.1 与 shen.2 的样本范围保持原报告含义，运行日志中的毫秒数不扩大成性能保证。

本轮相对普通 merge 新增只有：`cmd/web-probe-worker/integration_browser_test.go`、`internal/control/obscura_integration_test.go`，以及 `docs/validation/obscura-integration/` 下的测试专用 wrapper/脚本/UI探针/复制的契约探针/报告和证据；没有新增产品代码差异，也未覆盖任一旧报告。完整目录清单和摘要见 SHA256SUMS。

生产专用 UID/firewall、IPv4/IPv6 socket、DNS/TLS、root wrapper、安装重启仍未验收，保持 Obscura **部署启用条件**；本机无 root 不新增合并阻塞。可选包只运行 build-release.sh 中原样提取的 browser/Obscura staging 块，并和当前 Agent/两个 helper 做 tar 内容校验；整包构建/部署、其他扫描器重建、真实云凭据/实例操作、生产迁移/负载都未执行。等待协调者针对固定候选独立整合审查后再发布。
