# 工作项 28：独立审核修复与 shen.2 验证

本轮修复受审 HEAD `ace4caf4754b7c0946ef1e2150e4ecfa3a962e3b` 的 F1/F2/F3，供原 reviewer 在新固定 HEAD 复审；仍未 push、创建 PR 或合并。**Chrome 保持默认，Obscura 的生产启用仍需真实专用 UID/firewall 验收。** 最新本地 HEAD 由交付消息给出；本报告和验证文件随该提交交付。

## 产物与来源

固定上游 Obscura v0.2.8，commit `2a79d28c6cca58949a96f54c859be32d075ee3e2`，Apache-2.0；使用原 Cargo.lock、Rust 1.100.1、release/render、jobs=1，未启用 stealth/WebGL。它是 Rust/V8/DOM/CSS/CPU 渲染引擎，不启动 Chromium，不依赖 Node.js。沿用 `fetch-stylesheets.patch` 文件名，保留原 CSS 修复并加入模块 gate 与 CDP 撤销修复。

- 当前 derivative：`0.2.8-shen.2`；精确 source/patch/toolchain 见 [runtime.json](../../../deploy/obscura/runtime.json)。
- 最终 patch SHA-256：`46b9681c44f5efdd4385110625915e155b44b2fe307db199f35f11ae2e2e489c`。
- 最终二进制 SHA-256：`bf95dbbc3e102415b7441074cdbb888499c2861e3bed7d003e2f1847701034c5`。可信本地产物在 `bin/obscura/{obscura,obscura.sha256,runtime.json,launch.py}`，二进制不提交到 Git；构建记录与 manifest/摘要副本随本报告保存。源码目录及最终产物对应同一精确 patch，不接受未补丁的官方下载包。
- 旧 shen.1 二进制 SHA：`92742b38ee08aac4e8c06f28261267895e112cc32853b032adce9187274ac925`。其 123 条样本只作为 [历史报告](REPORT-shen1.md) 保留，不能代表新产物性能或模块兼容性。
- 修复过程中先构建的 shen.2 中间产物 SHA：`4fa77d6ff103121ba2b125b6f352083c3f18cbb9f51dd6d2ca6d38e96eacd750`，patch SHA `65aaa00dd3f6453b134adad60fc09fb9d2d5f437f52f62192268fe790c327a01`；它通过原审核模块探针，但新增取消回归仍失败，因此不是最终交付。日志中间版本明确与最终重跑分开。

主机 Ubuntu 22.04 amd64、2 vCPU、约 3.8 GiB RAM，Go 1.26.0，Chrome 158.0.8127.107，UID 997，无 root。所有重型段独立使用 `flock /tmp/shen-scan-heavy-build.lock`，Go `GOMAXPROCS=2 -p=1`，Rust jobs=1；没有改变机器全局配置、操作他人进程或数据库。一次 CDP 定向 nextest 未加 `--lib` 而开始编译无用 integration artifact，已终止仅自有进程树并保留库缓存，随后只编译必要 lib 单测；没有执行全量 release nextest。

## F1：请求前模块 gate、失败语义与取消

原审核探针文件保持不变，复制到 [review_extra_test.go.txt](revision-2/review_extra_test.go.txt) 便于通过 Go overlay 重跑。旧版 [失败日志](revision-2/modules-before.txt) 中，静态 module 和 dynamic import 各收到 3 次 HTTP，却只记录 Requests=1；模块 EOF 后 JS/DOM 和截图仍 complete。这不是生产 firewall 可逃逸的证明，而是用户态 admission/预算边界确实被绕过，且缺失初始化被错误视为完整。

修复在 `crates/obscura-js/src/module_loader.rs::fetch_module`，root module、static dependency 与 dynamic import 共用现有 `InterceptedRequest`/oneshot 身份，在 native client/DNS/socket/transport 之前等待 Fetch resolution。Fulfill 消费受控 body/header/status 并保留资源事件；Fail、缺少消费者、发送失败、resolver 消失、future 取消都返回失败，不能进入 native。只有显式 Continue 可进入 native；Continue 的 URL/method/header/body overrides 显式拒绝。shen-scan 从不发送 Continue。

新增取消反例又揭示：Rod EachEvent 在退出时恢复 Fetch.disable，上游撤销最后 guard 时自动 Continue，使已取消 `/slow.js` 再发出一条 Mozilla UA 请求，HTTP=4、permit=Requests=3。见 [取消失败日志](revision-2/cancel-before.txt)。Go 现在在 EachEvent 之前显式启用 Fetch，使它保持到隔离上下文销毁；上游 `release_fetch_session` 撤销最后待决 guard 时发送 Fail，不能合成 Continue。多 guard 的显式 Continue/剩余 guard 路由仍保留。没有通过事后记失败来掩盖外连。

helper 同时监听 Script loadingFailed、script load/execution error 与 unhandled rejection，确保资源/初始化失败使 JS/DOM 和截图 partial。取消仍终止自己的 renderer、回收 profile，不创建额外任务，不隐式切换 Chrome。正常结果既断言 CFF 的 `ModuleReady=ready` 匹配，也解码 PNG 并验证模块初始化实际改变了 DOM 背景；只计 HTTP 或 PNG 可解码不能使测试通过。

最终 [原 reviewer 探针](revision-2/reviewer-final.txt) **全部通过，18.085s**：静态和动态模块均 HTTP=Requests=3、matches=1，EOF 均 Requests=2、JS/DOM 与截图 partial；cookies/localStorage/global 复用无污染，CSS EOF 和挂起取消符合预期。最终 [持久模块矩阵](revision-2/modules-final.txt) **44/44 通过，60.214s**，覆盖取消后的实际请求记账与初始化结果，无 fallback。

持久用例 `TestObscuraModuleGate` 对两引擎 × static/dynamic × 11 场景共 44 个案例：正常初始化、root EOF、dependency EOF、跨源 root/dependency、同源 redirect、跨源 redirect、请求预算耗尽、无效 module MIME、依赖正在请求时取消、失败后复用。成功三请求图要求 HTTP=permit=Requests=3；每个失败场景也断言真实请求数、同源预算、outside listener=0、返回后无额外请求，取消后引擎回收。[CDP 8 项定向单测](revision-2/native-cancel-lib.txt) 均通过，包括原有多 subscriber 路由与新增 last-guard cancel；原生单测另在真实 TCP listener 上检查 Fulfill/Fail、consumer missing/dropped、resolver dropped 与 future cancellation 不打开 socket。

Obscura 的 Fulfill subresource redirect 仍不支持：已获许可的第一跳后明确 Fail/partial，不访问目的地；Chrome 对照按既有预算跟随同源 redirect。普通页 CSS、嵌套资源和动态 CSS 沿用原修复；不承诺任意框架、CSS、Web API、模块类型或未来异步更新都与 Chrome 等价。未验证的引擎网络 API 继续依赖生产内核边界。

## F2：两套运行时能力与兼容载荷

新增可选 `js_dom_runtime` / `screenshot_runtime`，各含 `engine`、`ready`、`version`、`unavailable_reason`。JS/DOM-only 为 Chrome；截图字段为显式选择的引擎，combined 工作仍在同一页执行。Agent 根据冻结任务截图选项更新实际使用的运行时；当两种任务都用 Chrome 时，同一个 Chrome 的状态同步反映在两处。没有改领取、执行许可、导航次数或扫描类型。

| 安装/配置 | JS/DOM | 截图 | 旧汇总 browser_ready |
|---|---|---|---|
| 选 Obscura，仅 Chrome | ready / Chrome | unavailable / Obscura | false，原因明确 JS/DOM ready 和截图缺失 |
| 选 Obscura，仅 Obscura | unavailable / Chrome | ready / Obscura | false，原因明确 Chrome 缺失和截图 ready |
| 选 Obscura，两者安装 | ready / Chrome | ready / Obscura | true |
| 默认或选 Chrome，Chrome 可用 | ready / Chrome | ready / Chrome | true |
| 非法截图配置、Chrome 可用 | ready / Chrome | unavailable / invalid | false |
| 旧 Agent/helper 无嵌套状态 | unknown | unknown | false，不推断双引擎可用 |

旧载荷仍接收，明确旧失败诊断保留。新 Control 对注册和心跳使用同一长度/engine 检查和保守汇总；旧 heartbeat 清除已存储的过时嵌套状态，不把旧 `browser_ready=true` 当成双运行时证明。版本最多 128 bytes、原因最多 512 bytes，Agent 截断保持 UTF-8 完整。缓存快照复制嵌套值，锁外序列化不共享可变指针。

F2 的 [旧实现失败复现](revision-2/capabilities-before.txt) 使用 Go overlay 恢复 ace4caf 的 capability/cache 与调用文件，执行同一个 legacy-helper 回归：旧实现 Ready=true、JSDOM/Screenshot 均 nil，错误推断汇总可用；当前实现同例通过。这里模拟 helper 状态来验证 IPC/cache 语义，没有伪造 root preflight。[Agent 定向测试](revision-2/agent-capabilities.txt) 5/5 通过（0.015s），覆盖独立失效/恢复、共用 Chrome、旧 helper、注册/心跳一致、引擎配置透传和凭据排除；[Control 真实隔离 PostgreSQL 检查](revision-2/control-capabilities.txt) 通过（0.342s），包括注册/心跳持久化、旧载荷与嵌套 bounds；测试库由本任务独立创建并已停止。helper 的 7 组合能力矩阵结果见最终验证记录。矩阵注入的是 preflight 结果，用于验证状态语义，不冒充真实 root 安装组合已验证。

新增共享触点：`internal/webevidence/protocol.go` 与 `browser_capability.go`；`internal/agent/agent.go` 注册 spec、`browser_capability.go` 缓存、`web_browser.go` 实际任务更新；`internal/control/agent.go` 注册/心跳归一化与存储。无数据库迁移。本轮 **不修改 Workers.tsx**；集成时必须保留登录线 `88a8e8436f4a85f0f99ab9e0a4b723e1d86efd97` 的全部逻辑。旧分支已有三处渲染器文案只能逐处合并，不能整文件覆盖。

## F3：代理路径与内核验收分开

原 `TestObscuraProductionIsolation` 改名为 `TestObscuraProductionProxyBoundary`，其导航使用 deny proxy，只能证明该路径没有目标 HTTP；不能单凭它证明 UID/firewall/DNS/TLS/IPv6 边界。

新 [verify-isolation.py](../../../deploy/obscura/verify-isolation.py) 随 release 和安装包分发。在已安装生产规则的空闲专用 root 主机上，它只检查，不创建用户或更改 firewall：

1. 检查真实非 root UID、无该 UID 活跃进程、既有生产规则和首条 OUTPUT jump，记录 IPv4/IPv6 规则、顺序与计数。
2. 自有 IPv4/IPv6 loopback TCP、TLS、DNS-shaped UDP listener 先接收 root 同样探针，验证 fixture 有效；TLS 正向记录 ClientHello，UDP 正向验证 DNS payload。
3. 以 `runuser shen-browser` 和清空环境、完全绕过 proxy 的同样 raw socket 探针验证零 TCP accept/零 datagram、未建立连接，并要求两族 REJECT 计数各至少增加 3。
4. 无 proxy 启动真实生产 Obscura wrapper，检查 CDP Browser.getVersion 回复与 IPv4 CDP ACCEPT 计数增长；记录运行时 manifest/version/SHA，最后再次检查规则。只清理该脚本自己的进程组、profile 和 listener，输出不可覆盖的 JSON 证据。

```sh
# 仅在已准备好的专用 root 验收主机；先停止会使用 shen-browser UID 的 Agent。
sudo python3 /usr/local/lib/shen-obscura/verify-isolation.py \
  --report /var/tmp/obscura-isolation-$(date +%s).json
# 另行检查 proxy/wrapper 路径，不能替代上面的 socket 验收：
sudo env GOMAXPROCS=2 OBSCURA_PRODUCTION_TEST=1 \
  flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker test -p=1 \
  -run '^TestObscuraProductionProxyBoundary$' -count=1 -v
```

本机 [实际执行结果](revision-2/kernel-not-run.json) 为 `not_run`、euid=997、未修改全局配置。**没有取得真实专用 UID socket 拒绝、TLS/UDP 否定、IPv6 拒绝、规则计数增长或生产 wrapper CDP 证据。** 这些仍是生产启用条件。raw CDP helper 可以在本地 native 进程测试协议，但那不证明 UID/firewall。DNS-shaped UDP 不是系统解析器/外部 DNS 完整验收；TLS ClientHello 不是完整 TLS 握手；未知 Web API、网络 namespace、长期内存和 root 安装/重启仍未认证。本机无 root 不构成额外合并审批请求。

## 新产物小样本与验证命令

最终 [基准日志](revision-2/benchmark-final.txt) 通过（34.501s），[原始 samples.json](revision-2/samples.json) 共 **30 条**。同主机、并发 1、相同页面/视口/请求预算、相同 DOMContentLoaded/+400ms 与 load/idle 条件；每页每引擎 1 cold + 2 reuse，先 Chrome 后 Obscura。cold 包含进程启动/CDP，排除清理上一个进程，不清 OS 缓存；reuse 是同进程的新 incognito context。Obscura 资源准备时间包含在测量内。两者均为本地 opt-in harness，Chrome no-sandbox、Obscura 直接启动，**不含生产 wrapper/UID/firewall/hash preflight**，小样本与固定执行顺序不支持通用速度结论。

单位毫秒；保留两个 reuse 原值，不把 n=2 当稳定分布：

| 页面 | Chrome cold | Obscura cold | Chrome reuse（两次） | Obscura reuse（两次） | 完整数 Chrome / Obscura |
|---|---:|---:|---:|---:|---:|
| 静态页 | 1175.6 | 603.4 | 806.1, 802.9 | 520.3, 512.9 | 3/3 / 3/3 |
| 外链/动态 CSS + 嵌套资源 | 1079.3 | 570.8 | 879.3, 927.3 | 511.1, 509.3 | 3/3 / 3/3 |
| CSS 资源重定向 | 1039.6 | 574.1 | 774.9, 783.6 | 511.2, 510.8 | 3/3 / 0/3 |
| 静态 module + dependency | 1320.2 | 601.1 | 768.6, 755.7 | 507.6, 512.8 | 3/3 / 3/3 |
| dynamic import + dependency | 1099.6 | 596.0 | 786.1, 800.7 | 505.0, 494.8 | 3/3 / 3/3 |

非重定向的四种页面两者均 12/12 完整，模块页同时有 JS 匹配与绿色 DOM 更新；计入常见 CSS redirect 后为 Chrome 15/15、Obscura 12/15（80%，仅代表这五页 fixture 的构成）。Obscura CSS redirect 的约 511 ms 复用耗时是 partial 的成本，不能当作更快完成截图；本轮未重测显式更换引擎后的重试总成本，旧 shen.1 的三次数据仅保留为历史值。没有自动 fallback。

在同样四种完整页面的 reuse 样本，进程树 RSS 中位数为 Chrome **585.3 MiB**、Obscura **51.4 MiB**。这是捕获后存活进程 RSS 的和，非峰值/PSS/cgroup，Chrome 共享页可被重复计入；本轮未采 CPU，不能套用旧版 CPU 数值或宣称生产内存倍数优势。新产物在本地成功子集耗时较低，同时仍有明确兼容限制。

10 张新 PNG 均重新全解码为 1280×720，重算摘要与 iteration=1 的记录一致，代表像素通过。实际打开检查了 [Obscura module](revision-2/obscura-module.png)、[Chrome module](revision-2/chrome-module.png)、[Obscura 动态 CSS](revision-2/obscura-css-dynamic.png)、[Obscura CSS redirect partial](revision-2/obscura-css-redirect.png)：模块页显示 Module ready 及绿色底色，两个引擎默认字体有差异；动态 CSS 有蓝底与两块红图；redirect partial 为白底缺样式，没有冒充完整样式截图。

| 当前验证 | 结果 |
|---|---|
| [原 reviewer 探针](revision-2/reviewer-final.txt) | 三组全部通过，18.085s；模块/static/dynamic/EOF、CSS失败与复用隔离 |
| [持久模块矩阵](revision-2/modules-final.txt) | 44/44，60.214s；包括 MIME 大小写、预算、跨源、redirect、取消、JS 初始化 |
| [代表 CSS/JS/取消](revision-2/representative-final.txt) | 通过，17.611s；两引擎 16 案例，慢 HTTP/无限 JS 后 PID/profile 清理 |
| [helper 与能力矩阵](revision-2/helper-final.txt) | 通过，12.439s；7 组合能力矩阵、非法/缺条件、PNG/CDP、JSONL/EOF、Host/SNI/跨源/POST、峰值 4 资源并发 |
| [native module gate](revision-2/native-module-final.txt) | 1 个定向单测（6 种 resolution/cancel 路径）通过，0.204s；最终模块源码含 MIME 规范化；此 lib 单测不启用 render，CLI 产物启用 render |
| [native CDP](revision-2/native-cancel-lib.txt) | 8/8，0.153s；最终 CDP 代码，render lib 构建；其运行时总 patch 为 175294a5，之后仅 module MIME 规范化改动由最终 module/CLI 回归覆盖 |
| [Agent](revision-2/agent-capabilities.txt) / [Control PG](revision-2/control-capabilities.txt) | 5 项 Agent 回归通过 0.015s；独立 PG 回归通过 0.342s，库已停止 |
| [Agent/Control 构建](revision-2/go-build.txt) / [helper 构建](revision-2/helper-build.txt) | 通过，95.98s / 5.03s，Go -p=1；本地输出 /tmp/shen-obscura-review-fixes/build/ |
| [真实 helper capability](revision-2/capabilities-final.json) | UID997 下两运行时均明确不可用，原因要求真实 root/non-root wrapper；未放宽隔离 |
| [Python launcher](revision-2/launcher.txt) / [CDP wire helper](revision-2/cdp-wire.txt) | 2 项 launcher 测试通过；验收脚本的原始 WebSocket/CDP helper 对本地最终 native 产物通过，明确 production_isolation_tested=false |
| 部署 | build.sh、runtime manifest/摘要/version 一致；shell/Python 语法通过；生产内核验收 not_run，完整 release/根权限安装/重启未验证 |

[provenance.json](revision-2/provenance.json) 记录实际 binary、launcher、原 reviewer probe 摘要及工具版本。旧版完整链路、HTTP 父任务身份、截图 PNG 存储/鉴权说明仍在历史报告；本轮没有改这些接口，也未重复无关的 PG 图片鉴权测试或前端构建。新增 shared runtime 字段和实际触点见 F2；所有文件可用 `git diff --name-only ace4caf HEAD` 核对。


```sh
export PATH=/tmp/shen-tools/go/bin:$PATH GOMAXPROCS=2 GOMEMLIMIT=1500MiB
export OBSCURA_TEST_LAUNCHER="$PWD/bin/obscura/launch.py"
# 精确源码构建；该段结束立即释放锁。Rust 1.100.1 在 PATH，CARGO_HOME 按本机缓存配置。
flock /tmp/shen-scan-heavy-build.lock sh deploy/obscura/build.sh /tmp/shen-obscura-upstream bin/obscura
sh deploy/obscura/verify.sh bin/obscura
# 模块持久回归，所有目标均为本地自有 fixture。
flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker test -p=1 \
  -run '^TestObscuraModuleGate$' -count=1 -v
# 当前产物小样本：每页每引擎 1 cold + 2 reuse，包含 CSS redirect 的 partial 成本。
SCREENSHOT_REVISION_DIR="$PWD/docs/validation/obscura/revision-2" \
  flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker test -p=1 \
  -run '^TestScreenshotRevisionComparison$' -count=1 -v
```

原 reviewer 探针通过 overlay 复现：

```sh
python3 - <<'PY'
import json
from pathlib import Path
root=Path.cwd()
Path('/tmp/obscura-review-overlay.json').write_text(json.dumps({'Replace':{
 str(root/'cmd/web-probe-worker/review_extra_test.go'):
 str(root/'docs/validation/obscura/revision-2/review_extra_test.go.txt')}}))
PY
flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker test -p=1 \
  -overlay=/tmp/obscura-review-overlay.json \
  -run '^TestReview(ModuleGate|ModuleFailure|ReuseAndCSSFailure)$' -count=1 -v
```

其余实际命令（每段各自持锁，完成即释放）：

```sh
flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker test -p=1 \
  -run '^TestObscuraLocalScreenshot$/(chrome|obscura)/(^$|^cancel-cleanup$)/(static|js|css-nested|css-dynamic|css-redirect|css-dynamic-redirect|slow|spin)$' -count=1 -v
flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker test -p=1 \
  -run '^(TestRendererCapabilityMatrix|TestWebProbeCapabilitiesWithoutBrowser|TestBrowserCDPInvalidFrameFailsWithoutPanic|TestCapturedScreenshotBounds|TestScreenshotConfigurationFailsClosed|TestScreenshotQueuedCancellation|TestObscuraLocalScreenshotProtocol|TestObscuraLocalRequestBoundary|TestObscuraResourceConcurrency)$' -count=1 -v
flock /tmp/shen-scan-heavy-build.lock go test -p=1 ./internal/agent \
  -run '^(TestRuntimeCapabilityUpdatesAreScoped|TestChromeTasksUpdateTheSharedChromeRuntime|TestLegacyHelperDoesNotProveBothRuntimes|TestRuntimeCapabilityRegisterAndHeartbeatAgree|TestScreenshotEngineReachesHelperAndCapabilityQuery)$' -count=1 -v
# 本机隔离 PG 的完整创建/停止命令在 revision-2/control-check.sh；跨机器复跑时需调整其中的 PostgreSQL/Go 路径。
flock /tmp/shen-scan-heavy-build.lock bash docs/validation/obscura/revision-2/control-check.sh
flock /tmp/shen-scan-heavy-build.lock go build -p=1 -o /tmp/shen-obscura-review-fixes/build/ ./cmd/agent ./cmd/server
flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker build -p=1 -o /tmp/shen-obscura-review-fixes/build/web-probe-worker .
# 在固定 patched upstream 目录，Rust 1.100.1 与 CARGO_HOME 使用同一缓存：
CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 OBSCURA_VERSION=0.2.8-shen.2 \
  flock /tmp/shen-scan-heavy-build.lock cargo nextest run --locked --release -p obscura-js --lib \
  -E 'test(module_fetch_interception_never_falls_back)' --test-threads 1 --no-tests=fail
CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 OBSCURA_VERSION=0.2.8-shen.2 \
  flock /tmp/shen-scan-heavy-build.lock cargo nextest run --locked --release -p obscura-cdp --lib --features render \
  -E 'test(removing_last_fetch_guard_cancels_instead_of_continuing) | test(fetch_subscribers_)' --test-threads 1 --no-tests=fail
```

F2 失败前复现命令为 `go test -p=1 ./internal/agent -overlay=/tmp/shen-obscura-review-fixes/f2-before/overlay.json -run '^TestLegacyHelperDoesNotProveBothRuntimes$' -count=1 -v`（同样持锁）；overlay 仅用 `git show ace4caf:internal/agent/{browser_capability.go,web_browser.go}` 恢复两个旧文件，并从当前回归提取同名 legacy-helper 用例，未改工作区或原 reviewer 文件。当前版本同例已通过。

`git diff --check` 对源码/文档通过；固定 patch 保留统一 diff 的空白上下文，单独以精确 SHA 和 upstream `git apply --reverse --check` 验证，未为消除 patch 文本空白告警而改变补丁字节。

默认引擎建议仍为 Chrome：Obscura 是可显式选择的候选引擎，资源 redirect 和未经验证的 Web 平台语义限制依然存在；较快返回的 partial 不计作完整成功。没有自动 fallback。生产规则不得为了通过本地测试而放宽。
