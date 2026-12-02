# 历史记录：0.2.8-shen.1 的本地验证（已被修订版取代）

> 本文只对应受审 HEAD `ace4caf4754b7c0946ef1e2150e4ecfa3a962e3b` 与旧二进制 `0.2.8-shen.1`；该 HEAD 因 ES module 请求绕过和能力状态混用未通过独立审核。123 条样本不覆盖模块页，也不能证明 shen.2 的性能或隔离；当前修复与验收见 [REPORT.md](REPORT.md)。下文时间和成功率均为历史记录，runtime.json 已随修订升级，旧 manifest 可由 `git show ace4caf:deploy/obscura/runtime.json` 读取。

这是供协调者审核的本地候选实现，未 push、创建 PR 或合并。保留 Chrome 默认，Obscura 可通过 `WEB_SCREENSHOT_ENGINE=obscura` 实际启用；交付源码构建、产物校验、隔离启动、Agent 环境透传、兼容接口与验证脚本。生产 UID/firewall 验证仍需有 root 权限的部署主机，不能由本地引擎测试替代。

## 版本与运行条件

- 仓库基线：shen-scan `4f1095a`，独立分支 `yimingy72/obscura`；最终 HEAD 见 worker_done 交付消息。
- 上游：[Obscura v0.2.8](https://github.com/h4ckf0r0day/obscura/releases/tag/v0.2.8)，源提交 `2a79d28c6cca58949a96f54c859be32d075ee3e2`，Apache-2.0，许可证随部署目录提供。
- 交付版本：`0.2.8-shen.1`。上游源码加 `deploy/obscura/fetch-stylesheets.patch`；Rust 1.100.1，原始 Cargo.lock，`--locked --release --features render`，无 stealth/WebGL。源版本、补丁摘要和工具链均见 [runtime.json](../../../deploy/obscura/runtime.json)。本机构建的二进制 SHA-256 为 `92742b38ee08aac4e8c06f28261267895e112cc32853b032adce9187274ac925`；不承诺不同构建目录/系统的二进制逐字节相同，每个可信构建产物都附自己的摘要。
- Obscura 是独立的 Rust/V8/DOM/CSS/CPU 渲染引擎，不启动 Chromium，不依赖 Node.js。依赖包括 V8 150.4.0、deno_core 0.412.0、taffy 0.12.1、tiny-skia 0.12.0、cosmic-text 0.14.2、reqwest 0.12.28、rustls 0.23.46、tokio 1.53.3。
- 实测主机：Ubuntu 22.04 amd64，2 个 Broadwell 虚拟 CPU，约 3.8 GiB RAM，Go 1.26.0，Chrome 158.0.8127.107。`ldd` 显示自建 Obscura 运行依赖 glibc、libm、libgcc_s；部署还需 Python 3、字体、root/systemd/IPv4+IPv6 iptables。未修改机器全局设置。
- 首次源码 release 构建耗时 22m53s，随后通过正式 build.sh 构建带版本的两个上游 CLI bin 耗时 2m10s；部署只需要已验证可独立运行的 `obscura` 可执行文件。

## 截图链路与兼容性

| 环节 | 既有路径及本次处理 |
|---|---|
| 选择与任务 | 沿用冻结的 `web_scan_options.screenshot`。`internal/control/web_browser.go` 由已接受的 HTTP 父观测派生唯一 browser 子任务，绑定父 attempt/completion、固定 URL/IP/Host/SNI；完整小响应可作 seed，否则受控重采集。没有新增任务类型或自动重试分支。 |
| 调度 | Agent 既有 browser 槽每机一个，内存/CPU/连接预算照旧。截图工作选择配置的引擎，纯 JS/DOM 工作保留 Chrome；两项同时选中时共享 Obscura 页面。混合负载应安装两种运行时。 |
| Agent/helper | `internal/agent/web_browser.go` 复用 JSONL 子进程；只显式透传引擎选择，隔离环境不传入凭据。取消终止自有进程组，删除 helper 临时目录。 |
| 请求 | `cmd/web-probe-worker/browser.go` 复用原有 Fetch/Go transport/admission、固定连接身份和 fresh incognito。最多 32 个请求、4 个资源并发；GET/HEAD、同源、32 KiB body 上限不变。 |
| 捕获 | 固定 1280×720 首屏 PNG，最多 768 KiB，完整解码/尺寸/IEND/摘要检查；取消或资源阻断保留明确失败/partial。Chrome 兼容路径使用与旧 httpx SDK 相同的 Rod load/idle 原语，删除未使用的 HTML 读取并传播 idle 错误；两引擎共用验证。 |
| 存储与显示 | 沿用 `http_screenshots` 的 task/attempt/parent 唯一键、Control PNG 验证、240×135 缩略图，以及鉴权 `/api/observations/{id}/screenshot`。`web/src/HTTPScreenshot.tsx` 继续按需读取 blob、清理 object URL、显示 partial/错误；无 API/数据库/前端类型变更。 |
| 部署 | 新的源码构建、校验、安装及 Python 适配器在 `deploy/obscura/`。release builder 可选携带可信二进制、摘要及固定 manifest，始终携带脚本/补丁/许可证。Chrome/Obscura 复用完全相同的 firewall 检查。 |

复用上限仍为 64 次、入口间进程树 RSS 检查 768 MiB、空闲 60 秒回收，V8 heap 128 MiB。它们不是 native 内存的硬实时 OS 限额。原生引擎没有 Chrome renderer sandbox，必须保留专用非 root UID 与 OS 出站拒绝。

## 外链 CSS 问题与最小修复

官方 v0.2.8 的 `Page::fetch_stylesheets` 在 Fetch.enable 后仍调用 native HTTP client。原始本地复现中 `/style.css` 使用 Mozilla UA 直接到达 fixture，未经过 admission；结果 Requests=2，而 Chrome 的 document/CSS/image 为 3。见 [原始绕过日志](upstream-css-bypass.txt)。这些原始快截图结果不作为有效性能优势证据。

检查固定版本与当时 main 后，没有找到现成的 CSS 修复。已有代理配置也不适配既有仅允许 CDP 回复的 UID firewall；增加代理出站、HTTPS 中间层或改写所有 HTML/CSS 会扩大实现与隔离边界。最终采用 83 行增加、12 行删除的单文件上游补丁（含回归测试）：将既有脚本拦截 helper 参数化为资源类型，原生 stylesheet 和递归 import 在任何 native HTTP 前等待 Fetch 结果，并保留同一请求身份/响应事件。动态 link 原本已经走 `op_fetch_url` 拦截。

补丁后，本地 fixture 对外链、内联 import、嵌套 import、背景图、动态 link、同源及跨源重定向逐一记录实际 HTTP；全部到达的目标 HTTP 均来自 Go transport，跨源 listener 收到 0 次 HTTP。请求数分别与预期相符。Rust 回归另外使用真实本地 listener，验证 stylesheet Fulfill/Fail 不打开原生 socket；这是用户态 fixture 证据，不是生产内核隔离证明。

动态 CSS 测试还发现“资源已取回但背景图未进入截图”的问题。复用上游 `OBSCURA_RENDER_RESOURCE_DEADLINE_MS=1000` 资源准备选项可解决，已固定在适配器中：按需清空待完成的渲染资源，继续经过 Fetch/预算，受入口 deadline 限制，无固定一秒 sleep。该额外引擎工作计入所有最终测量。

保留的明确限制：Obscura 不跟随 Fulfill 的资源 3xx。Go 在已计数的第一跳之后发出 Fail，截图标记 partial，目的地不被隐式访问；动态 CSS 同样如此。固定文档的 3xx 两引擎都拒绝，HTTP 父任务应先解析最终 URL。没有自动 Chrome 回退；显式更换配置并启动新授权任务时，原失败观测仍保留。

## 可复现比较

所有目标为本机 `httptest` fixture，没有第三方批量扫描、用户生产服务或付费资源。重型构建、测试及浏览器基准均使用 `/tmp/shen-scan-heavy-build.lock`，Go `GOMAXPROCS=2 -p=1`；Rust 构建 jobs=1。

基准按页面交错两引擎并交替先后顺序，每页每种模式 3 次记录；warm 有一次不计入的预热。cold 指新进程启动并建立 CDP，不代表清空 OS 文件缓存。两者请求、页面、视口、并发与观察条件相同：DOMContentLoaded/+400ms 的组合 JS/DOM 窗口，再 load + requestIdleCallback(1s deadline)，并验证像素；Obscura 的资源准备开销包含在捕获内。此比较的 Chrome 基线是本分支保留的兼容路径，不是对旧提交逐字节实现的独立测速。

Local harness 为便于在无 root 主机运行，Chrome 使用 no-sandbox，Obscura 直接启动自有进程，均不走生产 wrapper。**冷启动值不含生产 UID/firewall/二进制摘要 preflight，不能视为生产端到端性能。** TLS fixture 中 Chrome 出现直接 TLS 预连接/证书失败日志，但没有多余 HTTP 进入 handler；这也说明本地 HTTP 计数不能替代 OS 出站边界。

```sh
# 构建固定版本；源目录可重复使用。
PATH=/path/to/rust-1.100.1/bin:$PATH \
  flock /tmp/shen-scan-heavy-build.lock sh deploy/obscura/build.sh \
  /tmp/shen-obscura-build bin/obscura
sh deploy/obscura/verify.sh bin/obscura
cp deploy/obscura/launch.py bin/obscura/launch.py
chmod 0755 bin/obscura/launch.py

# 兼容性、生产缺条件的失败关闭、JSONL、请求/并发/取消/清理。
GOMAXPROCS=2 OBSCURA_TEST_LAUNCHER="$PWD/bin/obscura/launch.py" SCREENSHOT_TRACE=1 \
  flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker test -p=1 \
  -run '^(TestObscuraLocalScreenshot|TestObscuraLocalScreenshotProtocol|TestObscuraLocalRequestBoundary|TestObscuraResourceConcurrency|TestScreenshotQueuedCancellation|TestScreenshotConfigurationFailsClosed)$' -count=1 -v

# 包含普通页面、资源/文档重定向、超时/断连、并发 2、显式重试成本。
GOMAXPROCS=2 OBSCURA_TEST_LAUNCHER="$PWD/bin/obscura/launch.py" \
  SCREENSHOT_BENCH_DIR="$PWD/docs/validation/obscura" \
  flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker test -p=1 \
  -run '^TestScreenshotEngineComparison$' -count=1 -v
```

最终基准运行 **218.99s，通过**，共 123 条样本（108 条单并发、12 条双调用并发、3 条显式引擎重试）。下表单位为毫秒，格式为中位数（最小值–最大值）；每个引擎/模式每页 3 次。完整数合并冷启动与复用两组，共 6 次。

| 页面 | Chrome 冷启动 | Obscura 冷启动 | Chrome 复用 | Obscura 复用 | 完整数 Chrome / Obscura |
|---|---:|---:|---:|---:|---|
| 静态内联 CSS | 1106（1103–1210） | 581（573–597） | 823（777–835） | 498（497–505） | 6/6 / 6/6 |
| 外部 JS + fetch + 定时更新 | 1150（1136–1163） | 592（591–598） | 828（807–851） | 512（511–515） | 6/6 / 6/6 |
| 外链 CSS | 1070（1065–1125） | 595（576–701） | 800（799–818） | 501（498–504） | 6/6 / 6/6 |
| 嵌套 CSS + 背景图 | 1082（1071–1106） | 577（577–590） | 846（813–971） | 512（504–550） | 6/6 / 6/6 |
| 动态 CSS + 嵌套资源 | 1131（1078–1150） | 573（566–608） | 765（760–792） | 502（498–507） | 6/6 / 6/6 |
| CSS 同源重定向 | 1149（1075–1218） | 590（573–683） | 792（758–792） | 512（506–530） | 6/6 / 0/6，Obscura 全部 partial |
| 固定文档 302 | 582（562–606） | 123（106–162） | 255（244–261） | 43（43–44） | 0/6 / 0/6，明确失败 |
| 挂起 HTTP，入口 1 秒超时 | 2290（2261–2300） | 2069（2069–2098） | 2366（2308–2381）* | 2120（2109–2236）* | 0/6 / 0/6，明确失败 |
| HTTP 连接断开 | 625（617–668） | 125（118–126） | 290（274–314） | 42（36–45） | 0/6 / 0/6，明确失败 |

\* 超时会回收进程，因此这些样本实际为 `warm-restarted`，计入了重新启动，不能解读为有效复用。慢页的两引擎每次均实际发出 1 次 HTTP；耗时包含一秒入口 deadline 和 Rod 固有的一秒进程清理等待。正常页请求数依次为 2、4、3、5、5，完全一致；CSS 重定向 Chrome 为 4，Obscura 为 3（阻断目的地），文档重定向与断连均为 1。

前五类普通页面两者均 **30/30 完整且像素断言通过**；包含常见 CSS 重定向后的可截图样本为 **Chrome 36/36、Obscura 30/36（83.3%）**。若包括三类故意失败页，原始完整数为 36/54 和 30/54；这是 fixture 构成，不是互联网网站成功率。Obscura 在已成功的普通页面上更快，但不能用较快返回的失败或内联页面子集代表全场景性能；每格仅 3 次，不据小差异作稳定性结论。

普通页面复用样本的进程树 RSS 中位数：**Chrome 577.1 MiB（574.9–581.8），Obscura 52.1 MiB（51.5–52.9）**。同组探测阶段 CPU 时间差中位数为 0.28 / 0.07 CPU 秒，受下述采样限制，不能等同总 CPU 成本。

调用并发设为 2 时，沿用每 Agent 一个 renderer 的互斥队列；两者均 6/6 完整。单次调用（含排队）中位数为 **Chrome 1335.7 ms、Obscura 772.7 ms**；三对调用中较慢请求分别为 Chrome 1763.4/1924.8/1838.1 ms，Obscura 1053.5/1035.5/1023.9 ms。这不是两个独立浏览器的横向吞吐测试。

对同一 CSS 重定向页面，显式执行“Obscura partial → 关闭/切换 → 新 Chrome 完整截图”的三次本地总耗时为 **3214.8、3310.4、3137.4 ms**，中位数 **3214.8 ms**，合计 **7 次 HTTP**；直接 Chrome 冷启动中位数为 1148.7 ms、4 次 HTTP。此测量包含引擎切换清理，不包含真实 Control 重新派发、人工决策或生产 wrapper 开销；生产没有隐式自动回退。

资源指标是捕获后存活进程树的 RSS 总和、探测阶段累计进程 CPU 时间差，不是峰值/PSS/cgroup 内存；共享页会重复计入。CPU 不包含冷启动，采样间退出的 Chrome 子进程可能遗漏，因此不能据此声称完整 CPU 用量比例；整棵进程树已退出时记 -1，并发 2 的重叠 CPU 样本不用于单次比较。所有原始值、错误、请求数、PNG 大小与摘要在 [samples.json](samples.json)，运行输出在 [benchmark.txt](benchmark.txt)。

人工打开并检查了 Chrome/Obscura 的动态 CSS 截图及 Obscura 的 JS 截图：标题、蓝色页面底色、左上图片、通过嵌套 CSS 加载的第二个红块、JS 异步更新的绿色标记均存在，1280×720 首屏无意外裁剪。五类完整页面通过 PNG 全解码及指定像素断言；相同 RGB 像素占比约 99.80%–99.84%，主要差异是文字栅格化。大面积纯色背景使该比例较高，它不是通用浏览器兼容性指标。

| 证据 | PNG 字节 | SHA-256 |
|---|---:|---|
| [Obscura 动态 CSS](obscura-css-dynamic.png) | 11630 | `28ff245f65b035a03c69cd98d204c69847b88fc3abf54fb59912ed06977a39ab` |
| [Chrome 动态 CSS](chrome-css-dynamic.png) | 10623 | `5cbd3e4e464bb141e55129bf9ddef64eac9ecaa5b626c8da1bf0d7ce7e8951ed` |
| [Obscura JS 完成](obscura-js.png) | 11512 | `3de04d865f78942de0db3cd0891cd7e20f049fa87ae6925e45c2ea37b7c1bfef` |

其他 static/external-css/nested/js 产物保存在同目录。`obscura-css-redirect.png` 是明确 partial 的保留图，不计为成功；其有效 PNG 并不代表 CSS 已加载完整。

## 检查与未验证边界

| 检查 | 实际结果 |
|---|---|
| 固定 release 构建 | `deploy/obscura/build.sh` 成功；`verify.sh`、源码补丁摘要、版本和二进制摘要一致。 |
| 原生拦截回归 | release nextest 定向 **3/3 通过**（225 项未选中），覆盖原有 parser script Fulfill、pattern 匹配和新增 stylesheet/import Fulfill/Fail；[日志](native-focused.txt)。 |
| 上游本地 obstacle | **33/33 通过，退出码 0**；使用最终自建可执行文件运行固定 companion revision，检查其 JS/DOM/提取能力，非生产 Fetch 通道或截图基准；[结果](obstacle.json)。 |
| Go 本地引擎兼容性 | 最终一轮 **46.993s，通过**；含尺寸/字节上限、同源与 Host/SNI、外链/动态/嵌套 CSS、显式 partial、单独截图 JSONL 和 EOF；[日志](compatibility.txt)。 |
| 请求并发与取消 | 两引擎资源请求峰值均为 **4**，16 个资源中 5 次请求、12 次阻断，HTTP/admission/结果计数一致；排队取消无 HTTP，挂起 HTTP 和已运行无限 JS 都终止并清理 PID/profile，检查后无自有 Obscura 后代进程残留。 |
| Agent / Control / helper | 引擎环境透传与凭据排除、PNG/缩略图、数据库鉴权服务测试通过；helper 非生产隔离测试与 Agent/helper 编译通过；[记录](go-validation.txt)。最终基准产物再次通过专用临时 PostgreSQL 验证；[最终记录](artifact-serving.txt)。 |
| 部署适配器 | Python 标准库测试 **2/2 通过**，检查退出码、ready 文件清理、固定资源准备环境和非法监听参数；相关 shell 脚本 `sh -n` 通过。 |

Go 文件格式检查通过；`git diff --cached --check` 仅对原样保存的 unified diff 补丁报告 5 行空白上下文的前导空格，其余文件检查通过。补丁保留 `git diff --binary HEAD` 的原始字节，以便 build.sh 对固定摘要和源码改动逐字节验证。

上游全量 nextest 按其 AGENTS 要求启动过，但在 release test 编译约 26 分钟后，依协调者要求停止自有进程组，保留缓存并释放共享锁给其他 reviewer；尚未进入全量测试执行。定向 3 项已通过，没有将全量结果记为通过。可在不争用审核资源时用 `cargo nextest run --locked --release --features render --no-fail-fast --test-threads 1` 续跑。

定向 Rust 与存储验证复现命令如下。PostgreSQL 必须指向专用临时测试数据库；本次使用 PostgreSQL 16.2 的 `initdb`/`pg_ctl` 创建并关闭独立实例。

```sh
(
cd /tmp/shen-obscura-build
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 OBSCURA_VERSION=0.2.8-shen.1 \
  flock /tmp/shen-scan-heavy-build.lock cargo nextest run --locked --release \
  --features render -p obscura-browser --test-threads 1 \
  -E 'test(stylesheet_interception_fulfills_imports_and_fails_before_transport) | test(parser_scripts_execute_fulfilled_bodies_before_transport) | test(fetch_interception_patterns_do_not_block_parser_scripts)'
)

# 在 shen-scan 仓库根目录，设置专用测试数据库连接后执行。
: "${CONTROL_TEST_DATABASE_URL:?must point to a dedicated temporary test database}"
GOMAXPROCS=2 flock /tmp/shen-scan-heavy-build.lock go test -p=1 \
  ./internal/agent ./internal/control \
  -run '^(TestScreenshotEngineReachesHelperAndCapabilityQuery|TestScreenshotRendererArtifacts|TestPostgresScreenshotArtifactServing)$' -count=1 -v
GOMAXPROCS=2 flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker test -p=1 ./... \
  -skip '^(TestBrowserCanonicalNavigationURL|TestBrowserControlledExecution|TestBrowserDenyProxyWithoutFetch|TestBrowserProtocolRecollection|TestBrowserWholeSelectedCFF|TestBrowserScreenshotModes|TestBrowserScreenshotOtherFavicon)$' -count=1
GOMAXPROCS=2 flock /tmp/shen-scan-heavy-build.lock go build -p=1 -o /tmp/scan-agent ./cmd/agent
GOMAXPROCS=2 flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker build -p=1 -o /tmp/web-probe-worker .
python3 -B deploy/obscura/test_launch.py
```

上述 helper 普通测试显式排除了依赖生产 Chrome 隔离的 7 项；新的本地引擎测试由前文命令单独启用。它们不代表这些生产用例已通过。

上游 obstacle 使用 [obscura-benchmark](https://github.com/h4ckf0r0day/obscura-benchmark/tree/2d7bc304fbb7ebefc44f770938192e3cede87dbd) 提交 `2d7bc304fbb7ebefc44f770938192e3cede87dbd`，仅运行其本地 33 项 fixture（每项默认等待 3 秒），命令为：

```sh
# 已将 companion repo checkout 到上述固定提交。
OBSCURA_BIN="$PWD/bin/obscura/obscura" \
  flock /tmp/shen-scan-heavy-build.lock python3 \
  /tmp/shen-obscura-benchmark/obstacle-course/run.py --runs 1 --warmup 0 --json
```

- 已在独立 PostgreSQL 16.2 临时数据库验证：重复存储保持同一截图 ID、真实 PNG/缩略图可解码、无 token=401、鉴权原图/缩略图=200 且 private/no-store、父 attempt 过期后=404。数据库为本任务创建并关闭。
- 本机没有 root/sudo 免密能力，真实系统安装、UID/iptables/ip6tables、生产 wrapper 启动及 OS 逃逸否定检查没有运行。`--capabilities` 真实输出 browser_ready=false；未放宽任何隔离要求。新增的独立 `TestObscuraProductionIsolation` 只能在准备好的 root 主机显式运行。
- 未做公网样本站点、完整浏览器 Web API/CSS/字体/视频/WebGL 兼容性认证或生产长期负载/OOM 压测。截图仅说明当前有限观察窗口；晚于窗口的内容不保证包含。
- 图片组件与接口未变，仅将 Worker 页三处 Chrome 固定文案改为通用渲染器名称，已追踪显示链路并验证服务端真实图片契约；没有启动完整 Control/Agent/前端应用做人工 UI 端到端验收。完整多扫描器 release 包依赖其他工作项的 Masscan/Nuclei/httpx 产物，不能把单个 Obscura 部署产物验证写成整包生产部署成功。
- 共享前端文件仅修改 `web/src/Workers.tsx:65`、`:77`、`:91` 的三个字符串（资源名称、RSS 提示、能力名称）。后续集成应逐处保留这些文案，不以本分支整份文件覆盖登录修复 `966a572ffcb3a80d396a5cfc0c5216d817c1b349` 的 `usePageActive`、取消与凭据表单逻辑。

默认建议仍为 Chrome。Obscura 的普通同源 CSS 页面已能在受控通道正常截图，作为可配置候选有实测依据；是否改为默认应由协调者结合本报告、资源重定向限制及生产隔离验收决定。完整安装、选择、回滚及限制见 [部署说明](../../../deploy/obscura/README.md)。
