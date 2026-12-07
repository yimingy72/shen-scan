# 浏览器 HTTPS 升级、WAF 静态取证与结果原因

日期：2026-12-07。分支：`feat/browser-https-waf-ui`。本次是正确性与可解释性修复，没有性能提升宣称。

## 实现与安全边界

- Helper 与 Control 共用 `webevidence.BrowserURLAllowed`：同主机、同端口保持原策略；仅初始 HTTP 可升级为相同端口的 HTTPS，或默认 80→443。主机大小写与 IP 表示规范化比较，拒绝第三方主机、其他端口、URL 用户信息及无效端口。
- 实际拨号始终使用经 Agent 校验的同一 `ConnectIP`，仅端口按上述策略改变。域名 SNI 规范化；纯 IP 遵守 Go TLS 的 IP/SNI 行为。保留 `InsecureSkipVerify` 与 TLS 1.0 最低版本，证书不可信不会单独阻止取证。
- HTTPS 锁在接受升级时单调建立，随后 HTTP 请求和 HTTP 文档 origin 均不可重新准入。浏览器 Fetch、Go 拨号、Agent 回环准入、Control 合并证据各自保留检查。所有真实 HTTP 请求仍经过现有许可传输，按实际固定 IP 计费，逻辑请求序号在续期中不变。
- 初始 HTTP 重定向由受控 Go 通道解析，再将最终文档 URL 与完整响应提供给明确选择的浏览器。因此 Obscura 不再把已 fulfill 的 3xx 正文误当截图；运行中其他 Obscura 重定向限制没有被隐式放宽，也没有切换引擎。
- 重定向的 fragment 保留在浏览器文档中，实际 HTTP 请求与准入 URL 不携带 fragment；不会为复用 seed 再多请求一次。跳转次数上限仍输出明确的 `document_redirect_limit` 阻断记录。
- `browser.waf` 提供 `waf_vendor`、`waf_challenge`、`blocked_by_waf`、识别信号、原始响应 HTML 与静态 DOM 的摘要和截断标记。普通 CDN 200、独立 Turnstile 登录组件、普通 403/429/503 不单独当作 WAF 挑战。
- 原始响应预览按原始字节保存，JSON 使用 Base64，非 UTF-8 内容也不会被文本序列化改写；DOM 预览在 UTF-8 字符边界截断。明确的 WAF 头即使伴随非 HTML 响应仍保留拦截标记，并如实说明未渲染。
- 惰性渲染前抑制的外部脚本引用带 `source: static-declaration`，与真实 Fetch/网络事件区分；不会把 HTML 中的引用数当作实际 HTTP 请求数。
- 确认拦截后只做静态证据渲染：脚本与内嵌文档转成惰性内容，移除事件处理器与自动 Refresh；原始响应独立保存，不把惰性 DOM 伪称原始 HTTP 字节。第三方脚本继续记录 `outside_fixed_origin`，同源挑战脚本、XHR 与后续导航停止。无点击、求解、验证等待、轮询或任何绕过逻辑。原始响应与 DOM 各最多预览 64 KiB，摘要针对完整内容。
- 挑战结果返回 `waf-blocked`，保持部分覆盖，保留拦截页 WebP，禁止将该页的 JS 空观测当作完整产品识别结果。此类页面不复用静态截图缓存。
- Control 调度允许相同受控升级；合并逐条检查固定 IP、Host、端口与 HTTPS 锁，保留 WAF、跨站、降级及截止时间语义。原任务/attempt/父证据绑定保持原样。
- 列表、HTTP 行展开区与详情抽屉直接展示 WAF、跳转目标、非 HTML、内存准入、超时、预算、降级、无有效响应等原因；主动指纹、JS/DOM 与截图分别解释。WAF 未保存图片时不会显示“已截留截图”。

## 真实浏览器定向验证

使用 Go 1.26.0 构建独立 Web helper 测试；根包使用 Go 1.25.3。所有 Go 验证均 `GOMAXPROCS=1`、`-p=1`、`-race -count=1`，没有启动全仓重测试。Chrome 通过 PATH 发现，Obscura 使用既有 `OBSCURA_TEST_LAUNCHER` 自有本地入口。

| 用例（两种后端分别执行） | 目标 HTTP / 许可 | 保存的 WebP |
| --- | --- | --- |
| 自签名 TLS 1.3 | 1 / 1 | Chrome 5172 B；Obscura 9928 B |
| 过期证书 TLS 1.2 | 1 / 1 | 同上 |
| SAN 不匹配 TLS 1.1 | 1 / 1 | 同上 |
| 自签名 TLS 1.0 | 1 / 1 | 同上 |
| 未认证 401（Basic 认证提示） | 1 / 1 | 同上；仅保存未认证页，没有提供认证信息 |
| 纯 IP、自签名 TLS 1.3 | 1 / 1 | 同上；SNI 不发送 IP 字面量 |
| HTTP→相同端口自签名 HTTPS | 2 / 2 | 同上；保留两次真实事务与文档 fragment |
| 跨主机 302 与 HTTPS→HTTP 302 | 各 1 / 1 | 不保存假截图；目标外服务器命中 0 |
| Cloudflare 403 静态拦截页 | 1 / 1 | Chrome 4152 B；Obscura 6402 B；外部与验证接口命中均 0 |

每张图片均实际写入临时 `.webp`，重新读取、校验字节与 SHA-256、解码并检查 1280×720 尺寸和背景像素，排除仅有非空字节或白屏的假通过。证书夹具独立验证不受系统信任；将自签名证书加入测试根后，过期与 SAN 错误仍独立失败。WAF 回归还检查内联脚本、事件处理器、内嵌文档均未设置执行标记，原始响应保留而静态 DOM 中没有可执行 script 节点。

永久测试入口：

```sh
cd cmd/web-probe-worker
GOMAXPROCS=1 go test -p=1 -race -count=1 -v -run '^Test(Browser(UpgradeOriginsAndHTTPSLock|TLSCertificatesAndUpgradeScreenshots|RedirectSafetyRealRequests|WAF.*|CrossOrigin3xxSeedNotApplicable|FulfillEmptyAndBinaryBodies|HTTPRefreshOwnedLocal)|Chrome(SameOriginRedirectsAndSPARouting|ConcurrencyQueueNoDroppedResources|WholeCFFNoFalsePartialOnNormal404))$' .
```

根模块的 `internal/webevidence` 定向 race 覆盖升级范围、WAF 分类与渲染准入；`internal/agent` 覆盖浏览器许可续期、普通槽保留及截图证据；`internal/control` 覆盖调度升级与合并网络范围，包括第三方、变更 IP/Host/端口、降级及越界 WAF 证据的拒绝。前端 `npm run build` 和 `npm test` 覆盖可见原因、保留/缺失截图的区别以及已有认证与图片读取行为。

记录的前端测试结果为 24 通过、0 失败、0 skip；构建与 TypeScript 检查通过，保留已有的大 bundle 提示。浏览器扩展回归另外覆盖同源 302、meta/JS 导航、SPA、跳数上限、并发资源队列、完整 CFF 的普通 404、HTTP Refresh、XHTML 隔离、静态缓存与编码边界。

最终定向命令的实际包结果如下（不是全包/全仓测试结论；Control 的 PG skip 另列于下节）：

```text
ok  scanplatform/internal/webevidence  1.353s
ok  scanplatform/internal/agent        3.616s
ok  scanplatform/internal/control      1.161s
ok  scanplatform/webprobe            123.742s
```

补充静态声明来源标记后，WAF/fulfill 专项再次以 race、`-count=1` 通过（`scanplatform/webprobe 8.401s`），共享证据包全包 race 通过（`1.201s`）；前端原因专项复验 4/4 通过。

## 失败记录与验证限制

- CSP 与 CDP 禁脚本在固定 Obscura 版本上不能独立提供保证；失败实验已保留为根目录 `IMPOSSIBLE.md` 的 `BROWSER-WAF-SCRIPT-001`，最终采用惰性静态表示，而非假报该引擎实现已修复。
- 一轮验证遇到主机内存与 swap 几乎耗尽，Chrome 在目标请求数和许可数均为 0 时超时；该次不记为通过。资源恢复后重新执行定向验证。
- 默认 80/443 已有监听且当前非特权用户不能绑定这两个端口，真实升级截图使用双协议共用回环临时端口；80→443 的 URL、拨号范围、文档 origin 与单调锁有永久策略测试，不能把同端口实测写成 80→443 真实网络实测。
- 自有本地浏览器入口不等同生产 root/UID/firewall 预检。纯 IP 的 Chrome 夹具曾记录额外原生 TLS 预连接的证书拒绝日志；HTTP=1 不是原生连接=1 的证明。生产 deny proxy 与 OS 出站守卫保持原样，本次没有声称生产隔离验证通过。
- 未设置 `CONTROL_TEST_DATABASE_URL`，以下 PostgreSQL 用例实际 skip：`TestPostgresRenderReuseSourceFences`、`TestPostgresBrowserUnsupportedRulesAndCrossOriginNotApplicable`、`TestPostgresBrowserPhaseMergeBudgetAndFence` 的全部子场景（含新增 `waf-blocked`）。因此 Control 的真实数据库合并/图片落库和父 attempt 围栏仍须在具备数据库的集成环境复验。
- 以下七组需要生产隔离 launcher 的既有浏览器集成测试本次未执行，未削弱其非 root/缺依赖守卫：`TestBrowserControlledExecution`、`TestBrowserDenyProxyWithoutFetch`、`TestBrowserProtocolRecollection`、`TestBrowserWholeSelectedCFF`、`TestBrowserScreenshotModes`、`TestBrowserScreenshotOtherFavicon`、`TestBrowserCanonicalNavigationURL`。
- 没有扫描云端或其他外部目标；没有运行性能基线、全仓 race 或其他独立 helper 的全量测试，故没有性能、全仓正确性或真实云端验收结论。运行日志与临时产物留在忽略目录，测试临时图片随测试自动清理。
