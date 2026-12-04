# 工作项47：HTTPS producer 合同修复

作者会话实际配置：Codex / `gpt-6.1-sol` / `max`，见本机 `.cache/https-producer-contract/model-config.json`。未使用子代理。实现固定提交为 `ca1936c1fbaa1e8b959003af9958fc1b281c1966`，tree `b174193c1d77c0802707719aa2c374b492e99e0e`，唯一父提交为正式基线 `e9b08f2abd503bbb41724206e497540ba6e86e2a` / tree `dc65072d9c717f5bcc1a79f973076a32e89abb7c`。后续本报告/复验探针为独立文档提交；最终封存身份另见本机交付清单。

**本地候选验证已完成，可交独立审核。** C1/C2保留在独立提交ca1936c1；协调者授权追加的既有SDK race修复为aca7c406。真实新产品树完整helper race、三种limiter构造/取消/退出、必要真实helper/Agent/Control/PG许可对账均通过。原磁盘中断、PG容量失败、旧SDK race及夹具错误保持原件和原退出码，未改写为通过。

## 修复边界

独立调查原件只读复用：`/var/lib/orca/orca/workspaces/shen-scan/service-tail-review/review-evidence/active-https-contract/REPORT.md` 与 `AUTHOR_HANDOFF.md`。当前原 UI 分支 `yimingy72/results-terminal-refresh-fix` 保持 `961a0b88018a18ddf7c1bea452e6668b7d61e566` / tree `c22aa9f0de38408499354bb5db9165114e86e6b4`。旧 service/HTTP 分支未改写。新实现仅在 `yimingy72/https-producer-contract-fix`，没有混入 UI。开始时工作树干净；4621 个原有证据文件逐个 SHA256 清单及所有原分支引用保存于 `.cache/https-producer-contract/preserved.json`，阶段复核为 0 文件变化、0 原引用变化。

- **C1：** `internal/agent/web_full.go` 在主 probe 验证后，以 `probe.Response.URL` 的终点构造后续 active 的 EntryURL、Host、SNI 与新 admission。HTTPS 终点的新 admission 从 HTTPS 状态开始，跨 segment 也不重置为原 HTTP。`webAdmissionLimit.permitPort` 只供此可信本地调用保留原分配端口；执行 HTTPS443 仍按原 HTTP80 计费。原 `ExecutionIdentity.EntryURL`、可信 assignment、ConnectIP、中央预算不变。active 返回的每条响应在合并匹配或错误/partial 上传前，核验固定 IP 和已验证终点的严格 origin；不把不合法 active 证据送到 Control。
- **C2：** full 输入边界恢复可信 endpoint 原有的显式端口，包含隐式 IP:80 assignment 的 `:80`；没有全局修改 PoC canonicalizer。`AlternateScheme` 仍只来自 `ep.URL == ""`。对可信隐式根 HTTP80，full helper 将保留端口的 authority 交 SDK，使用其端口选择从 HTTP80 开始；HTTP400 可以在同端口确认 HTTPS80，普通 HTTP80 可直接成功。probe InputURL 与原 identity 仍保留原 HTTP URL。SDK 的无链默认端口重试在 RoundTrip、许可和拨号前被拒绝；真实 HTTP80→HTTPS443 Location 链保持可用。
- **必要拨号边界：** 删除将「拨到80」一概视为 HTTP 降级的判断。实际 scheme 的 HTTPS 单调锁仍在 RoundTrip 入口、admission 和结果边界执行；TLS80 可以真实连接，HTTPS 后的 HTTP 目的地不获得新事务。
- **有效内联 PNG 的相邻合同：** 有效 2×2 PNG 的旧基线对照确认了来源仍写原 HTTP URL 的问题，发生在 active 之前的 Agent 验证，并非新增一条现场422归因。helper 现在将内联图标的 URL、Host、ConnectIP、ObservedAt 绑定实际主响应，保留 `inline-favicon-data-url`、原 PNG 字节与 SHA，StatusCode 仍为0，不虚构图标网络事务。没有改浏览器架构或放松 Agent/Control 的 HTTPS 条件。

最初producer修复触点为四个产品文件：`internal/agent/web_full.go`、`internal/agent/http_budget.go`、`internal/agent/web_probe.go`、`cmd/web-probe-worker/full.go`。三个现有测试文件留下 active admission 原端口映射、严格 origin/IP、TLS80 与无链跨端口拦截、真实 helper 有效 PNG 的持久回归。没有新依赖/产品抽象，没有修改 Nuclei、Control 验证、认证、UI、隔离、内存/并发阈值。

协调者核读原栈及四行提案后，已明确授权追加既有SDK race最小修复。独立追加提交 `aca7c406428451895fcef90783488e6c4b000e2e` / tree `44890313ebb92e62172149dca291a466bdeaf236` 的父提交仍为 ca1936c1，保留前述 producer 提交。它仅把 `third_party/httpx/runner/runner.go` 的limiter字段保留为指针、三处构造去解引用；新增 `runner/limiter_test.go` 检查每分钟优先级、每秒和无限的原限额、Take、取消后Close。该构造测试不联网，不代替真实中央许可对账。没有SDK升级、依赖更新、限流重构或阈值变化。容量实核后已在真实产品树完成完整helper/SDK构造race、新helper构建及五例必要真实链复验（17次请求/17个真正授权），没有把先前overlay通过冒充真实提交通过。

## 已通过的真实链路

本机证据根目录为 `/var/lib/orca/orca/workspaces/shen-scan/scan-strategy-tail-fix/.cache/https-producer-contract/`。`baseline/` 为修改前精确 e9 的十例；`candidate/` 为修复后的十四例。每例均有真实 helper 子进程、Agent 注册/claim、本地 admission、带鉴权的 Control permit/batch、独立 PostgreSQL 计费/资产/complete/release。`granted=true` 原体与批次前数据库计数、实际请求逐项核对；没有把 API200 或 receipt seq 当成授权数。

| 场景 | e9 hits / true grants | 候选 hits / true grants | 批次与观察 |
| --- | ---: | ---: | --- |
| 未升级 HTTP | 3 / 3 | 3 / 3 | 均200；active仍为HTTP |
| 同端口升级后 active 直接200 | 4 / 4 | 4 / 4 | e9为422；候选200、HTTPS active |
| 同端口升级后 active302 | 4 / 4 | 5 / 5 | e9为422且HTTPS目的地0请求；候选HTTPS302→HTTPS200 |
| 原生 HTTPS | 3 / 3 | 3 / 3 | 均200 |
| 主导航 HTTPS→HTTP | 2 / 2 | 2 / 2 | 均200，保留HTTPS302；降级目的地0请求 |
| 隐式非默认同端口 TLS | 2 / 2 | 2 / 2 | 均200，同端口TLS确认 |
| 隐式80、443有独立TLS服务 | 2 / 2 | 2 / 2 | e9仅探HTTPS443、422；候选仅HTTP80、200 |
| 显式 HTTP80 | 3 / 3 | 3 / 3 | 均200，原HTTP80事务保留 |
| 80→443升级后 active直接 | 4 / 4 | 4 / 4 | e9为422；候选200、按原80计费 |
| active HTTPS302→HTTP | 4 / 4 | 4 / 4 | 两个checkpoint均200；第一段failed/partial，后段整规则重试；HTTP目的地0请求 |
| 80→443升级后 active302 | — | 5 / 5 | HTTPS302→HTTPS200，仍按80计费 |
| 隐式真实 TLS80 | — | 3 / 3 | HTTP80 400→真实HTTPS80 200及图标；未访问443 |
| 隐式仅普通 HTTP80 | — | 2 / 2 | 纯HTTP listener；未访问443 |
| 主升级后的有效内联PNG | — | 3 / 3 | 主HTTP302→HTTPS200 + HTTPS active；图标无额外网络请求 |
| **合计** | **31 / 31** | **45 / 45** | 字段审计均通过 |

旧 C1/C2 的原始本地拒收 body 保留于 `baseline/*/batch-0.json`、`evidence-0.json` 和 `batch-0-response.txt`；所有失败均 attempt1、一次永久422、无 accepted batch/assets、lease/rate释放。候选十四例均 attempt1，资产按work key upsert为1；active 降级例有两个真正接收的checkpoint，第一条失败诊断未改成成功。

`candidate/field-audit.json` 将主响应、attempt、网络图标、active 的 URL/status/headers/observed_at/body SHA 与 fixture 原事务及 IPC/压缩上传对齐，核对固定IP、原端口、可信显式/隐式来源、active EntryURL/Host/SNI。有效内联 PNG 从主响应 data URL 解码，逐块验证 PNG CRC、IHDR/IEND、压缩像素数据和 SHA，字节另存 `candidate/upgrade_inline_png/inline-icon.png`；Go fixture 同时使用 `image/png` 编码/解码。它不是此前8字节测试体。

`inline-before/` 使用 e9 的产品 overlay 与旧真实 helper，单独验证相同有效 PNG 的旧合同拒绝：主HTTP→HTTPS两次实际请求/两次真实授权，Agent 输出 StatusCode0/Outcome=error，错误为 `full web helper downgraded from https to http`，active未执行。Control正确接受失败诊断，任务completed不代表成功的Web观察；没有把该条当成被Control拒收的第三种422。

容量失败整轮中额外增加的 `upgrade_default_inline_png` 与 `upgrade_default_main_downgrade` 子例本身均为 attempt1、接收200、各3次实际请求/3个真实授权，随后仅做低写入的原体审计，见 `final/field-audit-additional.json` 与 `additional-cases-field-audit.log`，exit0。前者在真实80→443主链后保留合法PNG来源、HTTPS active；后者保留升级后主HTTPS302和降级拦截，HTTP `/forbidden` 实际0请求。这不改变包含其它失败子例的整轮exit1结论。

### 夹具边界

80/443、PG、Control、Agent 均在自建 user/network namespace 内运行，只有lo、routes=[]。仅自己测试服务启用已有 allow-private；默认 guard 拒绝loopback以及 opt-in 仍拒绝 metadata/documentation/unspecified 地址均有断言。原生产 guard 未改。

隐式任务仅在自己 queued、未claim 的 endpoint 上把显式 fixture URL 换成无URL的 `{ip,port,work_key}`，模拟 service-derived assignment。之后真实 claim、identity、progress、permit和结果不改写；该 seam 在探针和 claim JSON 中明确可见。TLS80 fixture 对明文返回400、对TLS进行真实握手并服务200；HTTP80-only fixture使用纯HTTP listener。443并列服务用于证明未被无链协议探测访问，不是将宿主80/443映射为测试流量。

只使用一个受控 active 规则与有效 CFF，JSDOM/screenshot=false；没有执行浏览器、漏洞或公网扫描。永久422收尾回归使用已有 `TestReportingPermanentRejectionReleasesExecution`，batch/complete各一次拒收、立即非重试释放，无固定body重试恢复。

## 命令、来源与未通过项

完整命令/退出码/UTC/cwd/env索引：`.cache/https-producer-contract/command-index.json`；原件为各阶段的 `commands.jsonl` 与同名日志。根模块Go1.25.3为 `/var/lib/orca/.local/go/bin/go`，helper使用缓存Go1.26.0 `/tmp/shen-tools/go/bin/go`；`GOTOOLCHAIN=local GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB GOPROXY=off GOSUMDB=off`。重构建串行经 `flock --close /tmp/shen-scan-heavy-build.lock`；PG未继承锁，namespace wrapper在finally停PG。

| 命令记录 | exit | 结论 |
| --- | ---: | --- |
| baseline `init-pg` | 0 | 自有PG初始化 |
| baseline `baseline-ten-cases` / `baseline-audit` | 0 / 0 | 旧十例31/31，旧失败body保全 |
| candidate `build-web-helper` | 0 | 真实候选helper，固定代码前同一源码构建 |
| candidate `candidate-matrix-v1` / `candidate-field-audit-v1` | 0 / 0 | 十四例45/45，逐事务审计 |
| inline-before `inline-valid-png-baseline` | 0 | 有效PNG旧错误被明确断言，无active |
| candidate `agent-contract-tests-verified` | 0 | 真实helper、导航/PNG/身份/预算/永久422 |
| candidate `helper-contract-tests` | 0 | 全部 `^TestFull`，包括真实TLS、协议/资源/重试/降级 |
| candidate `agent-contract-race` | 0 | Agent/admission有界相关race，无skip |
| final `helper-contract-race` | 130 | **未通过**；磁盘降至83MiB时停止冷编译，未执行测试 |
| final `helper-race-compile-plan` | 0 | 仅dry-run，仍有392包编译；**不是race通过** |
| final `final-control-pg-race` | 1 | **整轮未通过**；见下方原始失败说明 |
| final `additional-cases-field-audit` | 0 | 只读审计上述额外两例，6/6，未重跑网络/PG |
| recovered `recovered-control-pg-race` / `recovered-png-field-audit` | 0 / 0 | 只补原未通过的PNG attempt1与真实PG checkpoint race；PNG 3/3逐字段对账 |
| recovered `root-build` | 1 | 命令误用不存在的 `cmd/control`，未计构建通过 |
| recovered `root-build-verified` / `entry-build` | 0 / 0 | Go1.25.3 Agent/Control包与实际 `cmd/agent`、`cmd/server` 入口构建 |
| recovered `helper-contract-race-complete` | 1 | 完整执行后发现SDK已有ratelimiter复制竞争，不能计为通过 |
| recovered `baseline-sdk-race` | 1 | e9产品overlay，同一旧favicon测试有界count10亦复现同栈竞争 |
| recovered `sdk-race-proposal-overlay` | 0 | 只在提案overlay中采用四行指针修复，完整helper race通过；**不等于ca候选race通过** |
| post-sdk `product-helper-sdk-race` | 0 | 真实aca7c406产品树的全部Full测试与三种SDK构造race，无skip |
| post-sdk `product-helper-build` | 0 | 新产品Go1.26真实helper构建 |
| post-sdk `product-helper-pg-contract` / `product-pg-field-audit` | 0 / 0 | 五例真实helper/Agent/Control/PG，17请求/17真授权；逐事务审计 |

候选 web helper SHA256 `bdaaaaa81397238db845a9de63614389fd93d2399e99a6b4f88853c8bc1a0d07`，fingerprint helper SHA256 `a0b1b74602d49e1274e1f1d02d9f164809d354cfa6c0d1db3281554dc2394026`。后者复用独立调查原件的未修改helper；fingerprint源码及其相关依赖未变。Go build info、源blob、逐文件SHA和实际路径见 `source-and-binaries.json`。编译时VCS为e9+modified，helper的full.go字节对应ca1936c1的固定blob；不将该旧VCS标志误称为已经从干净ca提交重新构建。

SDK追加后的新web helper为 `post-sdk/web-probe-worker`，SHA256 `b24586e39fca928bca9750ef4e20dbb32e931cf6de27017bd91a93707d0a6de4`，源码/模块/Go build info及逐文件blob见 `source-and-binaries-post-sdk.json`，VCS revision为aca7c406（未跟踪报告造成modified标记，全部产品源码与固定提交blob核对）。五个必要复验场景为：真实80→443后的HTTPS active302链5/5；隐式HTTP400→TLS80及图标3/3；纯HTTP80 listener2/2；active真正降级拦截与整规则重试4/4；80→443主链后有效内联PNG与active3/3。原始14例45/45及额外6/6并未因容量恢复整套重复。新SDK不改变实际请求/中央许可计费、固定IP、原分配端口或失败诊断；所有五例attempt1、资产1、DB lease/rate已释放，无panic或限额放宽。

最后PNG场景的测试观察DB已completed后取消Agent，碰到完成API响应送达前的取消窗口：原始日志保留 `complete ... context canceled` 和随后 `release 409 task execution is stale`。原API事件明确记录 `/batches`=200、`/complete`=200及真实completion_id、后置`/release`=409，DB终态completed且lease/rate为空；该警告没有被删掉，也没有被描述为所有release API均200。它未改变所审查的主响应/图标/active、预算或完成fence结果。

以下失败原件保留，不计为通过：

1. 首次适配探针的 Python `-c` 引号造成 SyntaxError，未改产品/夹具；随后另存 `adapt.py` 完成适配。
2. `candidate/agent-contract-tests.log` exit1：新单元夹具复用旧 admission ID，逻辑请求序号1因此正确拒绝URL变化；同时错设 helper 环境变量导致两项真实helper测试skip。改为新的 active ID，使用实际 `TEST_WEB_PROBE_BINARY` 后独立运行 exit0、无skip；没有改产品来放行该夹具冲突。
3. 完整 helper race 冷编译消耗磁盘，已SIGINT为exit130；记录/可再生产物清单在 `disk-pressure.json`。只删除确认属于该次进程且已退出的 `/tmp/go-build2084338530` 临时目录，未删共享Go cache、历史二进制或他人产物。
4. `final/final-control-pg-race.log` 中内联PNG一例在执行前被原资源保护释放，attempt2才执行，因矩阵要求attempt1而失败；没有据此断言产品PNG回归或修改阈值。稍后的 `TestPostgresHTTPFullCheckpointClaimBudgetAndFence` 确实得 `SQLSTATE 53100`、`No space left on device`，checkpoint返回500，整轮exit1。已保留成功/失败子例和所有body，不把整轮算通过。
5. 上述final命令的正则额外选中了独立的 `TestFullHTTPRealNavigationEvidence` 文件加载器，未提供其专用目录因此skip；本次实际网络导航/Agent与PG真实链已经分别运行。后续精确复验将避免这个无关loader，也不会将skip称为集成通过。
6. 恢复后的第一条root构建命令误将Control入口写为不存在的 `cmd/control`，exit1；保留原日志，随后实际Agent/Control包与 `cmd/server` 入口构建exit0，未修改产品或把错误命令计通过。
7. 容量恢复后的完整helper race已实际执行，但在未修改的 `third_party/httpx/runner/runner.go:426` 复制 `*ratelimit.NewUnlimited(...)` 时，读取结构与新启动的 `Limiter.run` 对atomic字段写入竞争。e9 full.go产品overlay的同一既有 `TestFullRunnerBlockedFaviconKeepsNavigation` 有界count10也得到exit1、同一栈；SDK源blob与e9完全相同，见 `recovered/sdk-race-identity.json`。新增TLS80与跨端口边界测试在完整race里通过；不能因此把整个helper race写为通过。最小建议为SDK的limiter字段保留指针、三处构造去掉解引用，共四行，另存 `recovered/sdk-race-proposal.patch`，在该调查阶段尚未修改产品SDK。此项扩大最初四文件边界，随后经协调者明确批准作为独立追加提交处理。

该四行提案另有仅overlay的完整 `^TestFull` race 验证：`recovered/sdk-race-proposal-overlay.log` exit0、无skip，Go测试29.478s；磁盘最小余量1,887,154,176字节，自有临时目录已回收。所有 limiter 使用点均为既有 `Take`/`Stop` 指针方法，不改任何速率、并发、预算或容量阈值；该次实验当时只应用提案overlay，未用其结果替换ca候选的race失败；真实产品追加和复验另记于post-sdk阶段。

## 容量恢复后的有界复验

- 完整helper race已在真实产品SDK树通过，三种limiter构造路径的原限额和优先级、Take、取消后Close均通过；exit130、ca原完整race失败、e9同栈对照和提案overlay分别保留。
- 上轮容量/attempt断言失败的PNG子例，以及独立PG checkpoint合同均已补验：精确正则只选两项，race无skip，PNG为attempt1、3次实际请求/3个真实授权，checkpoint保留固定deadline、累计grants=3、重放/fence/完成收据断言。新增的80→443有效PNG和主降级对照已低写入审计完整body/字段；已有十四例45/45未整套重复。
- 必要Agent/Control实际入口构建已通过。恢复后的每阶段df、最小余量、自有明确命名 `GOTMPDIR` 与退出后回收见 `.cache/https-producer-contract/*-resources.json`；300MiB为本轮停止大型写入下限，未改任何产品容量guard。本轮实际最小余量均大于300MiB；最终保全/清理及交付身份保存于DELIVERY.json。

持久真实链探针为相邻 `contract_probe_test.go.txt`，源自调查原件的测试专用新增文件，overlay不替换产品函数；运行前另写 overlay 的 `Replace` 指向当前仓库 `internal/control/author_https_contract_test.go` 和该探针副本，设置 `ACTIVE_REVIEW_DIR` 为自己的产物目录、`ACTIVE_REVIEW_CASES` 为所需有界子例。需要真实 helper、有效规则 `bundle.json`、tap、独立PG与原私有目标显式opt-in；不得伪造授权或以validator测试替代真实链。当前本机 `.cache/.../{baseline,candidate,final}/` 中对应脚本、overlay、bundle、IPC均已保全，可只读复用另存适配。测试源的正常Go单元回归也在实现提交内。

## 交付边界

最终文档提交只增加本报告及持久探针，产品树与已验证aca7c406一致；最终固定HEAD/tree、父链、逐文件blob/SHA、4621原文件及原引用复核、无自有PG/helper/namespace/临时构建目录、锁可获取与实际df，见本机 `.cache/https-producer-contract/DELIVERY.json`。原ca、aca、所有失败/通过body、JSONL、命令与产物均保留。后续停止大型编译/PG，将共享时段交回协调者；UI从原961另建分支，不改写本候选。

没有 push、PR、merge、部署、生产连接、重启、复扫或公网请求。线上三条422缺完整拒收body，不能逐条声称已还原现场请求；seq57/used55差额仍未知。生产run/节点/额度/调度公平性不属于本修复；后续收到的StrictMode UI修正将从原961独立分支处理，不并入此分支，且仍需独立review。
