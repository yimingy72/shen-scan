# 工作项 47：HTTP 导航链与认证整合候选定向复审

2026-12-03 UTC。独立 reviewer；本轮任务 `task_669ef12c44c7`，dispatch `ctx_7011d56f8ec6`。仅在本机 `service-tail-review` 工作区进行源码读取、离线构建、独立 PostgreSQL 和 loopback 验证，没有修改产品实现、作者文件或首轮证据，没有 push、PR、线上合并、部署、生产访问或公网扫描。

**结论：原导航链 P2 的两个反例已经闭环，认证整合保真和所需回归通过，但不放行精确最终候选 `44ae2ac8334a41055c32fe014669e6b9c49d5b18` / tree `ba15b610636651551a87a2aabdf87d6d0b88a61c`。** 本轮真实 helper 反例发现一处新增 P2 回归，以及一处仍存在的 P2 图标证据来源缺陷；两者都在本轮修改的响应选择范围内。需要作者最小修复后再定向复审，不能通过放宽 Control 校验接收混合来源证据。

## 1. 固定身份、保护和完整范围

| 对象 | 完整 commit | tree |
| --- | --- | --- |
| 原共同基线 | `49d1d8779c144e63f0ad2f6a33d855f2a4268654` | `ef97aa3303b7870b8c63966764c0be47ddac66e7` |
| 首轮服务候选 | `d4efd57456652e9b9df4e54f18961e9a30a6127e` | `f0df49bc6069931045c8af81558f3edfc234e01a` |
| 本轮产品修复 | `a16aba72b03078b739b9dad3f83d3e507125f530` | `d2c304adf6df21bb088d82f6e8d333eda84b7e9f` |
| 已审核、已合并认证 main | `bd1dabfe572d41995d492ac943cf40b0f4977207` | `0257560e3f3afc23bbba7b6aa0a665aa35be15d2` |
| 作者正常整合 | `310553af6a8b7514beb3456974254eaa6d575790` | `e30d0643489df3f8860f9b7e643017d24ddb3ace` |
| 最终受审 HEAD | `44ae2ac8334a41055c32fe014669e6b9c49d5b18` | `ba15b610636651551a87a2aabdf87d6d0b88a61c` |
| 保留的首轮 reviewer 临时合并 | `87bde4aa932231d034150d0756c30bf082e29ee9` | `3a6f029739474a60c6637a279753e8770e58ee7d` |

完整图见 [round2/graph.txt](round2/graph.txt)，固定身份和逐路径比较见 [round2/fidelity.json](round2/fidelity.json)。a16 的父是 d4；310 的两父依次是 a16、bd1；44 的唯一父是310。认证受审 HEAD `068f6f9bdfdf20728f2890ff9e4182d5b34b9b1a` 的 tree 与 bd1 相同，已独立复核。

原代码提交 `3a1beeb465927e4c3187586c386dd7b2d8723e29`、`30f7b4059431cfd79b645f94cd62b4004ab31fc1`、`91d1a216710e8cee26102e4e702ec1b1d030c0b5`、证据提交 d4 均保留于祖先链。首轮报告和原探针保持原件：[SERVICE_TAIL_REVIEW.md](SERVICE_TAIL_REVIEW.md)、[reviewer_control_test.go](reviewer_control_test.go)。

切换前检查 tracked 工作树和索引均无变更，保存 1063 个旧证据文件 SHA256，增加 `review/service-tail-round1-87bde4aa` 引用保全87，然后建立自己的 `review/service-tail-round2-44ae2ac8` 分支切到精确44，没有 reset/强制覆盖。87 不是44祖先已实测；结束时1063文件逐字节未变。准备日志见 [round2/prepare.log](round2/prepare.log)、清单见 [round2/round1-preserved.json](round2/round1-preserved.json)。新产物在本报告及 `review-evidence/round2/`；常规构建另写本工作区忽略的 dist/cache。

完整阅读作者 `.cache/service-tail-round2/FINAL_REPORT.md`、候选 round2 REPORT、文件清单、完整 patch、ARTIFACTS、merge-fidelity、commands，以及相关原始失败/通过日志。d4→a16 恰好两个产品文件、三个测试文件：

- 产品：`internal/control/http_full.go`、`cmd/web-probe-worker/full.go`。
- 测试：`internal/control/http_full_test.go`、新增 `internal/control/http_navigation_test.go`、新增 `internal/agent/web_navigation_test.go`。

实际 diff 与作者 `FIX_FROM_D4.patch` 字节相同。44 相对认证 main 共109路径，文件清单精确一致；310→44仅50个 round2 文档/证据路径。49份 manifest 所列产物的长度、SHA256、作者工作区只读副本全部吻合；原30个 service-tail 文档路径（含26份原证据）与 d4 字节一致。作者审查副本、前后 fixture 观察、失败日志均未被成功日志覆盖。

`.gitattributes` 位于 `docs/validation/service-tail/round2/`，仅对本目录的 `*.log`、`*.patch`、`reviewer-originals/*` 关闭空白检查。实际 `git check-attr` 显示两个产品源码和新 Agent 测试均为 `whitespace: unspecified`；没有关闭产品源码检查。`git diff --check bd1... 44...` exit0。见 [round2/attributes.log](round2/attributes.log)、[round2/diff-check.log](round2/diff-check.log)。

## 2. 阻塞发现 R2-1：首次 URL/status 匹配选中有限回访的中间响应（P2，新增回归）

位置：`cmd/web-probe-worker/full.go:158-169`，尤其新增 `break` 所在162-164；随后176-179用 native 主响应字节覆盖所选 attempt 的 body。

触发条件：显式 HTTP 入口合法升级 HTTPS，主导航有限回访同一 URL，较早中间响应与最终响应恰好同为302。真实 fixture 的顺序如下，全部同一 loopback 主机和端口：

| attempt | 实际响应 |
| --- | --- |
| 0 | HTTP `/start` 302 → `/before?stage=1` |
| 1 | HTTP `/before?stage=1` 307 → HTTPS `/page` |
| 2 | HTTPS `/page` 302 → `/bounce`，header `X-Review-Source: earlier-page`，body 21字节 |
| 3 | HTTPS `/bounce` 303 → `/page` |
| 4 | HTTPS `/page` 302，无 Location，导航停止；header `X-Review-Source: main`，UTF-8 HTML body 105字节 |
| 5 | HTTPS `/favicon.ico` 200，8字节二进制图标 |

SDK 正常返回最后的302响应；无 Location 的3xx会作为终端响应保留，不能因为它不是200而丢弃。新循环在 attempt2 首次匹配 URL+302 即停止，却又拷贝 attempt4 的105字节正文，形成 `Location: /bounce`、`Content-Length: 21`、较早 observed_at 与最终正文混合的主响应。实测新结果 `Response.ObservedAt=16:44:16.692051124Z`，真正终点是 `16:44:16.702333384Z`。

实际 helper→Agent 校验→正常 `fullWebObservation` 压缩后送当前 Control，返回 `full HTTP primary response is not the navigation terminal`。这是正确拒绝坏证据；产品问题在 helper 选错，不应削弱 Control。新 helper 的请求数/fixture hits/Agent 本地 permits 都为6，与旧 helper 完全相同，不是少发请求或授权 setup 失败。

独立对照把 **仅 helper/full.go 换回精确 d4 字节**，重建独立二进制，使用完全相同探针：旧 helper 的该场景通过，且其真实压缩观察被当前 Control 接受。终点改200的有限回访正例在新旧 helper 均通过，说明触发条件是同 URL 同 status 的不同导航事务。

证据：[round2/independent-real-helper.log](round2/independent-real-helper.log) 的 `finite_revisit_302`；[round2/independent-real-received.log](round2/independent-real-received.log)；[round2/old-helper-independent.log](round2/old-helper-independent.log)；[round2/old-helper-new-control.log](round2/old-helper-new-control.log)。实际 raw 与压缩观察在 [round2/real-independent/finite_revisit_302-raw.json](round2/real-independent/finite_revisit_302-raw.json) 和 [round2/real-independent/finite_revisit_302.json](round2/real-independent/finite_revisit_302.json)。

最小修复方向：让主响应绑定 SDK 实际主导航终点对应的捕获事务，区分同 URL 的早期导航响应和后续 favicon；不要简单恢复“全局最后匹配”而重引入作者已修复的同 URL favicon 污染。保留有限回访302、回访200、同URLfavicon三组对照及完整字段归属断言。

## 3. 阻塞发现 R2-2：favicon 重定向仍混合起点元数据与终点字节（P2，原有缺陷未闭环）

位置：`cmd/web-probe-worker/full.go:189-200`，按 `native.FaviconURL` 反向选择 attempt 后直接覆盖 FaviconData。实际 SDK 来源为 `third_party/httpx/runner/runner.go:2861`、2889-2891：`faviconURL = clone.String()` 是图标请求起点，而 `respFav.Data` 是跟随重定向后的终点正文。

触发条件：合法主导航后，`/favicon.ico` 302 → `/actual-icon` 200。独立实际 fixture 共5个请求、5个本地许可；主响应正确，但输出 icon 是：

```text
URL=https://127.0.0.1:45583/favicon.ico
StatusCode=302, Location=/actual-icon, Content-Length=0
ObservedAt=2026-12-03T16:44:15.79156524Z (attempt3)
Body=00 00 01 00 ff 80 20 0a (8 bytes, actually attempt4)
BodySHA256=3c7977179dd27c1a63f711dea02c5560d8d51dc1b873369305b08f05209558fe
```

真正拥有该字节的事务为 `/actual-icon` 200、observed_at `16:44:15.796316536Z`。不存在任何实际 attempt 同时拥有这个 icon 对象的 URL/status/time/SHA。Agent 和当前 Control 都接收了这个混合来源资源。正文仍可用于图标识别，但证据将它错误归属到空302，违反本轮要求的“无混合来源”。

该问题在 d4 helper 也存在，**不称为本轮新增回归**。但本轮直接修改此选择机制，作者报告宣称真实多跳资源来源正确，验收又明确要求资源链与原始字节归属，因此它是当前交付范围内未解决的产品 P2。作者当前 `TestFullWebRealNavigationEvidence/multihop_resources` 只断言图标数量、主响应身份和请求总数，未断言图标身份；其已提交的 `real-helper-after/multihop_resources.json` 本身也呈现同样302/终点二进制混合。

证据：[round2/independent-real-helper.log](round2/independent-real-helper.log) 的 `legal_multihop_resources`；[round2/independent-real-received.log](round2/independent-real-received.log) 中同一观察被接收；[round2/real-independent/legal_multihop_resources-raw.json](round2/real-independent/legal_multihop_resources-raw.json)；[round2/independent-findings.json](round2/independent-findings.json)。新旧 helper 都复现；同URL但不重定向的favicon新版本正确、旧版本错误，已分开验证。

最小修复方向：使用图标链实际终点的 response 元数据绑定其 raw bytes；保留真实起点302于 attempts/redirects，不能把它与终点字节合并。无需新增请求、协议重试或架构重做。

## 4. 原 P2 已独立闭环，许可探针缺口已经补足

原 `TestReviewExplicitUpgradeChainPG` 原件未修改，直接 overlay 到当前测试包重跑。另存增强副本 [round2/reviewer_granted_test.go.txt](round2/reviewer_granted_test.go.txt)，不改四个场景、可信任务输入、scope、预期拒绝或数据库任务数据，只增强许可申请：HTTP200反序列化 `granted`，使用同一 request_id 按 `retry_after_ms` 等待至授予，并在 **batch提交前** 查询 `tasks.payload.http_progress.requests_used` 等于实际请求数，提交后再次断言没有变化。

作者指出原探针仅检查HTTP200属实。增强日志实际捕获合法链1次、两个非法链各2次 HTTP200但未授予，需要等待；因此不能把原来快速申请的200都算许可。本次数据库断言发生在 batch前，避免“接受 checkpoint 时用报告计数上抬 requests_used”掩盖不足授权。

| 场景 | 真实 grants | 仅替换d4验证器 | 精确44验证器 |
| --- | ---: | --- | --- |
| 合法 HTTP302→HTTPS200 | 2 | 200 / assets1 | 200 / assets1 |
| 显式任务伪造 InputURL 假装隐式 | 1 | 422 / assets0 | 422 / assets0 |
| 合法升级后插入不相连 final | 3 | **200 / assets1** | **422 / assets0** |
| 原入口200，插入不相连中间302再升级 | 3 | **200 / assets1** | **422 / assets0** |

新拒绝分别是 `full HTTP primary response is not the navigation terminal`；假隐式为 `full HTTP input changed assigned entry`。没有能力、options、lease或授权配置错误。旧代码的失败是预期产品反例，不是 setup 失败。原版探针也得到相同新旧结果。

证据：[round2/new-original-granted.log](round2/new-original-granted.log)、[round2/old-d4-original-granted.log](round2/old-d4-original-granted.log)；overlay分别为 [round2/control-new.json](round2/control-new.json)、[round2/control-old-d4.json](round2/control-old-d4.json)。旧代码对照只替换 `internal/control/http_full.go` 为 git d4 原文，其余为最终整合树；这是针对根因的单文件对照，未声称重建完整旧分支。

调用链复核：可信 `endpoint.URL` 与 `InputURL` 先比对；显式 HTTP→HTTPS 要保留原 attempt0；`fullHTTPRedirectFollowed` 检查相邻实际 response、301/302/303/307/308、解析 Location、step From/To/Status/AttemptIndex/followed 以及逐跳 origin；主链停在首个终端，不把后续独立资源强塞主链；终点 URL/status/observed_at/body_sha256 与主响应匹配。每跳同主机同端口或HTTP80→HTTPS443，已升级后不能再80→443改端口或降级；固定IP/原端口中央预算和可信隐式TLS入口未放宽。

作者新增11场景 PG 矩阵也在自有 PG 上全数执行，缺升级前/后链、非相邻链、辅助资源冒充主响应、同URL资源冒充、摘要替换均422/assets0，许可数保留；合法多跳带资源200/assets1/grants7。缺省 time/SHA 的原简单正例继续通过，不强制旧证据增加新字段。HTTP checkpoint/replay、暂停/旧attempt、deadline/budget边界、固定IP、降级、implicit初始TLS/连接失败/400确认等相关契约通过。

## 5. 最终认证整合保真

独立脚本 [round2/audit.py](round2/audit.py) 基于固定 git对象重新计算双方相对原共同基线的路径集合，唯一共享路径为 `web/src/api.ts`，143条非共享路径在310和44都逐字节等于各自固定父提交。App.tsx、ui.tsx、package.json、ApiClient测试和鉴权测试保持认证受审内容；Service/Nmap/上传/Browser/CDP以及Results保持作者原候选内容，本轮未触及其机制或池配置。

api.ts 相对 bd1 仅增加 `PortResult.service_state?: string`、`service_reason?: string` 两行；删除这两行后全文件完全等于认证main。独立 `git merge-file -p` 对唯一共享文件三方自动合并，其输出也与310的blob逐字节相同；base→310的完整路径集合精确等于两父变更集合，未出现额外冲突处理改写。

ApiClient截取边界已统一核对：包含 `export class ApiClient` 及其后全文的 SHA256 为 `ad08b777e7fea99b11810c6385b344090db9879934c885911749bfa41f13a8da`；不包含这段字面的首轮截法为 `db9c3950743c007dc0c3eb97bb10989037f7bf87e9eecb84eb3e202e8160d2e2`。两种边界分别都与认证main相同，不把不同截取范围的哈希差异当作回归。

系统Git2.34.1不支持 `merge-tree --write-tree`：初次重建尝试 exit128，保留在 [round2/fidelity.log](round2/fidelity.log)；已改用上述三方单文件自动合并、全部来源路径和完整路径集合核验，成功记录在 [round2/fidelity-final.log](round2/fidelity-final.log)。没有为重试 reset 工作树或修改作者分支。

TS生产构建通过（仅保留现存chunk>500kB警告），ApiClient9/9通过，真实PG `TestPlatformAuthBoundaries` 通过。没有无故重复认证20/14/6浏览器全套，也没有宣称此次做过完整浏览器认证回归。

## 6. 独立命令结果与环境

完整argv、cwd、UTC、exit、含锁等待墙钟时间及环境约束见 [round2/commands.jsonl](round2/commands.jsonl)。每条的完整输出在同名 `.log`，失败均保留。所有Go重型命令和Node构建/测试使用 `/tmp/shen-scan-heavy-build.lock`，`GOMAXPROCS=2`、`GOFLAGS=-p=1`、`GOMEMLIMIT=1500MiB`，根Go1.25.0、helperGo1.26.0、Node22.23.5、npm10.9.9、PG16.2；版本与新旧helper二进制SHA见 [round2/runtime-check.log](round2/runtime-check.log)。复用已下载工具和现有Node依赖，无全量native重编或清理他人缓存。

| 命令记录 | exit | 独立结果 |
| --- | ---: | --- |
| new-original-granted | 0 | 原四例及增强四例，真实PG，3.786s Go测试时间 |
| old-d4-original-granted | 1 | 预期旧validator接受两条非法链；全部请求事先真实授予 |
| helper-build / old-helper-build | 0 / 0 | 独立构建当前helper和仅full.go=d4的对照helper |
| independent-real-helper | 1 | 4实际fixture中2通过，R2-1/R2-2各1失败；1.239s |
| independent-real-received | 1 | 3个真实压缩观察接受，R2-1被Control拒绝；0.016s |
| old-helper-independent | 1 | R2-1旧代码通过，原同URLfavicon与R2-2失败；1.461s |
| old-helper-new-control | 0 | 旧helper有限302回访真实观察被新Control接受 |
| final-agent-contracts | 0 | admission/identity/upgrade/压缩上限与作者两真实fixture；0.785s |
| final-control-http-auth | 0 | 新11场景PG、HTTP安全/身份/预算/重放栅栏及鉴权；10.900s |
| final-helper-contracts | 0 | TestFull*，拒绝连接/慢响应各1请求、取消/截断/预算/TLS等；4.175s |
| final-api-tests | 0 | 9 passed，0 skipped/cancelled |
| final-web-build | 0 | TypeScript + Vite生产构建 + compression |
| fidelity-final / diff-check / attributes | 0 | 身份、来源、证据清单和源码检查范围吻合 |

PG位于本轮新建 `review-evidence/round2/pg`，仅 `127.0.0.1:25489`，未复用或启动首轮PG。所有选定Go测试 **无SKIP**；PG从实际初始化、迁移、API创建/领取/许可/batch到资产查询执行。作者两fixture通过并不能证明R2-2无问题，其断言缺图标事务归属，本报告有更强反例。

所有测试overlay及源码都在round2：原探针只读overlay；增强探针新增虚拟测试文件；独立Agent/Control桥接测试新增虚拟测试文件；旧验证器/旧helper对照仅替换各自精确d4单文件。没有修改产品实现使探针通过。真实fixture先运行本工作区新建helper子进程，经过实际 Agent validation/compaction；Control端桥接直接调用收件验证器，**不把这个桥接称为经过完整生产claim/permit/batch的端到端系统**。PG公开API链独立由上表许可/导航矩阵覆盖，Agent fixture计数是本地 admission permits，二者明确区分。

作者准备阶段的PG连接拒绝、embedded struct字面量编译失败、旧“只200不granted”夹具失败，以及旧产品预期失败已分别核读；它们不计为通过。自己的失败除R2-1/R2-2与旧代码预期反例外，仅有旧Git不支持write-tree的检查方式限制；一次查找默认module cache路径未找到httpx，随后按go.mod本地replace读取`third_party/httpx`，不是依赖/测试失败。没有隐藏测试skip或失败。

## 7. 清理、交接和结论边界

自有PG `pg_ctl -m fast -w stop` exit0，停止前只剩public schema；数据与日志保留。测试defer关闭自有fixture、admission和helper子进程，记录的11个PG/fixture端口均已无监听，postmaster.pid不存在；首轮PG未启动。结束tracked/index干净，HEAD仍精确44，旧87引用和1063原证据哈希仍完整。见 [round2/pg-stop.log](round2/pg-stop.log)、[round2/cleanup-check.log](round2/cleanup-check.log)。未停止其他worker或删除他人资源。

作者交接：[round2/AUTHOR_HANDOFF-ROUND2.md](round2/AUTHOR_HANDOFF-ROUND2.md)。只请协调者安排两处响应事务归属的最小修复及必要定向复验；没有尝试给非本worker的作者发送handoff，没有自行发布或合并。

本轮结论覆盖精确44的最终整合树；原 P2 两反例关闭、认证兼容通过，不代表未来提交或生产已验证。当前仍有两处上述P2产品阻塞，**不能发布合并此候选**。控制与helper必须配套更新；旧helper同URL资源混合来源被新Control严格拒绝是安全行为，不能为兼容接受坏证据。

完整隔离Chrome仍需审核后在原受控环境验证；本机euid997且root-owned隔离launcher路径不存在，没有绕过隔离。首轮Service/Nmap/上传/Browser/CDP独立通过的范围保留，本轮未重复其无关性能基准。没有把HTTP incomplete统一改成功，没有改变内存/CPU门槛、池规模、速率或任务时限。

生产归因边界保持：取消尾部九任务均短时正常attempt1、无上传失败；.85在阈值前已派989、.3密集小批排队；另6HTTP累计3265次422和11browser271次422属于更早不同任务。历史拒绝body与逐时资源曲线仍缺失，不能用本地反例恢复历史body或量化所有80分钟来源；本地290→217模型不能与生产原261混同，也不能声称本轮证明生产吞吐或耗时改善。两取消运行和10云+1主控均未操作。
