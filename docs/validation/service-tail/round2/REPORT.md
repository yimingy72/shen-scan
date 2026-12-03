# 工作项 47：HTTP 主导航链 P2 修复与固定认证 main 整合

2026-12-03 UTC。本轮仅本机源码、真实 PostgreSQL 和 loopback 采集验证，尚待同一 reviewer 定向复审。没有 push、PR、线上合并、部署、连接生产或公网扫描；没有操作 reviewer 工作区。

## 固定输入与提交

起点 tracked/index 干净，HEAD/tree 与任务要求逐字核对：

| 对象 | 完整 commit | tree |
|---|---|---|
| 原固定候选 | `d4efd57456652e9b9df4e54f18961e9a30a6127e` | `f0df49bc6069931045c8af81558f3edfc234e01a` |
| 本轮产品修复及持久测试 | `a16aba72b03078b739b9dad3f83d3e507125f530` | `d2c304adf6df21bb088d82f6e8d333eda84b7e9f` |
| 指定认证 main | `bd1dabfe572d41995d492ac943cf40b0f4977207` | `0257560e3f3afc23bbba7b6aa0a665aa35be15d2` |
| 本地正常合并 | `310553af6a8b7514beb3456974254eaa6d575790` | `e30d0643489df3f8860f9b7e643017d24ddb3ace` |

修复直接继承 d4，先单独提交，再 `git merge --no-ff` 指定认证 SHA。merge 两父严格为 a16、bd1；没有使用 reviewer 临时合并、squash、force 或混入后来 main。此前四个提交和原 26 份入库验证产物全部保留，原产物哈希再次核对一致。随后仅提交本目录报告/证据；含该证据提交和最终 HEAD/tree 的完整交付报告在本工作区 `.cache/service-tail-round2/FINAL_REPORT.md`，由 worker_done 给出路径，避免在 Git 对象内自引用其 SHA。

相对 d4 的修复范围见 [FIX_FILES_FROM_D4.txt](FIX_FILES_FROM_D4.txt) 和 [FIX_FROM_D4.patch](FIX_FROM_D4.patch)，共两个产品文件、三个测试文件。相对固定认证 main 的最终完整文件清单为 [FINAL_FILES_VS_AUTH_MAIN.txt](FINAL_FILES_VS_AUTH_MAIN.txt)。原候选 REPORT/FILE_LIST 仍代表其原快照，本轮不覆盖。

## 原 P2 的复现与修复

已完整读取协调者指定的六个 reviewer 文件；[reviewer-sources.json](reviewer-sources.json) 记录原路径、只读副本与 SHA256，审核原件始终未修改。原探针的测试内容和断言未改，仅将 overlay 根路径指向本工作区，数据库改为本任务原有 `127.0.0.1:15448`；HTTP 输入、固定 IP、原许可端口 8080 均保持。交付时将探针副本文件名增加 `.txt` 后缀，避免文档目录被 Go 当成可编译测试包；内容哈希不变，overlay 已同步。

在 d4 原代码，原探针 `TestReviewExplicitUpgradeChainPG` 的实际结果：

| 场景 | d4 原探针 | 修复后原探针 | 合并认证后 |
|---|---|---|---|
| `/start` 302 → HTTPS `/landing` 200 | 200 / assets=1 | 200 / 1 | 200 / 1 |
| 显式任务上报 InputURL 改 HTTPS 假装隐式 | 422 / 0 | 422 / 0 | 422 / 0 |
| 正常升级后另附 `/unlinked`，把它当主响应 | **200 / 1** | **422 / 0** | **422 / 0** |
| 原入口200，插入另一路径302→HTTPS并当主响应 | **200 / 1** | **422 / 0** | **422 / 0** |

日志分别为 [reviewer-before-fixed.log](reviewer-before-fixed.log)、[reviewer-after.log](reviewer-after.log)、[merged-control-http-auth.log](merged-control-http-auth.log)。非法链的新拒绝原因都是 `full HTTP primary response is not the navigation terminal`，不是能力、scan options、身份或许可配置失败。

原探针只检查 permit API 返回 HTTP 200，没有断言 `granted`；200 也可以表示限速待重试。因此新增持久 PG 回归逐次按服务端 retry_after_ms 等待至 `granted=true`，并断言数据库累计许可与请求数一致。对这组更严格的同一反例，再用 Go overlay **仅把 http_full.go 换回精确 d4 源码**：旧代码仍是 200/assets1，数据库 grants=3；新代码是 422/assets0，grants 仍为3。没有修改数据库任务输入或降低原断言，原探针与加强后的反例分开保留。

`internal/control/http_full.go` 从原局部跳转检查抽出相邻跳验证，并在可信任务为显式 HTTP URL、最终为 HTTPS 时从 attempt0 追踪连续主导航链。每步须同时满足实际相邻响应、301/302/303/307/308、解析后的 Location、RedirectStep 的来源/目标/状态/索引及 followed；逐跳使用现有同主机同端口或 HTTP:80→HTTPS:443 白名单，HTTPS 不降级。连续链终点才可作为主响应，并匹配其已有 URL、status、observed_at 与 body_sha256，防止相同 URL 的后续资源冒充该次导航。

追踪在主导航终点停止；后面的 favicon/资源及其独立 redirect 仍为合法嵌套证据，不要求全部属于主链。新校验范围是本轮新增升级接收权限涉及的显式 HTTP→HTTPS；未升级 HTTP、旧 profile、隐式 IP:port 的既有 TLS 确认路径不改。显式/隐式判定来自数据库任务 endpoint.URL，而非 Worker 自报 InputURL。原字段未新增，已有字段均缺省为零的兼容正例仍通过。

## 沿真实 helper / Agent 发现并修正同 URL 资源问题

新增 loopback 双协议夹具，在同一随机端口同时服务 HTTP 和 TLS；没有使用特权端口、修改 DNS、绕过固定 IP 或安全准入。调用实际 web-probe-worker 进程的 probeFull/httpx、Agent 的 admission、`validateFullWebResult`、`fullWebObservation` 与正常证据压缩，再把序列化观察送到 Control 现有验证器。

主链为 HTTP `/start` → HTTP `/pre?x=1` → HTTPS `/secure` → HTTPS `/landing`，包含升级前后的相对跳转。另有独立 `/favicon.ico` → `/icon` 资源链。真实 helper 生成6次请求、6次 Agent 本地许可、4个跳转，主响应是 attempt3，最后一个 attempt 是图标；新 Control 接受压缩后的结果。

第二例把 favicon 链接指向 `/landing` 本身，第二次访问返回不同二进制图标。旧 helper 实际有5请求/5许可，却在匹配 native.FinalURL 时遍历到最后，把图标请求的 observed_at/响应头覆盖主响应，同时把同 URL 的两个 attempt 都当图标；主响应 body 仍被 SDK 原页面字节覆盖，形成混合来源。原日志 [agent-real-before-helper-identity.log](agent-real-before-helper-identity.log) 保留时间差和两个图标的断言失败。

只在 `cmd/web-probe-worker/full.go` 原选择循环修复：主响应取最早匹配的导航响应后停止；favicon 从末尾选择实际图标请求后停止。没有额外请求或新协议。修复后仍是5请求/5许可，主响应时间/摘要属于 attempt3，图标保留实际二进制来源且只一条，Control 接受真实压缩结果。前后真实观察见 `real-helper-before/`、`real-helper-after/`；日志 [agent-real-after.log](agent-real-after.log)。这项是本地实测采集缺陷，未声称就是历史生产422的具体被拒 body。

Agent 中的中央预算、身份/父观察/固定 IP/SHA、旧字段、重试和取消实现未改变；新 Agent 文件只有测试。其余 helper 回归继续保留连接拒绝和超时各1次请求、原始错误、隐式TLS确认、8s/5s请求预算、截断、取消、跨主机阻止和禁止降级。

## 持久回归与真实 PG

`TestPostgresHTTPExplicitNavigationChain` 是实际创建→领取→逐许可授予→batch→assets 查询，覆盖11场景：原四例、合法升级前后多跳及资源、缺失升级前跳转、缺失升级后跳转、非相邻跳转、图标当主响应、同 URL 的后一次资源当主响应、主响应摘要被替换。正确多跳带辅助资源为200/assets1/grants7；非法场景均422/assets0，原许可记录不被吞掉。另补 HTTPS 已建立后从80换443的负例，避免只对原入口端口做总范围校验而漏掉逐跳约束。

原有跨主机、任意端口、伪造 Location/索引、固定 IP 改变、反向降级、升级后降级、隐式 TLS 首探/连接失败/明文400确认、checkpoint/重放/暂停/旧 attempt 栅栏、基础失败不派生工作、browser 父观察汇总等仍通过。数据库测试已设置 `CONTROL_TEST_DATABASE_URL`，日志无 skip，不能把未连接数据库或配置错误计为验证。

## 自动合并保真

[merge-fidelity.json](merge-fidelity.json) 与可重跑的 [audit.py](audit.py) 验证：

- 双方相对共同基线的唯一共享路径是 `web/src/api.ts`；相对认证 main 只多 `PortResult.service_state?` 和 `service_reason?` 两行，删除这两行后全文件逐字节等于认证版本。
- 其余143个来源路径逐字节等于各自固定父提交，包含 App.tsx、ui.tsx、web/package.json、ApiClient测试、PG鉴权测试和全部认证证据；作者侧包括原 Service/Nmap/CDP 及此次 Control/helper 修复。
- 从 `export class ApiClient` 到文件末尾字节与认证 main 完全相同，按这一明确截取边界计算 SHA256 为 `ad08b777e7fea99b11810c6385b344090db9879934c885911749bfa41f13a8da`；该截取边界不与 reviewer 采用的其它代码片段哈希混用。
- 认证代码没有人工解决冲突或再修改，普通 merge 只自动处理 api.ts；新代码和认证的完整历史均保留。

## 本轮真正执行的验证

完整 UTC、argv、cwd、真实 exit 和含共享锁等待的墙钟耗时见 [commands.jsonl](commands.jsonl)，原始输出是同名日志。使用 Go1.25.0（根）、Go1.26.0（helper）、Node22.23.5、PG16.2；所有重型命令均用 `/tmp/shen-scan-heavy-build.lock`、GOMAXPROCS=2、GOFLAGS=-p=1、GOMEMLIMIT=1500MiB。表中测试秒数取 Go 输出，不包括共享锁等待。

| 记录名 | exit | 实际结果 |
|---|---:|---|
| reviewer-before-fixed | 1 | 原候选两条真实产品反例，1.818s |
| reviewer-after | 0 | 原探针正反例全通过，1.558s |
| control-navigation-before-granted | 1 | 精确 d4 验证器在真正全部授予的 PG 扩展矩阵仍接受非法链，9.398s；预期旧代码失败 |
| agent-real-before-helper-identity | 1 | 实际旧 helper 同 URL favicon 污染主响应时间，0.688s |
| helper-build / agent-real-after | 0 / 0 | 新 helper 编译及真实采集→Agent 合约，0.611s |
| control-http-after | 0 | 本轮 Control HTTP/PG/browser 定向回归及真实压缩观察接收，13.795s |
| helper-contracts | 0 | `TestFull*`，4.255s；非 Chrome 渲染集成 |
| agent-contracts | 0 | FullWeb合约、408/409/429/503重试、永久拒绝释放、browser续许可/取消，5.092s |
| control-hop-origin | 0 | 逐跳端口、来源、降级等矩阵，0.010s |
| merged-control-http-auth | 0 | 合并后 PG 鉴权、原 reviewer 探针、新11场景、旧HTTP栅栏及真实helper压缩观察，12.756s |
| merged-api-tests | 0 | ApiClient 9/9，无skip |
| merged-web-build | 0 | TS生产构建成功，现存大chunk warning保留 |
| merged-root-build | 0 | `go build ./cmd/server ./cmd/agent` |
| merge-fidelity | 0 | 两父来源及原验证产物哈希核对 |

准备阶段失败也全部保留，未计作通过：第一次 pg_ctl start 未重带15448端口参数，`reviewer-before` 连接拒绝；只停自有集群后用明确端口和127.0.0.1重启，再跑 reviewer-before-fixed 得到产品失败。新增 Agent fixture 初版用错 embedded WebScanOptions 字面量而编译失败；修正类型构造后取得实际 helper 结果。最初 PG 扩展 fixture 只检查 permit HTTP200，失败时发现实际 grants 仅1；随后按真实 granted/retry 契约修正并加强断言，才取得表中的全授予前后证据。图标数量失败保留，没有通过放宽“只一条图标”断言使实现过关。

没有无理由重跑 Service/Nmap 性能、完整 Control/Agent 全包、20/14/6认证浏览器全套；本轮没有这些测试的新通过声明。原 service/Nmap 独立通过仍见上一轮报告。未运行 Nuclei PoC、改变池规模、内存/CPU底线、SSRF、签名/TLS、速率或累计预算。

## 清理、复审与生产边界

本任务复用的 `/tmp/service-tail-validation/pg` 已 `pg_ctl -m fast -w stop` exit0，数据保留；只监听本机的 fixture 与 helper 由测试 defer 关闭。清理不删除他人缓存、不停其他 worker，不触碰 reviewer PG。原始日志/审核副本逐字节保留（`.gitattributes` 只将文档原始转录的空白检查关闭，产品源码仍正常 diff-check）；来源和产物哈希在 [ARTIFACTS.json](ARTIFACTS.json)。

请 reviewer 对最终固定 HEAD 复审 P2 两反例、全授予 PG 矩阵、多跳资源/同 URL favicon 实测及两父来源；本报告不自行宣布审核放行。发布仍由协调者决定，需 Control 和配套 helper 更新；旧 helper 在相同URL资源场景产生的混合来源报告会被新严格校验正确拒绝，不能当作正确证据继续接收。

完整隔离 Chrome 渲染仍需审核后的原受控环境验证，本机没有绕过隔离。历史生产拒绝 body 未持久化，逐时资源/领取拒绝曲线仍缺失；新修复不能反推具体历史422字段，也不能证明生产耗时已改善。尾部九个短租约与此前永久422重试的归因区分、现有扫描取消状态和全部前轮生产边界保持。
