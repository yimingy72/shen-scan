# 工作项 47：HTTP 响应事务归属修复

两处审核 P2 已在本地修复并通过原探针：有限回访的终端 302 绑定实际主导航事务；重定向图标绑定实际图标终点。Control 产品校验未改，原非法导航链仍被拒绝。交协调者安排同一 reviewer 定向复审，尚未发布。

## 1. 固定输入与提交

| 对象 | commit | tree |
| --- | --- | --- |
| 本轮起点 | `44ae2ac8334a41055c32fe014669e6b9c49d5b18` | `ba15b610636651551a87a2aabdf87d6d0b88a61c` |
| 已合并认证 main，未再次合并 | `bd1dabfe572d41995d492ac943cf40b0f4977207` | `0257560e3f3afc23bbba7b6aa0a665aa35be15d2` |
| 本轮产品及持久测试 | `2001fba6c509097c9f9495f33edf578c0407a43e` | `0cb5812dca062f8c4b08f958250ddf7fbd531d53` |

产品提交唯一父为44，全部旧提交和认证合并保留。后续提交仅加入本目录报告/证据；最终交付 HEAD/tree 和两个新提交的身份记入作者工作区 `.cache/service-tail-round3/FINAL_REPORT.md` 及 worker_done，避免在提交内自引用其 SHA。

起点检查见 [start.json](start.json)。本轮始终在 `scan-strategy-tail-fix` / `yimingy72/service-tail-dispatch-fix`，未改 reviewer 工作区、未 fetch/merge 新 main、未 push/开 PR/线上合并/部署。

## 2. 复现与因果

完整核读第二轮审核报告、交接、两份真实采集探针、全授予 PG 探针及原始日志/结果；28份只读副本及源文件 SHA256 在 [reviewer-originals.json](reviewer-originals.json)。探针源码字节未改；仅在新 overlay 中改为本工作区虚拟测试路径与副本路径，helper 输出使用全新目录。fixture 仍由原探针分配临时 loopback 端口。PG 单独使用自有15448，未启动 reviewer 的25489。

在任何产品编辑前构建精确44 helper，并用原四例复现；见 [before-reviewer-helper.log](before-reviewer-helper.log)、[before-reviewer-control.log](before-reviewer-control.log)。SHA及最终二进制身份见 [runtime-cleanup.json](runtime-cleanup.json)。新旧原探针结果：

| 原探针场景 | 精确44 helper | 最终 helper | 请求 / hits / 本地许可，前后相同 | 最终 Control 收件验证 |
| --- | --- | --- | --- | --- |
| `legal_multihop_resources` | 图标起点302元数据混合终点8字节 | 图标完整等于 attempt4 `/actual-icon`200 | 5 / 5 / 5 | 接受 |
| `same_url_favicon` | 通过 | 主响应 attempt2，图标 attempt3 | 4 / 4 / 4 | 接受 |
| `finite_revisit_200` | 通过 | 主响应完整等于 attempt4 | 6 / 6 / 6 | 接受 |
| `finite_revisit_302` | 主响应混合 attempt2 / attempt4，被 Control 正确拒绝 | 主响应完整等于 attempt4，无 Location 的302保留 | 6 / 6 / 6 | 接受 |

R2-1 是44引入的回归：`/page`302→`/bounce`303→`/page`302 中，首次 URL/status 匹配选中较早 `/page` 的 time/Location/Content-Length21，再覆盖为终点105字节 HTML。R2-2 是既存缺陷：SDK `FaviconURL=clone.String()` 表示图标请求起点，`FaviconData=respFav.Data` 来自跟随后的终点，按起点 URL 选择元数据必然可能混合。审核保全的旧d4结果也复现R2-2；本轮未重建d4，不把该问题称为新增回归。

原始前后 raw helper 与 Agent 压缩观察分别在 [before-real](before-real)、[final-real](final-real)。中间验证另存 `after-real`，未覆盖任何原件。最终原四例日志在 [final-agent-contracts.log](final-agent-contracts.log)，最终实际输出桥接在 [final-control-received.log](final-control-received.log)。

## 3. 最小实现与来源

`HTTPX.Do` 已持有标准 HTTP client 返回的真实终端 `*http.Response`，现在以非序列化字段保留该引用。runner 在选定 favicon 的同一分支保留对应 `*httpx.Response`；相对路径失败后的根路径 fallback、直接 `.ico` 入口及 data URL 分支沿用原请求流程。公开的 `HandleFaviconHash` 六返回值 API 保持原样，新增关联只在本地 SDK/helper 内部，不进入 IPC/SDK JSON。

捕获层在原 `roundTrip` 结束时保存响应对象到 attempt 索引的关联。主响应与图标均按 SDK 返回的实际对象取完整捕获记录，不再按全局最早/最晚 URL/status 搜索，也不再把 SDK body 覆盖到另一事务的 headers/time 上。body、SHA、URL、status、headers、observed_at、TLS、请求/响应头与长度来自同一记录；原图标起点302仍在 attempts/redirects。原有解压与截断边界未改，捕获字节不会再被 SDK 的字符集转换结果替换；SDK 自身检测/指纹流程照常。SDK `favicon_url` 的原请求起点语义未改，证据 `Icons[].URL` 使用真实终点，不依赖该起点字段关联正文。

映射缺失时仍报明确采集错误，不合成成功或偷偷丢掉已选图标。关联表只在一次 probe 内存活，规模随既有 attempts/request budget；没有新请求、许可、重试、端口、协议或并发配置。

同一捕获路径补测发现，原被拦截重定向的兜底会在 favicon 被拒绝降级后将其302替换已完成主响应。先保存了该失败 [before-blocked-resource-guard.log](before-blocked-resource-guard.log)；这是本轮初版关联修复上的定向试验，不冒称精确44二进制运行。最终仅加“SDK 未返回主响应”条件，保留正常导航；资源拒绝仍记录 `blocked_downgrade`、零越界请求。原主导航被阻止时保留终端302的合同继续通过。

相对44恰好五个产品文件、三个测试文件，完整 patch 为 [PRODUCT_FROM_44.patch](PRODUCT_FROM_44.patch)，列表为 [PRODUCT_FILES_FROM_44.txt](PRODUCT_FILES_FROM_44.txt)：

- `cmd/web-probe-worker/full.go`
- `third_party/httpx/common/httpx/httpx.go`
- `third_party/httpx/common/httpx/response.go`
- `third_party/httpx/runner/runner.go`
- `third_party/httpx/runner/types.go`
- `cmd/web-probe-worker/full_response_test.go`（新增测试）
- `internal/agent/web_navigation_test.go`（增强真实 helper fixture）
- `internal/control/http_navigation_test.go`（只将实际收件桥接扩展到五种 fixture）

最终相对44及固定认证main的文件清单分别见 [FINAL_FILES_FROM_44.txt](FINAL_FILES_FROM_44.txt)、[FINAL_FILES_FROM_AUTH_MAIN.txt](FINAL_FILES_FROM_AUTH_MAIN.txt)。Service/Nmap、认证、Browser 隔离、Nuclei、Control 产品校验以及内存/CPU/安全速率/预算策略均未改。

## 4. 实际验证范围

完整 argv、cwd、UTC、退出码、含锁等待耗时见 [commands.jsonl](commands.jsonl)，各命令原始输出为同名日志。重型命令使用 `flock /tmp/shen-scan-heavy-build.lock`、`GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB GOTOOLCHAIN=local`。根 Go1.25.0、helper Go1.26.0、PG16.2，Node22.23.5仅核对版本。本轮没有 TS/ApiClient 重跑或无关性能/全仓构建。

| 命令 | exit | 实际结果 |
| --- | --- | --- |
| `before-helper-build` | 0 | 精确44构建，产品编辑前完成 |
| `before-reviewer-helper` / `before-reviewer-control` | 1 / 1 | 预期两处归属失败；有限302被严格 Control 拒绝 |
| `before-durable-regressions` | 1 | 精确44运行增强持久回归，四场景失败；同URL favicon通过 |
| `after-reviewer-helper` / `after-agent-contracts` / `after-helper-contracts` | 0 / 0 / 0 | 初版修复通过两根因及已有合同，全部保留 |
| `before-blocked-resource-guard` | 1 | 定向发现已完成导航被被阻止的图标替换 |
| `final-helper-build` | 0 | 最终产品源构建，输入SHA见 `build-inputs.json` |
| `final-helper-contracts` | 0 | `TestFull*`，Go测试4.529s，含直接/重定向ICO、内联、fallback、资源阻止、取消、截断、失败、TLS与速率许可 |
| `final-agent-contracts` | 0 | 原四例＋增强五例真实采集，Go测试2.973s；admission/identity/upgrade/压缩边界通过 |
| `after-control-contracts` | 0 | 真实PG全授予四例＋11场景矩阵＋HTTP合同，Go测试12.390s；无数据库跳过 |
| `final-control-received` | 0 | 最终 helper 的9份真实压缩观察均通过收件验证，Go测试0.027s |
| `final-fidelity` / `runtime-cleanup` | 0 / 0 | 源码/历史证据保真与自有服务停止核验 |

持久 Agent 测试逐字段 `DeepEqual` 对照真实 captured attempt，并核对服务器独立事务序号、Content-Length、二进制/UTF-8原字节及SHA。五例为多跳导航＋图标302→200、同URL图标、有限回访200、有限回访无Location302、独立图标302→307→200；请求/hits/许可分别为6、5、8、8、7，精确44与最终完全相同。有限200也在旧增强测试失败，是该场景同时带有旧图标混合缺陷，不能称其主响应失败。helper 另以1、2、1、4个实际请求/许可验证直接ICO、重定向ICO、内联data URL及相对路径fallback；直接/重定向ICO的主响应与图标可合法共享同一事务。

[fidelity.json](fidelity.json) 对18份前后实际输出重新核算全部 attempts/body SHA，最终9份主响应/图标均能唯一完整对应捕获事务；压缩后只删body并标hash_only，其他字段逐字保留。前后 attempt 正文字节摘要及总请求数一致。图标原字节 `00 00 01 00 ff 80 20 0a` 与 SHA `3c7977179dd27c1a63f711dea02c5560d8d51dc1b873369305b08f05209558fe` 保留。

**两层验证分开计量。** 真实采集是 loopback HTTP/TLS →实际 SDK helper 子进程→Agent 本地 admission、身份校验和压缩→Control 收件验证器；这不是通过完整中央 claim/permit/batch API 的端到端扫描。真实 PG API 矩阵另行创建/领取任务、逐个等待真正 `granted`、提交 batch 并查 assets。审核增强原四例在 batch 前直接查 DB requests_used=2/1/3/3，提交后不变：合法200/assets1，假隐式输入及两种不相连链422/assets0。11例持久矩阵也逐个等待授予；同主机、原端口计费、同端口或80→443、固定IP、单调HTTPS、隐式TLS确认、旧字段、deadline/checkpoint/replay/暂停与旧attempt栅栏、失败不派生虚假Web/PoC均保持原严格结果。

准备过程中一次 gofmt 从 helper 子目录使用根相对路径报文件不存在，改从根目录执行后通过；一次 apply_patch 因上下文不匹配未应用，随后按精确原文修正。两者不是测试通过项；所有实际测试失败日志均保留，没有用配置错误或跳过冒充拒绝/通过。

## 5. 保全、清理与剩余边界

[audit.py](audit.py) 逐路径确认认证变更的86个文件仍来自固定已审核认证输入，`api.ts`相对认证main仍仅有`PortResult.service_state/service_reason`两个可选字段；全部web文件与44逐字相同。此前9项ApiClient/TS成功记录沿用 [上一轮报告](../round2/REPORT.md)，不称本轮重跑。Control验证器与44字节相同，原导航P2无需重新实现。80份前两轮作者证据及28份 reviewer 原件/副本哈希均未变，旧历史完整保留。

自有 PG15448 已 fast stop，postmaster.pid 不存在；43个记录的 loopback PG/fixture端口核验无监听，本轮路径下 helper 进程为0。测试 defer 关闭了 fixture、admission 和子进程；未停止其他worker。PG数据保留，停止前除public尚有两份results_test schema，未删除旧测试数据或他人缓存。见 [pg-final-schema.log](pg-final-schema.log)、[pg-stop.log](pg-stop.log)、[runtime-cleanup.json](runtime-cleanup.json)。末次磁盘约2.8GiB可用，三个本轮helper二进制共176MiB留作固定对照。

下一步由原reviewer审查固定候选与这两处根因的真实探针，放行后才进入原授权发布流程；helper与前轮Control导航约束应配套交付。完整隔离Chrome仍需审核后在原受控环境验证，本机未绕过launcher。必要的小范围复测使用新建受控任务验证连续导航和图标来源，并观察真实许可/422及终态；不会重启取消的两次运行。

本轮没有生产访问或公网扫描，不声称生产耗时/吞吐已经改善。历史422被拒body与逐时资源曲线仍不可恢复，不能将本地反例等同于历史生产输入，也不能将早先上传重试与取消尾部九个短时正常租约混为一类。10云+1主控、两取消运行、浏览器隔离及Nuclei执行策略均未操作。
