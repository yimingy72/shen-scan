# 工作项 47：Service 尾部、HTTP 报告及 CDP 固定版本独立审核

2026-12-03 UTC。Task `task_83c5ca344ae5`，dispatch `ctx_0f4cc06ddd7a`，作者 dispatch `ctx_d71924a8861f`。

**结论：存在 1 项 P2 产品合并阻塞，暂不放行该候选。** 显式 HTTP 入口的升级验证没有验证从入口到最终主响应的连续跳转链；两个独立真实 PG/API 反例均返回 200 并写入资产，而应拒绝。其余本轮重点验证通过。认证临时合并无冲突且保留 ApiClient 生命周期，构建及 9 项回归通过；这不能抵消 HTTP 证据边界问题。未修改实现来使探针通过，没有 push、PR、线上合并、部署、生产访问或公网扫描。

## 固定身份与完整范围

| 对象 | 完整 commit | tree |
| --- | --- | --- |
| 原 main 基线 | `49d1d8779c144e63f0ad2f6a33d855f2a4268654` | `ef97aa3303b7870b8c63966764c0be47ddac66e7` |
| CDP | `3a1beeb465927e4c3187586c386dd7b2d8723e29` | `7afeb81581af06661857369bd4edd31ec9c5576e` |
| Service | `30f7b4059431cfd79b645f94cd62b4004ab31fc1` | `41922d6331e0f84c01d934cc15e16d4f334c042a` |
| HTTP | `91d1a216710e8cee26102e4e702ec1b1d030c0b5` | `0dd004fd6a9864e2e931e9a3d26e6d5d88e41e83` |
| 固定候选/证据提交 | `d4efd57456652e9b9df4e54f18961e9a30a6127e` | `f0df49bc6069931045c8af81558f3edfc234e01a` |
| 固定已合并认证 main | `bd1dabfe572d41995d492ac943cf40b0f4977207` | `0257560e3f3afc23bbba7b6aa0a665aa35be15d2` |
| 独立审核通过的认证 HEAD | `068f6f9bdfdf20728f2890ff9e4182d5b34b9b1a` | `0257560e3f3afc23bbba7b6aa0a665aa35be15d2` |
| reviewer 本机临时整合 | `87bde4aa932231d034150d0756c30bf082e29ee9` | `3a6f029739474a60c6637a279753e8770e58ee7d` |

启动时本工作区 HEAD/tree 精确为固定候选且 tracked/index 干净。四个候选提交依次直接连接基线，无隐藏 merge；认证 main 的父为基线和 `068f6f9…`，认证分支父链为 `068f6f9→428f2b1→c01fe2f→5bfb539→49d1d877`。完整父 SHA、tree 和提交图见 [graph.log](graph.log)、[identity.log](identity.log)。首次本地对象查询未找到 `bd1dabfe`，随后仅执行 `git fetch origin bd1dabfe572d41995d492ac943cf40b0f4977207` 成功取得固定对象，没有把分支名当版本证明。

实际完整 diff 为 **57 路径，3063 行增加、94 行删除**：17 个产品文件、10 个测试文件、30 个报告/脚本/证据文件，精确匹配作者 FILE_LIST。完整内容保存在 [full-diff.patch](full-diff.patch)，路径与 26 个证据文件哈希核验见 [scope.json](scope.json)。已审读全部产品变更及测试变更，沿 intake→positive receipt→derive→quota→complete/release/recovery→finalize、HTTP admission→helper capture→batch validation→checkpoint→browser merge、API→Results 调用链核查。无依赖或锁文件、Nuclei 策略、内存/CPU门槛、池规模改动。

先读候选 REPORT、FILE_LIST、manifest、原失败/通过日志及生产只读 REPORT，并读认证 ROUND2 报告界定共享文件。作者 26 个入库证据摘要和 manifest 引用的本机原日志 SHA256 **全部匹配**，包括截取前的失败组合日志，见 [versions-and-originals.log](versions-and-originals.log)。作者明确记录的早期编译失败、夹具错误和截取边界没有被当作通过。没有修改作者工作区、原证据或认证审核工作区产品源码。

## P2 阻塞：HTTPS 升级局部合法，不代表最终主响应属于入口的跳转链

位置：`internal/control/http_full.go:205–229` 只核对第一次升级前紧邻响应与对应 Location；`:235–244` 只要求最终 URL/status 出现在任意 attempt 中。`:194` 的 `!locked` 又使升级后的链不再逐跳核验。`internal/control/target_index.go:139` 新增允许升级最终 URL 后，这些报告可通过完整批接收路径。

触发前提是正常领取的 full-profile 显式 HTTP 任务，Worker 上报结构合法但链被拼接的证据；不需要改变数据库 payload、原输入、身份、预算、固定 IP 或端口。两个最小反例共同使用可信任务原输入 `http://192.0.2.199:8080/start`，固定 IP `192.0.2.199`，按原端口 8080 真实申请 3 次中央许可：

1. **最终响应未连接：** attempt 0 为 `/start` 的 302，Location 指向 `https://192.0.2.199:8080/landing`；attempt 1 为该 landing 的 200；attempt 2 是 `https://192.0.2.199:8080/unlinked` 的 200，无任何到它的 redirect。将 `Probe.Response`/Observation.URL 指向 unlinked。唯一 RedirectStep 仍是合法 0→1。
2. **中间响应未连接：** attempt 0 为原 `/start` 的 **200，无 Location**；attempt 1 为另一 HTTP 路径 `/unlinked` 的 302，Location 指向 HTTPS landing；attempt 2 为 landing 的 200。唯一 RedirectStep 是合法 1→2；原入口从未跳到 attempt 1。

**实际：两例 batch HTTP 200，assets=1。期望：422、assets=0。** 它们让不属于入口导航链的响应被归因到入口，可污染主响应和后续证据。没有宣称它们已经在历史生产发生，也没有把同主机/同端口数据归因问题夸大为跨主机扫描。

对照：连续 `/start→landing` 的合法链 200/assets=1；仅把 agent 上报 InputURL 改成 HTTPS、企图将显式任务伪装成隐式入口，422/assets=0，原因 `full HTTP input changed assigned entry`。可信入口判断本身通过，缺陷在链连续性。

最小可运行探针：[reviewer_control_test.go](reviewer_control_test.go) 的 `TestReviewExplicitUpgradeChainPG`。固定候选原始结果见 [independent-control-final.log](independent-control-final.log)（该组合中的另一个 service 夹具当时配置失败，另见下文）；临时整合树同一反例仍失败见 [merged-control-boundaries.log](merged-control-boundaries.log)。后者同时确认真实 PG `TestPlatformAuthBoundaries` 通过。两轮产品失败均为明确断言失败，不是超时、跳过或编译失败。

建议在原验证器中修复：从可信显式入口连续追踪主导航链，核对各跳的响应 Location、状态、相邻 attempt 索引及最终主响应归属；不要把任意 icon/辅助请求中出现相同 URL 当作主链终点。保留隐式同端口 TLS 确认、固定 IP/原端口计费、同端口或80→443、禁止降级以及失败证据。只需边界修正和相应正反例，无需另造协议或无关重构。作者须交新固定 SHA/tree，复审此项和合法多跳/资源证据；当前报告不批准未来整合树。

## Service 与成本模型

独立 PG 定向复跑 [candidate-control.log](candidate-control.log)，所选 DB 测试实际执行、无 skip：

- 分批跨阈值：2050 阳性保留，最终64服务端点，晚到443/8443保留；普通42和密集868均全选。热868实际创建/领取/上传/完成217个任务并到达完成终态；冷868为73批，二者严格分开。
- 两分片并发、序列1/0/2/2乱序重放、cap=8：1204唯一凭证→8已选，晚到80/443/8080/8443保留。早派只限固定优先集合且受小 cap 的优先前缀约束，避免早来的非优先噪声占预算。
- 已有 receipt/retry/coalescing 用例通过，已领取/重试范围不改写；全部终态后再统选，失败及恢复耗尽仍保留凭证并补派；cancelled run 不派新任务。Run 锁串行化派发与收尾，finalize 先补派后判断 pending，不提前完成。
- 真实 PG 公平性证据：同目标最多4个 service lease，第二目标及时轮转；不能领第五个，取消后 quota 全释放。30s估计目标、60s Nmap、90s任务、四service槽及速率边界保持。

独立新增 [TestReviewServiceFailedLastSliceAPI](reviewer_control_test.go) 不依赖作者终态测试手工改 terminal：仅在领取前构造两段实际不相交 range，之后走 API。低分片上报40001被422拒绝；低分片80提前领取服务，后加22和高分片40001（含同序重放），已领取 payload 字节不变；低分片正常完成、高分片不可重试失败释放后，3凭证→3服务工作且 run仍running，没有提前完成。取消后 held quota=0。见 [independent-service-final.log](independent-service-final.log)、含后续真实服务完成及 Results API 的 [results-api-integration.log](results-api-integration.log)。

成本模型源码限定 `service_profile=nmap-light-v1`、近期首 attempt 样本；失败/不完整不能提供 healthy cost，只缩批，连续失败可降为1。健康样本按4槽整数波次估计，仍为建议模型，不是连接硬上限；status和dispatch调用同一估计器，PG scheduler用例通过。该模型可能受目标/网络差异影响，保守回退不能取消。

另独立做**只替换 adaptive.go 的隔离旧估计实验**：其余候选代码和测试保留，真实 PG 同样32份3端口/27s热历史，868凭证→868服务端点→**290任务**，与217预期比较故意失败，见 [isolated-old-cost-model.log](isolated-old-cost-model.log)。替换映射 [baseline-cost-overlay.json](baseline-cost-overlay.json)，源码取自精确基线。这不是重新构建旧生产包，也不是生产重测；它隔离证明290→217来自估计器。生产原261批与本地290批不能混同；相对261的任务数算术降幅约16.9%，相对本地290为25.2%，均不能宣称新生产耗时。

## 真实 Nmap、取消和 Agent 截止

使用已有解包 Nmap **7.80**、原 probes 数据，只监听/扫描127.0.0.1。代表性选择4/5静默端口，复用已审读夹具函数，未盲目重跑3端口、SSH、mixed等全套。原命令、端口、返回记录见 [nmap-waves.json](nmap-waves.json) 与 [nmap-waves.log](nmap-waves.log)：

| 本轮 | 秒 | TCP接受数 | 峰值连接 | XML覆盖 |
| --- | ---: | ---: | ---: | ---: |
| 静默4端口 | 26.539 | 20 | 4 | 4/4 |
| 静默5端口 | 52.514 | 25 | 5 | 5/5 |

没有省略未识别端口；XML service为空不被称为identified。峰值5再次证实 `max-parallelism=4` 不是总连接硬上限。作者 host-timeout2s 实测6.468s/无XML仅作为已核验原证据，本轮未重跑该工具单独场景。

本轮真实 Agent 2s独立deadline **2.007592s** 结束，四指定端口全部timeout/incomplete且有原因；受控子进程 deadline/cancel 约201/101ms，截止保留已解析阳性并补缺口，取消不伪造终态，1.2s标记证明派生子进程未逃逸。见 [candidate-agent.log](candidate-agent.log)。这些是loopback及进程测试，不是线上吞吐量证明。

## HTTP 报告、Probe 与 Browser/CDP

独立矩阵 [reviewer_agent_test.go](reviewer_agent_test.go) / [independent-agent-final.log](independent-agent-final.log)：

- batch及complete分别对400/413/422只提交1次，返回不可重试TaskError，无错误完成；batch保留seq、items数、SHA256、状态和原因，complete保留last_batch_seq。原续租/释放调用链在execute返回后停止执行/续租，释放理由有长度约束。
- 模拟请求已被服务端读取但响应丢失、以及只收到422头和截断body：均不被误认成确定永久拒绝，原内容原序号重放2次后完成。这是客户端未知提交状态反例，没有冒充真实数据库丢失响应实验。原408/409/429/503回归也通过，网络错误仍有界重试。
- 新反例先接受seq0，再对seq1返回413，同时第三个真实loopback请求正在等待：seq0保持已接受事实，seq1只拒绝一次，第三请求被取消，execute返回前退出，未发complete。作者真实release测试另外确认 stopped=true、retryable=false及队列释放。

`Probe=true` 的固定httpx源码仅改失败输出/回调（runner.go:2019、2074），没有启用TLSProbe/CSPProbe等新请求。真实连接拒绝与慢响应仍各1次尝试，底层diagnostic可见；helper的协议顺序、重试、TLS/redirect admission和预算测试通过，control失败结果保持incomplete且无Web命中/PoC。见 [helper-contracts.log](helper-contracts.log)、[candidate-control.log](candidate-control.log)。

Browser 的逻辑 `requests` 与累计 `permit_grants` 分离：真实过期重取逻辑1/grants2；前attempt已有5时累计7；helper伪造999被Agent覆盖；取消待授予不发终态观察。新字段精确匹配服务器payload累计计数，0..96边界保留，缺字段legacy校验保持。除作者真实PG用例外，本轮在其API场景中增加了独立额外断言：数据库已用1时，上报-1/0/2/97均422，1成功；旧attempt、暂停、过期、改变parent等原断言保留。见 [browser-grants-api.log](browser-grants-api.log)、[browser_grants_api_test.go](browser_grants_api_test.go)。该文件只通过overlay替换测试文件，未改产品代码。

身份、父观察、CFF SHA、fixed-origin、deadline和累计额度边界未削弱。**中央grant已提交但响应丢失**仍无法由Agent恢复确证计数：新字段精确校验会安全拒绝，保留失败而不伪造恢复；本补丁不新增恢复协议。完整browser不能掩盖基础缺口；base-error与cross-origin-base-error PG用例仍partial/incomplete，只有适用性not_applicable的时序补正变完整。

CDP仅nil→空切片，真实Rod `.Call` 请求序列化验证空seed、HEAD、204、显式空、UTF-8、二进制均通过，空body为JSON字符串 `""`，非空原字节不变；错误仍由原Call返回，未更改complete判定。[helper-contracts.log](helper-contracts.log) 是序列化/HTTP helper测试，**不是完整Chrome渲染集成**。本机euid997，默认root-owned隔离launcher不存在，[isolation-preflight.log](isolation-preflight.log)；未启动或绕过隔离。部署前仍需在原受控隔离环境验证空seed、HEAD/204、二进制/UTF-8以及取消/进程退出。

## 认证临时整合与 Results/API

固定候选、原证据和reviewer探针均保留在本审核工作区；只在自己的 `yimingy72/service-tail-review` 分支执行普通 `git merge --no-ff bd1dabfe…`。临时merge父提交依次为 **d4efd574…、bd1dabfe…**，commit/tree见表；没有操作作者分支。日志 [temporary-auth-merge.log](temporary-auth-merge.log)、[merged-identity.log](merged-identity.log)，完整相对认证main diff见 [merged-vs-auth.patch](merged-vs-auth.patch)。

自动merge只有api.ts共享，整合后相对认证main的该文件仍只有 `PortResult.service_state?` / `service_reason?` 两行。App、ui、ApiClient及其测试保持认证main原样，ApiClient类后缀SHA256均为 `db9c3950743c007dc0c3eb97bb10989037f7bf87e9eecb84eb3e202e8160d2e2`。其余候选产品文件与候选逐字节相同，见 [final-source-audit.log](final-source-audit.log)。

- Node22 TypeScript/Vite生产build通过，现有大chunk warning保留：[merged-web-build.log](merged-web-build.log)。
- ApiClient **9/9**通过，无skip：[merged-api-tests.log](merged-api-tests.log)。真实PG认证边界单项通过；20/14/6认证浏览器全套未重跑，因为生命周期实现未变。
- 真实PG Results API：发现中40001为deferred且无service观察；最后分片失败补派后变queued仍无观察；实际执行80以unknown/complete上报后才有service_observation_id、service_state=completed，不能把它称为未执行。
- 用上述真实API响应驱动**实际PortTable的React SSR**，只增加测试导出PortTable及真实useLoad缓存写入函数，未替换渲染分支或hook。3场景通过：等待发现/待识别、已执行未识别有服务详情、策略跳过/取消/失败无服务详情；特意设置target全局fingerprint_limited=true，确认不误标已执行行。见 [results-ssr.mjs](results-ssr.mjs)、[results-ssr.json](results-ssr.json) 和三份results HTML。策略/取消/失败行是额外UI fixture，前两组为真实PG返回。此为SSR语义检查，不宣称浏览器交互/tooltip截图检查。

候选单分支与临时整合的产品阻塞相同。最终作者修复及整合树仍须由协调者核对完整SHA/tree、差异与必要复审，不能直接用本临时merge当发布树。

## 工具、命令、失败与清理

核心验证用 [run.py](run.py) 记录UTC、argv、cwd、秒数和真实退出码到 [commands.jsonl](commands.jsonl)，各原始stdout/stderr为同名log。秒数含共享锁等待；不要误作纯测试耗时。所有重型build/test/SSR/Nmap命令使用 `/tmp/shen-scan-heavy-build.lock`，固定 `GOTOOLCHAIN=local GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB`。根Go1.25.0、helperGo1.26.0、Node22.23.5/npm10.9.9、PG16.2、Nmap7.80、git2.34.1，路径见版本日志和命令。复用已下载工具、只读包依赖内容；没有安装系统软件或编译native全套。前端依赖用本机认证reviewer已装的同锁版本目录硬链接副本，未跑npm安装改写依赖。

| 验证命令记录名 | exit | 解释 |
| --- | ---: | --- |
| candidate-control | 0 | 所选真实PG service/HTTP/browser/收尾/公平性回归，22.686s测试时间 |
| candidate-agent | 0 | 拒绝/重试、许可更新/取消、真实Nmap独立截止、进程组清理 |
| helper-contracts | 0 | full HTTP网络、协议、预算与Rod序列化，4.202s |
| independent-control-final | 1 | 两个真实产品反例；另service夹具当时rate设置错误，不计产品问题 |
| independent-service-final | 0 | 修正夹具后真实API最后失败分片、范围/不可改写、quota及scheduler一致性 |
| results-api-integration / results-ssr | 0 / 0 | PG服务状态/真实未知结果、SSR三场景 |
| independent-agent-final | 0 | 独立10种上报响应组合及先接受后拒绝/取消执行器 |
| browser-grants-api | 0 | 新字段真实数据库计数精确匹配、拒绝四种不匹配/越界 |
| nmap-waves | 0 | 代表性真实4/5静默波次，79.053s合计工具时间 |
| isolated-old-cost-model | 1 | 预期旧估计反例：290任务不等于新预期217 |
| merged-web-build / merged-api-tests | 0 / 0 | TS生产构建及9/9客户端回归 |
| merged-control-boundaries | 1 | 认证单项通过；两个HTTP链产品反例仍失败 |
| root-build | 0 | `go build ./cmd/server ./cmd/agent` |
| final-source-audit | 0 | 固定身份、产品一致性、两种diff-check |

如实保留的探针准备错误：`independent-upgrade-pg` 缺claim能力导致未领取；v2的permit request_id从0起导致400；v3遗漏冻结scan options导致422（**这些422不证明链正确拒绝**）。修正只在reviewer探针中增加能力、正数ID、原payload的scan options；setup-v1/v2/v3/v4副本保留。service首轮两片rate总额超配额，改为每片2500后通过。independent-agent首轮mock没返回有效permit，导致目标请求未发出和取消夹具失败；补足真实permit响应后矩阵及取消通过。首轮regex还误选既有纯loopback `TestReviewedVerifications…`，其通过不计入本任务验收；没有运行真实Nuclei。未以吞异常、降低断言、改实现制造通过。

Overlay范围全部在JSON中可复核：新增reviewer control/agent测试；browser仅替换测试加断言；旧模型实验仅替换adaptive.go为基线源码。其他生产文件未overlay，产品树tracked/index无本地修改。测试函数新增/调整和对应结果须结合日志名区分，不把旧夹具失败写成产品缺陷或通过。

独立PG仅监听127.0.0.1:25487，目录为本报告旁 `pg/`；测试各用独立schema，最终只剩public。已 `pg_ctl -m fast -w stop` exit0，PG及全部本轮Nmap动态端口关闭；Vite middleware server在finally关闭，无对外listener；Go测试fixture随进程退出。仅删除本次import生成的候选脚本__pycache__。保留PG目录及日志，未删除他人缓存或停止他人服务，见 [pg-final.log](pg-final.log)、[pg-stop.log](pg-stop.log)、[cleanup.log](cleanup.log)。最终磁盘剩余约3.5GiB。

## 生产归因和发布边界

沿用独立只读诊断，未重复生产操作：取消尾部九任务均短时正常attempt1且无上传失败；.85阈值前已派989，.3为密集小批排队。较早6个HTTP的3265次422及11个browser的271次422属于不同任务。历史拒绝body未入库、没有逐时CPU/RAM/领取拒绝曲线，本审核不恢复历史body、不量化全部80分钟来源，也不把HTTP incomplete统一改为成功。

产品合并须先关闭上述P2，再核对作者最终整合树。完整隔离Chrome验证仍是部署前明确待办；当前测试不能证明生产新耗时，也不授权发布、恢复已取消运行或生产扫描。其余测试通过说明本机边界内行为符合预期，不等于已部署。

交接内容已写入 [AUTHOR_HANDOFF.md](AUTHOR_HANDOFF.md)。尝试直接给作者 dispatch 发handoff时，Orca返回 `task_not_found`：该作者不是本reviewer的helper，只有协调者或其启动者能给它新工作，明确 **No effects were applied**。因此没有自行新建worker或重复发送，交接随worker_done交给协调者，由协调者安排作者修复及下一轮固定版本复审。
