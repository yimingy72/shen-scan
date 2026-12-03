# e9b08f2 父 HTTP 与 browser 子阶段覆盖合同调查

固定输入为 `e9b08f2abd503bbb41724206e497540ba6e86e2a` / tree `dc65072d9c717f5bcc1a79f973076a32e89abb7c`，调查分支 `yimingy72/parent-browser-coverage-e9b08f2`。旧 `yimingy72/service-tail-dispatch-fix` 保持 `4eb44010275ba3219f59b80c34da9fe462567426`，旧提交与验证材料未改。输入及旧报告摘要见 [INPUTS.json](INPUTS.json)。本报告对应只读调查阶段；随后授权的前端修复另建分支及独立报告，不改写这份调查结论。

**这批父 partial 是保留的阶段快照，后端并未遗漏最终合成。另有一个独立的前端终态刷新缺口，可以使已经打开的页面继续显示旧 pending；它不是数据库中的父记录需要改成 complete。**

## 已有生产证据与分母

本 worker 未访问生产，只分析运维交付的 `deployment-heartbeat-contract-e9b08f2` 文件。六对父子快照采集于 2026-12-03 21:59:43 UTC；三轮 API run 快照及推广后快照来源见输入清单和 [snapshot-analysis.json](snapshot-analysis.json)。本地重算脚本 [analyze-v3.py](analyze-v3.py) 不打开数据库或网络。

| 范围 | 原始任务 | 原始 complete | 原始 partial | 该批最终有效入口执行 | 最终 complete | 最终 partial |
|---|---:|---:|---:|---:|---:|---:|
| 三轮：6 个父 HTTP、6 个 browser、6 个后续纯 HTTP | 18 | 12 | 6 | 12 | 12 | 0 |
| 补充有限跳转/同 URL 图标/连接关闭 | 4 | 3 | 1 | 4 | 3 | 1 |
| 推广后 1 对父子 | 2 | 1 | 1 | 1 | 1 | 0 |
| 合计 | 24 | 16 | 8 | 17 | 16 | 1 |

24 个均执行 completed / attempt 1；16/24 是原始任务 coverage 分布，不能写成 24/24 采集完整。7 个父阶段 partial 经具体身份关联由 7 个合成子观察补全；另外 9 个纯 HTTP complete、1 个 EOF partial，故本批 17 个有效入口执行为 16 complete + 1 partial。CSV 的 18 个三轮任务明确有 `endpoint_count=1`；另外 6 行该列未导出，不能把空列当作 0 或 1。本地补核 `supplement-fixture.json` 的 4 个不同完整 URL/4 个任务、chain-audit 的 3 个成功主响应与独立 EOF，以及 `post-rollout-fixture.json` 的 1 个完整 URL/1 对父子；正式创建代码 `admin.go:298–306` 对每个完整 URL 建单入口任务。这批均有具体对应，跨 run 重复输入仍算不同执行；**不是所有复扫模式都可用“任务数减 browser 数”计算覆盖率**。

三轮的每个 browser run 在运维实际 API 快照中已经是 `status=completed, task_total=task_done=4, asset_count=http_count=2`；纯 HTTP run 是 2/2、2 个资产/端点。推广后是 2/2、1 个资产/端点。这是已有 API 实测，非本地推测。六个 child observation 的 coverage、JS/DOM 和 screenshot 均 complete，原 parent hash 与 binding 一致 6/6。六个父 task.error 为空、observation.error 为 null；EOF 的 task.error 同样为空，但 observation.error 真实包含 EOF，必须单列，不能只查 task.error。

## 合同及代码路径

1. Agent 的 [web_full.go:245](../../internal/agent/web_full.go#L245) 在基础 HTTP 完成后把需要浏览器的 JS/DOM、截图置 pending；`HTTPProgress.complete=true / active-disabled` 只表示当前 HTTP 指纹阶段按关闭主动指纹的选项结束。它不表示浏览器已执行。原 Probe 的 `wappalyzer-browser-js-dom` gap 保留基础采集器能力事实。
2. [web_browser.go:124](../../internal/control/web_browser.go#L124) 派发 browser 子任务；202–223 行冻结 task、attempt、completion、observation ID/SHA、Probe identity、URL、固定 IP、Host/SNI。236–258 行领取/接收时再次核对已接受的父执行与 SHA。父记录不应在子执行后原地变更。
3. 子结果上传经 [agent.go:1006](../../internal/control/agent.go#L1006) 调用 `mergeBrowserObservation`，再为**子 task**插入新 asset。合成读取父正文/HTTP/指纹，保留原 Probe 身份，添加 browser 证据、JS 状态和截图元数据：[web_browser.go:374](../../internal/control/web_browser.go#L374) 至 447。只有基础 HTTP 无错误、正文 full、HTTP/主动阶段完成、无其他必要能力缺口、JS 与所选截图完成时，新观察才 complete。原父 partial 不被改写；子 helper 的 `browser.complete=true` 本身不足以抹除 base error。
4. [results.go:68](../../internal/control/results.go#L68) 的 `currentResults` 先筛已接受 attempt，再检查 child 的父 task/accepted attempt/completion/observation，存在已完成子资产才隐藏对应父资产。121–122 行按 `(target_key, 最终 URL；URL 缺失退 target)` 去重，优先有 HTTP 状态码，然后 observed_at/id 降序。这里不是无条件取全库最新，也不是把不同 attempt 拼接。
5. `/api/runs/{id}/http` 使用上述视图；返回子资产 ID、合成 coverage、browser、screenshot。`/api/runs/{id}/results` 的端点/技术/异常汇总也使用 `currentResults`，执行步骤数仍来自原 tasks。[admin.go:441](../../internal/control/admin.go#L441) 的 run summary 保留原 task_total/done，asset_count 排除对应父资产；http_count 统计有响应的 target+URL，不是采集完整率。[agent.go:1868](../../internal/control/agent.go#L1868) 在所有任务终态后排除由已完成子任务承接的父阶段 partial，再计算 run 状态。当前样本只有一个入口/父任务；不能将这条任务级排除无条件当作复杂历史多入口覆盖算法。
6. [Results.tsx:19](../../web/src/Results.tsx#L19) 的列表按 API 返回 row.id 开详情，按合成 browser.js_dom 显示“JS/DOM 完成”；[HTTPScreenshot.tsx:42](../../web/src/HTTPScreenshot.tsx#L42) 使用该 child asset ID 请求受保护截图。[web_screenshot.go:127](../../internal/control/web_screenshot.go#L127) 核对 child accepted attempt 和父 completion 才返回 PNG。新鲜列表/详情的这条路径会展示最终截图，并不会因为历史父 pending 去请求不存在的父截图。
7. `/api/observations/{id}` 按指定 ID 返回原观察，**不会把历史父 ID 自动重定向成子 ID**，见 [results.go:302](../../internal/control/results.go#L302)。这是可审计阶段记录的语义。子 evidence 中仍有原 Probe gap；[WebCollectionEvidence.tsx:170](../../web/src/WebCollectionEvidence.tsx#L170) 在有 browser 阶段时不再把该原始 gap 当作当前未执行警告，另展示 JS/DOM 规则计数与结果。

规则计数 `7192 evaluated + 3 unsupported + 0 incomplete = 7195` 表示支持的规则在有限观测窗口完成。helper [browser_protocol.go:267](../../cmd/web-probe-worker/browser_protocol.go#L267) 把 unsupported 显式编码为 not_applicable，保留原因，未把它们写成 not_matched。Control 校验 evaluated+unsupported=total、incomplete=0 及所报规则状态。[web_browser.go:311](../../internal/control/web_browser.go#L311)。UI 同时显示“已求值 7192/7195、不兼容 3、未完成 0”；不能宣传 7195 条均执行成功。

## 与旧 cross-origin 汇总问题不同

PR11 处理的是父 completion 事务内先 `completeOutcome`、后 `markBrowserCrossOriginNotApplicable` 的顺序：观察已变为适用性终态，task 汇总却仍旧。现在 [agent.go:1196](../../internal/control/agent.go#L1196) 先判断/派发 browser，再 `completeOutcome`。跨源不适用情况不派生 browser，仍保留跳转限制及真实 base error；它与本批已有真实子任务并完成的路径不同。本批父子差异不能靠修改父 SHA 记录修复。

现存定向合同测试包括 `TestPostgresBrowserPhaseMergeBudgetAndFence`（完整、browser unavailable、base error preserved、跨源及跨源+base error）、`TestPostgresBrowserUnsupportedRulesAndCrossOriginNotApplicable`、`TestPostgresScreenshotArtifactServing`（受保护 PNG、重放幂等、旧父 attempt 404）。前两项在既有 `docs/validation/service-tail/evidence/http-browser-contracts-pg.log` 有真实 PASS，本轮仅核读，没有重跑或把历史测试冒充 e9 新实测。文档 `docs/HTTP_BROWSER.md:35–57` 明确“先展示 HTTP、子阶段补全同一入口、分别保留截图/JS 状态”；`docs/WORKBENCH.md:18–27` 区分执行步骤、端点数与覆盖率。

## 具体剩余展示缺口及反例

`ResultsPage` 的 polling 只在 pending/running/paused 时开启（[Results.tsx:155](../../web/src/Results.tsx#L155)）；HTTPTable 将它映射成 10000 或 0。真实 `useLoad` 在 interval 变为 0 时仅清除 timer，初始读取 effect 不依赖 interval（[ui.tsx:107](../../web/src/ui.tsx#L107) 和 124）。因此“列表先读到父 pending，独立 run summary 先获 completed，随后停止结果轮询”会保留旧列表，终态页不再自动取到子记录。

本轮原始反例：[prepare-ui-repro.cjs](prepare-ui-repro.cjs)、[ui-hook-provenance.json](ui-hook-provenance.json)、[ui-poll-repro.cjs](ui-poll-repro.cjs)、[ui-poll-timeline.json](ui-poll-timeline.json)。使用精确源码提取的 cache/useLoad 和真实 React 19.3.1 effects，在无布局的 DOM 容器上运行；API 是进程内 fixture。初次读取父 pending，fixture 改成子 complete，interval 10000→0 后等待 11 秒仍只有 1 次读取；显式 reload 第 2 次立即拿到 child complete 与截图元数据，8 个断言通过。**这证明真实 hook 的刷新缺口，不等于真实 ResultsPage 浏览器验收；后者按新授权在独立修复报告中补齐。**

旧详情还有直接相关情形：用户在子完成前打开父 ID，`EvidenceDrawer` 固定读取该 ID、默认无轮询，列表更新也不会自动换选该 ID。历史内容正确，但仍用“等待补充”的当前状态措辞，缺少阶段快照提示。不能修改父观察，也不能只凭同 URL 拼接别的 attempt；可在终态补读后换选正式结果关联或收起旧详情并清晰提示重新查看。

最小修复范围优先 `web/src/Results.tsx` 与局部回归：运行态→completed/partial/failed/cancelled 做一次最终补读，处理在途请求与 run/filter/page 切换，不开启永久轮询；旧详情标明/收起或通过正式结果换选。无需改变 Control/Agent/helper、父 SHA、身份、请求预算或鉴权协议。共享 `useLoad` 的取消/缓存合同不应为此全局重构。该项为独立前端展示缺陷，未观察到后端最终 coverage 合成遗漏。

## 供复扫运维采用的统计定义

- 原始执行台账：按 run、task.type、`payload.phase`（HTTP base/browser）、state、attempt、outcome、coverage 分组，保留 task.error；同时读取 accepted observation.error。`completed` 不等于采集完整，pending 的历史阶段字段不等于此时仍 queued。
- 最终入口视图：只纳入已接受执行；browser 必须与父 task/accepted attempt/completion/observation 一致，子已完成且有对应 accepted asset 后才替代父观察。保留子合成 coverage、base error、JS、截图、not_applicable/unsupported，未完成或 failed/cancelled 的子不得算 complete。若无可用子，父结果继续保留，并另列真实 child task 状态，不能把其 pending 文本当实时队列状态。
- UI 端点分母：按每个 run 内 target_key+最终 URL 的正式 latest 规则去重；`status=all` 包括无响应/EOF，默认 responded 仅表示收到 HTTP 状态码。它可能合并多个原始入口，不能用该端点数证明所有输入已覆盖。原入口级验收应另用 run+父 accepted execution+work_key/entry_id 保留每个分配工作的结果与未执行原因，再按具体 observation binding 合成；不要跨 run、跨 attempt 或只凭 URL 合并。
- [read-only-statistics.sql](read-only-statistics.sql) 给出按一个明确 run_id 限定的 raw task 与正式 endpoint latest 分组，包装为 REPEATABLE READ READ ONLY，原 `currentResults` CTE 直接从固定源码提取。**本 worker 未在任何数据库运行该 SQL**；它提供 endpoint 统计，不冒充原始入口全覆盖。当前样本完整分组见 [raw-task-groups.csv](raw-task-groups.csv)。

## 执行与未验证边界

本轮只有本地文件分析、git 只读/新分支及轻量 Node hook 反例。命令退出码见 [commands.jsonl](commands.jsonl)：Node 22.23.5；抽取 hook 使用已有 TypeScript `--noCheck` 转译，退出 0；真实 React 生命周期 fixture 退出 0。该转译不是生产 TS 类型检查或完整页面构建。离线数据分析 v1 因上述 6 行未导出 endpoint_count 失败；v2 把推广后原始 assets 当作有效视图，断言只有 1 行失败；v3 分别断言原始 2 行父子、API 有效 1 行，并从实际请求/捕获补足单入口证据后通过。v1/v2 脚本、stderr 与初稿全部保留，没有用删除失败行通过统计。未运行 Go/PG、扫描 helper、Chrome、生产请求或公网扫描，也未改变旧分支、旧报告或 Nuclei 策略。没启动本地 PG/监听，无相应清理对象。

未验证本次完整 /24 的最终结果、浏览器当前页面实际渲染，以及一般历史多入口/多次观察碰撞的所有组合；运维交付的生产截图成功是原实测，本调查不复述为自己访问所得。后续前端修复与完整页面验收不应修改这次固定 e9 生产扫描中的任何数据或版本。
