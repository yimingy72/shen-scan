# 结果页终态补读与历史详情验证

本地修复解决已打开的结果页在扫描结束后仍停留于父 HTTP 的 `pending` 状态，以及旧详情未说明自己是阶段记录的问题。后端父观察、子任务合成、真实失败及覆盖率合同保持不变。

## 固定输入与交付

- 基线：`e9b08f2abd503bbb41724206e497540ba6e86e2a`，tree `dc65072d9c717f5bcc1a79f973076a32e89abb7c`。开始时工作树干净；fetch 后从精确基线建立调查分支，再建立 `yimingy72/results-terminal-refresh-fix`。2026-12-03 23:36 UTC 再读远端 main 仍为该 SHA，没有吸收其他 main。
- 产品与持久回归提交：`a12234bde5d753cf0bc9495f1b9ab651768079df`，tree `35010b050bd4e36c1c50474acf5c8268e313bf8d`，唯一父提交为上述 e9 基线。之后报告提交仅收录证据、报告及测试截图时禁用过渡动画的两处选项，产品源码未再改变。
- 旧作者分支 `yimingy72/service-tail-dispatch-fix` 保持 `4eb44010275ba3219f59b80c34da9fe462567426`；其 service/HTTP 各轮报告及旧发布材料逐项校验未变。原调查分支保持 e9。
- 最终报告提交的完整 HEAD/tree/父及逐文件 mode/blob 清单保存在本工作区 `.cache/results-terminal-refresh/FINAL_REPORT.md`、`FINAL_IDENTITY.json`，并随 worker_done 交付；不在提交内声称能记录该提交自身的最终哈希。
- 相对 e9 的产品文件只有 [web/src/Results.tsx](../../../web/src/Results.tsx)。新增持久测试为 [fixture.mjs](fixture.mjs)、[browser-check.mjs](browser-check.mjs)、[browser-regressions.mjs](browser-regressions.mjs)，其他新增文件均位于本验证目录。完整路径清单见 [FILES_FROM_BASE.tsv](FILES_FROM_BASE.tsv)，原始证据摘要见 [evidence/MANIFEST.json](evidence/MANIFEST.json)。

没有 push、PR、合并、部署、生产连接或新扫描。本地结果交独立 reviewer，后续版本切换由协调者在当前固定 e9 完整复扫结束后安排。

## 根因与最小行为变化

真实 `ResultsPage` 的 run summary 与 HTTP/目标列表各自读取。run 从 pending/running/paused 变为终态时，HTTPTable 的轮询间隔从 10000 变成 0；[共享 useLoad](../../../web/src/ui.tsx#L107) 的 interval effect 仅清除定时器，初始读取 effect 不依赖 interval。若 summary 先看到终态，而最后一次列表读取仍为父阶段，列表不再自动读到已经合成的子观察。旧 `EvidenceDrawer` 另外固定读取打开时的 observation ID；数据库正确保留旧父快照，但界面未解释这个历史语义。

[Results.tsx 的局部 useResultLoad](../../../web/src/Results.tsx#L19) 复用现有 `useLoad.reload()`：同路径从轮询态转为终态时补读一次；终态视图重新进入且命中旧缓存时也补读一次。未缓存的终态首次进入使用原初始读取，不额外开启轮询。HTTP 列表、目标列表及其端口详情使用该局部包装，shared useLoad/缓存/ApiClient 均未修改。补读经过原有 sequence、AbortController、ApiClient 实例取消逻辑，旧在途响应不能覆盖新选择；补读失败保留错误，由明确的“重试”再次读取，不做终态永久重试。

真实终态仍保留 pending 的未执行阶段，列表显示“JS/DOM 未完成 / 截图未完成”，不继续暗示其正在排队；不修改后端 coverage 或转成 complete。旧详情有 pending 阶段时增加提示：“此详情保留打开时的采集记录，后续结果可能已更新。关闭详情后可从列表查看最新结果。”详情继续呈现原 ID 的原文。关闭后点击当前列表，使用正式 API 返回的当前 ID 打开子详情；没有按 URL 拼接、替换父记录、跨 attempt 合并或伪造成功。

此改动不改变 Control/Agent/helper、鉴权协议、浏览器扫描隔离、采样、任务终态、Nuclei、池规模、CPU/内存或请求预算。PoC 列表的采集策略与专用组件不在本次变更范围。

## 真实页面旧失败与新通过

测试运行的是 Vite 生产构建中的真实 App、ResultsPage、React effects、ApiClient 和截图组件。Playwright Core 1.56.1 驱动 Chrome 158.0.8127.107，`chromiumSandbox: true`，没有 `--no-sandbox`；Node 固定 22.23.5，React 19.3.1。重用本机已有测试工具，没有安装项目依赖或修改锁文件。

**替换层仅为 Control HTTP API 和截图响应。** 自有 Node 服务绑定 `127.0.0.1` 临时端口，返回有意构造的生产响应字段/状态时序；目标使用 `fixture.invalid` 与文档 IP，浏览器路由阻止其他 origin。该夹具不是真 PG/API 合成验证，也没有运行 Agent、采集 helper 或扫描浏览器。分页 `total=120`、单行页面与 1×1 PNG 是便于触发 UI 的合成数据，不能解读为真实资产数量或生产截图内容。

| 实际场景 | 精确 e9 旧构建 | 最终产品构建 |
|---|---:|---:|
| 首次 HTTP 列表请求，返回父 pending | 1 | 1 |
| summary 返回 completed 后，等待超过原 10 秒周期 | 11.5 秒 | 11.5 秒 |
| 自动读取最终 child 的 HTTP 列表请求 | 0 | 1 |
| 列表 JS/DOM 完成标签 | 0 | 1 |
| 当前 child ID 的截图请求（重新打开详情前） | 0 | 1 |
| 旧父详情的阶段历史提示 | 0 | 1 |
| 自动补读后继续永久轮询 | 无；因此旧状态滞留 | 无；一次补读结束 |

旧失败为 [before-v2/results.json](evidence/before-v2/results.json)、[请求时间线](evidence/before-v2/requests.json)、[旧页面截图](evidence/before-v2/after-terminal.png)，退出码 1，断言为 `terminal run must automatically read the final child result`。它在真实页面先打开父详情，再由自然 summary 轮询看到 completed；没有手工刷新列表。原 hook-only 反例仅作前期线索，未代替这一页面证据。

最终通过为 [after-v4-final/results.json](evidence/after-v4-final/results.json)、[请求时间线](evidence/after-v4-final/requests.json)、[终态历史详情截图](evidence/after-v4-final/after-terminal.png) 和 [重新打开子详情截图](evidence/after-v4-final/reopened-final-child.png)。额外断言实际 `img.complete && naturalWidth > 0`，同时校验旧详情只请求父 ID、原父说明仍在；重新选择后精确请求 child ID、历史提示消失、子详情截图可解码。没有使用仅“请求过 PNG”来代替图片解码验收。

本机没有 CJK 字体，PNG 里的中文显示为缺字方框，因此不声称已验证中文字体的视觉质量。相邻 `.txt` 是同一页面的真实 DOM 文本，中文语义与状态通过真实 locator 断言；1×1 测试截图为白色内容，图像可用性由解码断言及 observation ID 请求证明。最终捕获禁用有限 CSS 过渡，避免抽屉开启中途的截图；之前中途图仍完整保留。

## 定向回归与请求次数

14 个不同场景在同一最终产品源码/构建上有通过记录：v2 中 7 项通过，v3 在修正测试交互后通过余下 6 项，并新增真实 browser partial 场景。不是声称整次 v2 命令通过。每项完整请求、取消标记、DOM、截图及清理状态分别位于 [regressions-v2](evidence/regressions-v2/results.json)、[regressions-v3](evidence/regressions-v3/results.json)，汇总与源码 SHA 比对见 [verified-evidence.json](evidence/verified-evidence.json)。

| 场景 | 来源 | HTTP 列表读取总数 | 关键断言 |
|---|---|---:|---|
| partial-keeps-EOF | v2 | 3 | 切全部探测后，完整子与独立 EOF 并存；EOF 无完成标签/截图，原错误可打开 |
| failed-final-empty | v2 | 2 | failed 终态有一次补读，空结果不伪造 complete |
| cancelled-final-partial | v2 | 2 | cancelled 有一次补读，保留未完成而非排队/成功 |
| terminal-inflight-fenced | v2 | 2 | 父请求在途，终态补读取消旧请求，迟到父不能覆盖子 |
| run-switch-fences-old | v2 | 3 | 切 run 后只显示新 run，旧请求已取消 |
| initial-terminal-normal-http | v2 | 1 | 初次进入已有终态普通 HTTP 正常，未选 JS 不显示完成/排队 |
| logout-relogin-fence | v2 | 3 | 退出卸载工作台，同令牌重新登录不能接收旧实例响应 |
| partial-browser-stays-partial | v3 | 2 | browser partial 与响应不完整保持，不改 complete |
| filter-and-page-fences | v3 | 7 | 搜索迟到响应与分页请求均取消，不覆盖当前搜索/页 |
| terminal-cache-revisit | v3 | 2 | 终态重新进入 10 秒内的旧缓存，补读到子 |
| terminal-read-retry | v3 | 3 | 初读、终态失败、显式重试各一次；等待 11 秒不循环 |
| nested-http-final-refresh | v3 | 2 | 目标展开内的 HTTP 表也取到最终子 |
| nested-ports-final-refresh | v3 | 0 | 该场景用 ports API；终态 ports 请求一次，显示最终服务 |
| 401-relogin-fence | v3 | 3 | 401 卸载工作台，旧请求取消，同令牌新实例正常读取 |

列表读取总数包含用户显式切换查询/分页/登录所触发的初始请求，不等同于自动补读次数。所有固定时序的终态补读断言均为一次。分页在旧 page 2 请求被扣留时会暂时清空未缓存表的 total；此时 page 3 按钮并不存在，修正后的用例通过仍可见搜索切换回第一页，严格校验迟到 page 2 已取消且不能覆盖当前行，并未删除取消断言。

## 命令、来源与失败原件

所有执行命令、cwd、UTC 起止和退出码在 [commands.jsonl](evidence/commands.jsonl)，stdout/stderr 同目录。重型构建/客户端测试使用 `/tmp/shen-scan-heavy-build.lock`，环境固定 `GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB` 与 Node 22 路径。没有运行 Go/PG，因此不存在本轮数据库“通过但跳过”的说法。

| 命令记录 | 内容 | 退出码 / 解释 |
|---|---|---|
| baseline-types / baseline-build | 精确 e9 的 tsc 与 Vite 旧构建 | 0 / 0 |
| baseline-real-page | 首个 API fixture 登录响应缺 desired_workers | 1，夹具错误，未到产品反例 |
| baseline-real-page-v2 | 修正 fixture 字段，精确 e9 真实页面 | 1，预期复现旧缺陷 |
| after-build-v1 / after-real-page-v1 | 初版局部补读及历史提示 | 0 / 0，仅作为中间证据 |
| after-build-v2 / api-client-tests | 等共享锁 60 秒 | 1 / 1，进程未开始构建/测试，不记产品失败或通过 |
| browser-regressions-v1 | 未确认构建完成即开始的旧产物运行 | 1，整批作废，保留 INVALIDATED.json；仅停止自己的测试 Node |
| after-build-v2-retry | `npm run build`，完整 tsc + Vite + compress | 0，最终产品源码构建 |
| api-client-tests-retry | `npm test` | 0，9/9 ApiClient，0 skipped |
| browser-regressions-v2 | 最终产品，7 项通过 / 6 项测试交互错误 | 1，原脚本及失败证据保留 |
| browser-regressions-v3 | 修正交互的 6 项 + 新 partial 场景 | 0，7/7 |
| browser-final | 加图像解码与父 ID 不变断言 | 0 |
| browser-final-current-detail | 合法 PNG CRC，关闭旧详情后重开 child | 0 |
| browser-final-stable-capture | 同断言，截图停止 CSS 过渡 | 0，最终主路径证据 |

v2 的 6 项测试交互错误分别为 AntD 中文按钮可访问名称插入空格（刷新/重试）、目标按钮含图标名称、以及上述不存在的 page 3。修正仅按真实 UI 选择可操作控件并保留断言；版本副本及原失败未覆盖。早期 1×1 PNG 的 IDAT CRC 不正确但本机 Chrome 仍能解码；发现后修正 CRC，原图字节与脚本版本保留，最后两次主路径使用合法 PNG。它不是产品图片加载缺陷，未修改产品截图组件。所有证据边界均独立记录，没有将中间构建/无效运行视为最终验收。

最终产品 `web/src/Results.tsx` 的 SHA-256 由上述真实浏览器运行 provenance 与提交内容核对一致；Vite Results chunk 为 `Results-C8P3pkc1.js`，SHA-256 `88633bfdaa383ab0e3ab695414f49815e37738740c9247cd86f1c60f900f8255`。所有 dist 文件与 matrix 开始前的摘要逐项一致；首次构建是在提交前的工作树完成，provenance 中 HEAD 因而为 e9，不能仅凭 HEAD 推断是旧源码，必须结合 sources SHA。冻结产品提交收录的是同一源码。之后仅测试截图选项与文档变化，无需再编译产品。

`ui.tsx`、App、ApiClient、HTTPScreenshot、WebCollectionEvidence、package/lock 与所有 `web/tests` 逐路径比较 e9 全部相同；backend/cmd 差异为空。9 项客户端回归是本轮实际重跑。没有重跑无关 Service/Nmap 性能、认证浏览器大矩阵、Nuclei 或全仓检查。Vite 原有大 chunk 提示仍存在，未宣称构建无告警。

打包时全量 `git diff --check` 返回 2，原因是保全的原始 Vite 输出、DOM 文本/CSV 的尾部空格、制表符及 HTTP CRLF。原件不做空白规范化；排除原始 evidence 后，产品、持久测试、手写报告的同一检查返回 0。具体命令、退出码和原始诊断日志摘要见 [PACKAGING_CHECKS.json](PACKAGING_CHECKS.json)，不把全量检查写成通过。

可复用测试命令（从仓库根运行，`--out` 必须是新目录；先完成 `web` 中的生产构建）：

```sh
RESULTS_TEST_PLAYWRIGHT=/path/to/existing/playwright/package.json node docs/validation/results-terminal-refresh/browser-check.mjs --dist web/dist --out .cache/results-check-new
RESULTS_TEST_PLAYWRIGHT=/path/to/existing/playwright/package.json node docs/validation/results-terminal-refresh/browser-regressions.mjs --dist web/dist --out .cache/results-regressions-new
```

此参数只指定已有 Playwright Core 的依赖解析位置；本轮实际路径与版本在命令/provenance 内。脚本不启动外部扫描，输出自己的完整日志并关闭 browser/context/loopback server。

## 保留的后端调查与运维统计定义

原只读报告仍在 `.cache/parent-browser-coverage/REPORT.md`，SHA-256 `d9afd911d44eda0f3d508c10eec05c18a47ae1488e48714593bfaa641b51b192`；[冻结副本](evidence/readonly-investigation/REPORT.md)、[原始分组](evidence/readonly-investigation/raw-task-groups.csv)、[离线重算](evidence/readonly-investigation/snapshot-analysis.json)、[输入 SHA](evidence/readonly-investigation/INPUTS.json) 与 [只读 SQL 草案](evidence/readonly-investigation/read-only-statistics.sql) 一并保全。冻结报告的相对源码链接原以 `.cache/parent-browser-coverage/` 为基准，移入证据目录后不改写原文，正式仓库源码链接见下文。本 worker 没有执行其中 SQL。

后端事实：[Agent web_full](../../../internal/agent/web_full.go#L245) 保留父阶段 pending；[Control 派发与合成](../../../internal/control/web_browser.go#L124) 冻结父 task/attempt/completion/observation SHA，子合成继承 base HTTP，只有 base 无真实缺口且所选 browser/截图完成才 complete；[currentResults](../../../internal/control/results.go#L68) 按 accepted attempt 与具体父关联替代，再按 target_key + 最终 URL 选择有效 endpoint；[指定 observation 查询](../../../internal/control/results.go#L302) 保留历史 ID 语义。[run summary](../../../internal/control/admin.go#L441) 的原始 task 数与资产/有响应端点数不同，[finalizeRun](../../../internal/control/agent.go#L1868) 在终态处理已被完成子任务承接的父阶段。父 SHA 不变本身不足以证明 UI，前述 API 选择规则及页面独立反例分别回答两层问题。

| 运维交付的固定样本 | raw task complete / partial | 有效入口执行 complete / partial |
|---|---:|---:|
| 三轮 18 task：6 父 + 6 browser + 6 后续纯 HTTP | 12 / 6 | 12 / 0 |
| 4 个补充纯 HTTP 输入（含 EOF） | 3 / 1 | 3 / 1 |
| 推广后 1 对父子 | 1 / 1 | 1 / 0 |
| 合计 | **16 / 8，共 24** | **16 / 1，共 17** |

24 task 均 completed/attempt 1。7 个历史父 partial 经明确 binding 由 7 个完整子观察承接；其余 9 个 standalone complete、1 个真实 EOF partial。六对采样父 SHA 与子 binding 一致 6/6；这是原运维交付证据的重算，不是本 worker 新读生产。`HTTPProgress.complete=true / active-disabled` 只表示基础 HTTP 阶段已结束。7192 evaluated + 3 unsupported + 0 incomplete 的 unsupported 是有原因的 not_applicable，不是 7195 条规则全部执行成功；原 Probe 能力 gap 仍保留历史能力事实。

该批单入口合同已用实际输入/捕获补核：18 行 CSV 有 endpoint_count=1，另 6 行未导出该列，依据补充完整 URL/task 与单父子关联证明其执行分母，未把缺列默认为 1。**17 是该批具体入口执行数，不是所有模式的“task 减 browser”通用公式，也不是整个 /24 的完成率。**

运维原始台账应保留 run、task.type、payload.phase、state、attempt、outcome、coverage、task.error 与 accepted observation.error。最终有效入口应按 accepted execution 与具体 parent observation binding 合成；无可用完整子时保留父及实际 child 状态；真正网络失败、EOF、跨源限制、unsupported 和真实不完整都不能抹去。正式 `/http?status=all` endpoint 视图包括无响应；默认 responded 是有状态码的子集，不等于完整覆盖。target+最终 URL 去重可能合并不同输入，完整复扫的输入级覆盖还须保留分配的 work_key/entry_id，不可跨 run/attempt 或仅按 URL 合并。

这与 PR11 的 cross-origin not-applicable 汇总顺序缺陷不同：那个修复发生于父 completion 同一事务中的适用性判定/汇总先后；本批正常派发子任务、后续合成已正确。已有真实 PG 合同测试及历史通过日志在冻结调查报告逐项列出，本轮核读但没有重跑，未用 UI fixture 冒充数据库验证。

## 清理与剩余边界

所有有效页面用例均关闭自己的 context、browser、fixture 连接与监听；各用例和主路径的 cleanup 原始记录已保留。中间作废运行只停止自己的测试进程，未终止其他 worker、锁持有者或服务。未启动 PG，没有数据库清理对象；保留全部旧报告、失败原件和自有构建缓存，未删除他人缓存。

后端原样保留；本轮确认的产品缺口已作本地修复，仍待独立审核。尚未验证真实生产页面/字体、此次完整复扫最终数据、历史复杂多入口/多 attempt 的全部组合或生产性能变化。本地 API fixture 不补足这些边界。完整隔离扫描 Chrome 的后续受控验收、发布与部署由协调者接续；不能在当前 e9 对照扫描中途切换版本或改写历史记录。
