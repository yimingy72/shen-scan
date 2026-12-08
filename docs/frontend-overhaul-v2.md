# 前端工作区改造交付记录

分支：`feat/frontend-overhaul-v2`。已变基至抓取确认的 `origin/main`：`0d7d032a9d362fba3659ce0e37d4827f92803a43`，仅本地提交，不推送、不创建 PR、不部署生产。

## 变基至 0d7d032a 的保留项与验证

- `git fetch origin` 后确认 `origin/main` 为 `0d7d032a`，改造提交直接以该提交为父提交；旧 `49d1d87` 的产物记录仅作为下方历史资料。
- 保留上游登录验证、会话 lifetime/401 fencing、注销后的浮层隔离，以及 StrictMode 安全的终态结果刷新；相同响应复用仍经过会话和请求取消检查。
- 保留 PR #33 的 PNG/WebP 媒体类型规范化、截图 ID/digest/正字节数/状态校验、入口与截图页最终 URL 区分、历史 URL 未记录提示、主动指纹和采集停止原因。新画廊及筛选使用同一存储有效性标准，不能把仅有 digest 的记录当成已保存截图。
- 保留 WAF 原始响应正文、静态惰性 DOM 的来源、截断标志与 SHA-256；复用原有证据组件，在新抽屉中仍能分别查看 HTML/正文、DOM/WAF 证据和原始报文。
- `RuleSources.tsx` 与 `webCollectionReasons.ts` 相对 `origin/main` 字节相同；PR #38 的来源、执行包、增量整理快照/候选、逐条整理结果下载和准入提示原样保留。
- 保留手动节点在停池时预设参与状态的资格判断、`expected_session_id` 维护操作及文案；云设置、节点详情正文与上游对应组件内容一致。服务列表继续显示上游的 `service_state`/`service_reason`。
- 后端差异仅限新增只读 overview、结果查询筛选及对应检查；上游 HTTP 轻量 `http_progress` 投影、端口服务状态查询和其余前后端文件完整保留。

本次严格限定验证：

```text
tsc --noEmit -p web/tsconfig.app.json                 PASS
npm --prefix web run build                          PASS (Vite 5.80s)
go build ./internal/control                        PASS
TestResultQueriesListPerformanceAndDetailFidelity   PASS
TestReadOnlyResultFacetsPostgres                    SKIP: CONTROL_TEST_DATABASE_URL is not set
```

仅进行一次 production preview 核心页冒烟，使用合成数据：登录、工作台、四阶段概览、目标/端口、HTTP 组合筛选与清空、证据抽屉切换、WAF 原始正文/静态 DOM 与 HTML 区分、无有效引用不请求截图、截图画廊、手动节点控制入口、云设置、来源整理快照/执行包/逐条结果入口、创建表单和 390px 窄屏均通过。console error / warning 均为 0；HTTP DOM 50 行，图片请求峰值 4，文档宽度 390px。没有新增单测文件，没有运行全库、race、扫描引擎或外部工具测试，没有执行真实扫描或云操作。

本次构建最大 JS 分块为 `307.60 kB`，Results 入口 `44.81 kB`，Workers 入口 `40.70 kB`，CSS `33.35 kB`；没有额外构建 `0d7d032a` 基线，因此不将旧基线的体积/耗时比较冒充为当前主线比较。完整本次日志和截图在忽略目录 `.cache/frontend-rebase/`。

## 显示

- 新的工作台、任务指标卡片、四阶段进度、失败分类与活跃节点概览；阶段分母为当前已生成的任务数，会随发现结果增长，不是预计耗时。
- 统一主色、文本、边框、间距、卡片与表头 tokens；调整导航、密度、视觉层级、骨架屏和移动端布局。
- HTTP 状态码区分成功、跳转、客户端与服务端异常；保留端口覆盖不完整、指纹受限、候选指纹等重要状态。
- 截图画廊与占位态区分完整、部分、疑似空白、无图、非 HTML、排队与失败；详情展示原始状态、URL、标题与证据。
- WAF 标签基于现有防护指纹，403 本身不会被当成已确认的 WAF 拦截；均匀 dHash 仅标为“疑似空白”。

## 结构

- 导航收敛为扫描任务、任务工作区、节点与设置、指纹库；工作区统一容纳概览、资产/端口、HTTP、截图、PoC 与失败记录。
- 拆出 `Workspace`、`RunsPage`、`CreateRun`、`RunActions`、`HTTPResults`、`TargetDetails`、`EvidenceDrawer`、`RunInfo`、`RunMonitor`、`CloudSettings`、`WorkerDetails` 和 `useLoad`，避免列表、创建表单、云设置和证据视图相互牵连。
- 指纹/风险徽章移至轻量 `RuleBadges`；结果详情不再为了引用徽章而静态加载整个指纹编辑页面。
- 新增一个只读阶段汇总接口；扩展现有结果分页查询的筛选条件。未修改扫描、准入、速率、调度、代理、任务写入、规则快照或云实例操作语义，也没有数据库迁移。

## 交互

- 搜索输入防抖、即时反馈与一键清空；支持 IP、端口、服务、指纹、标题，以及 HTTP 状态码、截图、防护指纹和异常类型的组合筛选。
- 服务端先筛选再分页；目标搜索中的端口匹配使用完整的当前观测，而非卡片上被截短的端口数组。
- 目标详情与证据抽屉保留主列表的位置、分页和筛选；证据支持上一条/下一条、键盘 ↑/↓、Esc，以及 URL、IP:Port、指纹、报文复制。
- 截图、HTML/正文、DOM、防护/指纹、原始报文和采集路径分标签按需展示；正文以文本显示，不执行采集页面脚本。
- 任务创建期间保留保存状态，防止关闭表单后误认为请求已取消；任务操作有明确忙碌反馈。原有取消、缩容、停池确认及 `expected_generation`/`expected_session_id` 保持原样。
- 指纹库增加即时搜索和清空筛选；PoC 仍需显式开启。

## 性能边界与原始产物对比（历史记录）

- 保留现有服务端分页：目标、HTTP 每页默认 50，最多 100；端口每页 50。没有一次性将数千资产装入 DOM。
- 缩略图只在可见区域附近请求，使用缩略图接口、`loading="lazy"`、`decoding="async"`，截图网络请求最多同时 4 个；完整图片只在预览标签打开时加载。
- 不活跃页面及隐藏文档停止轮询并中止未完成请求；恢复可见时按缓存新鲜度刷新。连续轮询不重叠，过期结果不会写入缓存。
- 对相同响应文本复用已有对象，跳过重复 JSON 解析和列表重绘；不深拷贝大对象。完整观测详情不驻留在列表缓存中，未变化的任务列表不重复序列化到 sessionStorage。
- 登录后的工作区、创建表单、云设置、节点详情、证据、任务信息及 PoC 视图按需分块；主目标/HTTP 列表与抽屉状态、任务计数刷新隔离。

以下是原始旧基线 `49d1d87` → `77b4198` 的历史记录，不是与最新 `0d7d032a` 的比较；使用当时同一依赖锁文件、Node 22.14.0、`npm run build` 的本机产物；gzip 列统一使用 level 9 压缩逐文件求和，单位为字节。

| 指标 | 旧 49d1d87 基线 | 原始 77b4198 改造 |
| --- | ---: | ---: |
| 全部 JS raw | 1,278,373 | 1,309,562 |
| 全部 JS gzip | 408,866 | 433,259 |
| CSS raw | 23,796 | 33,350 |
| CSS gzip | 5,565 | 7,252 |
| 最大 JS 分块 raw | 742,350 | 307,279 |
| Results 入口分块 raw | 49,323 | 38,987 |
| Workers 入口分块 raw | 63,212 | 39,419 |
| 最终构建日志内 Vite 用时 | 2.90 s | 5.87 s |

总 JS raw 增长约 2.4%，gzip 增长约 6.0%；最大分块减少约 58.6%，功能视图拆到按需加载的分块。入口分块数值不等于完整页面的所有依赖体积。构建期间观察到 1.56–5.87 s 的波动，未做受控速度基准，不宣称构建或扫描引擎加速。

真实基线输出摘要：

```text
✓ 3106 modules transformed.
dist/assets/Results-CksVohSm.js       49.32 kB │ gzip:  15.62 kB
dist/assets/Workers-CnJGaTFN.js       63.21 kB │ gzip:  21.10 kB
dist/assets/ui--Q8d8tvb.js           742.35 kB │ gzip: 240.30 kB
(!) Some chunks are larger than 500 kB after minification.
✓ built in 2.90s
```

原始改造输出摘要：

```text
dist/assets/Results-DkQZg-I0.js       38.98 kB │ gzip:  13.31 kB
dist/assets/Workers-DYfQQRqp.js       39.41 kB │ gzip:  14.72 kB
dist/assets/table-qN47dXF_.js        241.35 kB │ gzip:  73.80 kB
dist/assets/ui-BwLqs9nt.js          307.27 kB │ gzip: 104.48 kB
✓ built in 5.87s
```

Vite 展示的 gzip 值使用它自身的压缩方式，上表使用统一 level 9，因此两者略有不同。完整日志与本地截图位于忽略目录 `.cache/frontend-overhaul/`，没有提交真实扫描数据。

## 原始最小验证（77b4198 历史记录）

- `tsc --noEmit -p web/tsconfig.app.json` 通过；最终 `npm --prefix web run build` 内再次执行类型检查并成功生成生产产物。
- `go build ./internal/control` 通过。
- 只运行受影响检查：`go test ./internal/control -run 'TestResultQueriesListPerformanceAndDetailFidelity|TestReadOnlyResultFacetsPostgres' -count=1 -v`。

```text
--- PASS: TestResultQueriesListPerformanceAndDetailFidelity
    CONTROL_TEST_DATABASE_URL is not set
--- SKIP: TestReadOnlyResultFacetsPostgres
PASS
ok  scanplatform/internal/control  0.081s
```

- 本地 production preview + 已安装 Playwright/Chromium 冒烟：登录、任务工作台、四阶段概览、资产/端口抽屉、HTTP、状态码+文本组合筛选、清空、证据键盘切换、截图、节点、云账号设置、指纹库、创建表单与 390px 窄屏通过；JS console error / warning 均为 0，文档宽度 390px。
- 冒烟使用合成的 256 目标、4,000 端口分页总数及 821 HTTP 记录；实际 HTTP DOM 为 50 行，完整流程截图请求峰值并发为 4，合计 24 个图片请求。这是渲染与交互验证，不是生产网络、数据库查询或扫描性能证明。
- Orca 自带浏览器在此主机返回 `browser_unavailable`，因此使用本机已安装的 Playwright/Chromium；没有增加项目依赖。
- 未运行全仓 Go/race、扫描 benchmark、独立 worker module、浏览器扫描引擎或外部扫描工具测试；没有执行真实扫描创建/取消、停池或云资源变更。

## 联调注意

- 前后端需使用匹配版本：新增 `GET /api/runs/{id}/overview`，HTTP 列表增加可选 `code`、`screenshot`、`waf`、`error_kind`，端口列表增加可选 `q`；旧调用和导出参数保持兼容，沿用原有结果 attempt/receipt/父观测隔离和轻量列表投影。
- PG 未配置，所以新增集成检查明确跳过；该检查覆盖分页前组合筛选、总数、旧 attempt 排除、重字段剔除、端口搜索与概览，应在有测试 PG 的联调环境执行。
- 浏览器阶段是浏览器任务数，可能同时承担 JS/DOM 与截图，不能解读成图片张数。失败记录为最近 20 个失败步骤，不是节点 stdout 日志流。
- 空白判断依赖已有 `dhash` 或停止原因元数据；历史记录缺少这些字段时不会臆测质量。WAF 标签和错误分类用于浏览与筛选，原始证据始终可查看。
