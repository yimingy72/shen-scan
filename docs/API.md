# API 摘要

API 前缀为 `/api`，请求及响应使用 JSON（SSE 实时流除外）。除健康检查（`GET /api/health`）、登录（`POST /api/auth/login`）、登出（`POST /api/auth/logout`）和当前会话查询（`GET /api/auth/me`）外，全部管理员接口（含 `/api/icw/*` 信息收集网关）统一校验 `HttpOnly; SameSite=Lax` `shen_session` Cookie 会话（变更请求 `POST/PUT/PATCH/DELETE` 须通过同源 CSRF 校验，推荐携带 `X-Requested-With: XMLHttpRequest`；不再接受静态 `Authorization: Bearer` 管理令牌）。错误响应为 `{"error":"原因"}`（ICW 上游错误可能同时包含 `detail` 与结构化 `error` 对象）。

## 管理接口

| 方法与路径 | 用途 |
|---|---|
| `GET /api/health` | 控制面及数据库健康 |
| `POST /api/auth/login`、`POST /api/auth/logout`、`GET /api/auth/me`、`POST /api/auth/change-password` | 管理员账号密码登录、注销、会话检查与改密（改密使其他会话失效） |
| `GET /api/scheduler/status` | HTTP共享许可额度、阶段队列和未来批次调优信息 |
| `POST /api/runs` | 创建扫描任务（支持 `poc_dispatch_mode: "fingerprint" \| "direct"`） |
| `GET /api/runs?summary=true` | 列表摘要，仅含前 2 条输入和真实 `input_count` |
| `GET /api/runs/{id}` | 完整任务与原始输入 |
| `GET /api/runs/{id}/poc-policy` | 冻结的 `poc_dispatch_mode`、PoC 选择策略、显式规则 ID、选中规则和逐条 `decisions`（用途、风险、来源、去重/冲突原因） |
| `GET /api/runs/{id}/export?format=csv&kind=targets` | 全量结果快照导出；`format` 为 `csv`/`json`（`kind=findings` 另支持 `markdown`/`md`），`kind` 为 `targets`/`ports`/`http`/`findings` |
| `GET /api/runs/{id}/findings/export?format=json` | 漏洞发现结果导出；支持 `format=json\|csv\|markdown`（默认 `json`），内置 CSV 防公式注入与 Markdown 脱敏汇总报告 |
| `DELETE /api/runs/{id}` | 管理员显式删除终态任务及关联结果，有活跃或未确认停止执行时拒绝 |
| `GET /api/storage/status` | 数据库大小、表估算体量及采样时点；缓存60秒，磁盘剩余未知 |
| `POST /api/runs/{id}/pause` | 暂停 |
| `POST /api/runs/{id}/resume` | 恢复 |
| `POST /api/runs/{id}/cancel` | 取消，保留已收到的结果 |
| `GET /api/runs/{id}/results` | 目标分页、筛选与统计 |
| `GET /api/runs/{id}/ports?target=...` | 单目标开放端口和关联 HTTP |
| `GET /api/runs/{id}/http?status=responded` | HTTP 端点；支持 `responded` / `no_response` / `all` |
| `GET /api/observations/{id}` | 完整已存储的观测与报文 |
| `GET /api/observations/{id}/screenshot` | 鉴权 PNG 首屏图；`thumbnail=true` 返回缩略图 |
| `GET /api/runs/{id}/findings` | PoC 结果；`status=matched/not_matched/error/all`、`purpose=discovery/verification/check`、`severity`、`q`、分页 |
| `GET /api/library` | 可执行规则列表；`kind=http/port/poc`、`purpose=discovery/verification/check`、`purpose_class=fingerprint/vulnerability/mixed/unknown/invalid`、`execution_profile`、`q`、`enabled`、`engine`、`source_id`、分页 |
| `GET /api/library/http-fingerprints` | HTTP 指纹去重目录分页；支持 `dedup=unique\|duplicate\|similar\|deduped`（工作台默认 `unique`）、`execution_mode=passive-ir\|active\|wappalyzer\|catalog-only`、`local_state=modified\|custom\|retired`、`source_id`、`engine`、`capability`、`enabled`、`q` |
| `GET /api/library/http-fingerprints/{id}` | 只读/来源管理 HTTP 指纹详情 |
| `GET /api/library/overview` | 全链路去重漏斗、4 协议 PoC 启用统计、来源卡片与 `go-fastpath-v1` 原生探测能力概览 |
| `GET /api/library/{id}` | 完整规则定义 |
| `POST /api/library` | 创建规则 |
| `PUT /api/library/{id}` | 修改规则，必须携带 `expected_revision` |
| `PATCH /api/library/{id}` | 启停，提交 `enabled` 与 `expected_revision` |
| `POST /api/library/{id}/reset` | 将本地修改的来源规则一键还原至上游最新状态 |
| `DELETE /api/library/{id}?expected_revision=N` | 持久删除内置或自定义规则 |
| `POST /api/library/delete` | 原子批量删除，`items:[{id,expected_revision}]`，返回 `deleted_count` |
| `POST /api/library/batch-enable` | 批量启停已入库规则 |
| `GET /api/library/products` | 可绑定产品名称，返回 `{items:[string]}` |
| `POST /api/library/import` | 原子导入 JSON / Nuclei YAML，默认禁用 |
| `POST /api/library/nuclei/validate` | 自定义 Nuclei YAML 干跑实时安全校验，返回通道兼容、建议产品绑定与风险标志 |
| `GET /api/library/sources` | 固定官方源状态、版本、统计和排除样例 |
| `POST /api/library/sources/sync-all` | 一键异步同步指纹与模板源；可选 `scope:"all"\|"http"`（默认 `"all"` 覆盖 `fingers`/`wappalyzer`/`nuclei-templates`）或 `source_ids` |
| `GET /api/library/sync-status`、`GET /api/library/sync-jobs/{id}` | 查询异步同步状态与单个同步作业分源阶段进度 |
| `GET /api/library/fingerprint-bundles` | fingers默认包、源版本和实际加载统计 |
| `GET /api/library/fingerprint-bundles/{digest}` | 下载固定摘要的完整被动执行包 |
| `POST /api/library/sources/{id}/update` | 后台检查并原子更新一个官方源 |
| `GET /api/library/sources/{id}/license` | 来源许可证全文和成功版本 |
| `GET /api/library/sources/{id}/catalog` | 上游原库分页；支持 `revision/kind/exclude_kind/purpose/purpose_class/engine/enabled/runtime/compatible/execution_profile/product/q` |
| `POST /api/library/sources/{id}/catalog/promote` | 将上游兼容 PoC 模板单条或批量（1–100 条）审核晋升入库（支持 `skip_existing`/`update_existing`/`enable`/`applies_to`） |
| `GET /api/library/sources/{id}/catalog/{ruleID}` | 上游完整 Rule、原始模板和 metadata |
| `GET /api/library/sources/{id}/files` | revision 文件分页，返回 path / SHA-256 / size / is_template |
| `GET /api/library/sources/{id}/files/raw?path=...` | 原始文件字节；可带 `revision` |
| `GET /api/library/sources/{id}/export` | 流式导出 revision ZIP；可带 `revision` |
| `GET /api/library/export?kind=http` | 导出完整规则 JSON；支持与列表相同的 `purpose` 等筛选 |
| `GET /api/workers` | Worker、指标、当前任务、`maintenance/session_id` 及 `nuclei_ready` / `nuclei_version` |
| `POST /api/workers/{id}/maintenance` | 独立维护开关，阻止新认领，不停止当前任务或变更云容量 |
| `GET /api/worker-pool` | 节点池状态及配置版本 |
| `PATCH /api/worker-pool` | 设置目标数量、启停池，需提供 `expected_generation` |
| `GET /api/cloud/aliyun` | 脱敏云配置 |
| `POST /api/cloud/aliyun/verify` | 验证云凭据和相关查询能力 |
| `PUT /api/cloud/aliyun` | 验证并加密保存配置 |
| `POST /api/worker-pool/setup-cloud` | 准备云网络 |
| `GET /api/cloud/aliyun/instances` | 云实例状态与历史 |

创建任务示例（文档保留地址仅用于说明格式，替换为实际授权目标）：

```json
{
  "name": "example-discovery",
  "targets": ["192.0.2.10", "192.0.2.0/28", "example.com"],
  "modes": ["port", "http"],
  "poc_enabled": false
}
```

创建 HTTP 任务可传 `web_scan_options:{"passive":true,"active":true,"js_dom":false,"screenshot":false}`。省略该对象采用上述默认；显式全 false 表示仅采集。四项互不依赖，截图不要求开启 JS/DOM 指纹。策略冻结在任务中，Run 与 HTTP 结果均返回选择范围；历史快照保留原执行。列表的 `screenshot` 只含状态、尺寸、摘要和标识，不含图像字节；详情和图像地址都按接受的执行凭证鉴权。见 [HTTP 浏览器能力](HTTP_BROWSER.md)。

HTTP 列表的 `http_progress` 仅投影已接受的 `complete` 与 `stop_reason`，不发送规则数组或原始报文。缺少摘要表示主动阶段未知，不能据此推断未执行或未完成。`screenshot.id/sha256/bytes` 来自存储校验接受的图片；worker evidence 中的摘要不代表已保存。`screenshot.url` 与 `evidence.browser.final_url` 保存截图时经实际文档核对的页面 URL（包含路由 fragment，敏感参数按导出摘要规则脱敏），独立于 JS / DOM 是否命中。与 HTTP 入口 `url` 分开展示；旧采集器缺字段时显示未记录，不能从网络 attempts 拼造 fragment。复用截图的 URL 归属于已接受的实际来源文档，由来源父证据另行校验范围。

列表使用 `limit`、`offset` 分页。完整端口覆盖按被接受的完成版本计算。P1新增独立的阳性端口凭证及Nuclei逐模板凭证：在有效执行中确认收到的这些证据可跨attempt保留；它们不替代完整端口区间覆盖。目标结果增加 `port_coverage`，端口列表增加 `port_observation_id/positive_port_receipt_id`，端口观测详情的 `positive_port_receipt` 包含来源task、attempt、batch和完整摘要。`task_total` 是内部执行批次数，派生任务后会增加；目标完成进度使用 `target_done / target_count`。

## 任务导出与清理

结果导出沿用列表的有效观测与独立阳性凭证语义，在一个只读数据库快照（`RepeatableRead` + `ReadOnly`）内读取全部分页。JSON 的 `target_quality` 保存全部目标质量，`items` 保存所选结果；CSV 的 `record_type` 区分质量行与结果行，`details_json` 保存结构化摘要，且所有单元格通过 `safeExportCSVCell` 拦截 `= + - @ \t \r`（含前导空白或 BOM）防止表格公式注入。`GET /api/runs/{id}/findings/export`（及 `/export?kind=findings`）支持 `format=json|csv|markdown`（`md` 自动归一化为 `markdown`），Markdown 报告按去重后的命中项汇总严重级别计数并自动脱敏本地回环代理（`127.0.0.1:<port>`）、HTTP URL 查询凭据与常见敏感赋值字段。`complete:true` / `export_complete:true` 仅表示导出文件生成完整，扫描质量看目标的 `port_coverage`、状态和错误。导出不含原始 HTTP 报文、截图字节或凭据。生成失败不返回成功附件。

删除请求体为空。`completed/partial/failed/cancelled` 且所有关联执行已停止才允许删除；`paused`、queued/leased 工作、有效许可或任何未释放配额返回409。成功返回 `{"deleted":true,"run_id":"..."}`；不存在返回404。共享规则库和指纹包保留。删除不会立即压缩数据库文件，也没有默认自动保留期。复制任务通过读取完整 `GET /api/runs/{id}` 后新建实现，不修改或重启原run。

## 信息收集工作台网关（`/api/icw/*`）

控制面 [`internal/control/icw_proxy.go`](../internal/control/icw_proxy.go) 与 [`internal/control/server.go`](../internal/control/server.go) 为信息收集工作台（`services/icw`）提供统一鉴权反向代理网关，对外不单独暴露 Python 端口：

### 网关认证、头清洗与流式行为

1. **统一会话与 CSRF 鉴权**：`/api/icw` 与 `/api/icw/*` 全部套用控制面 `s.admin` 中间件，强制校验 `shen_session` Cookie；所有变更请求（`POST` / `PUT` / `PATCH` / `DELETE`）必须携带 `X-Requested-With: XMLHttpRequest`（或满足同源 `Origin` / `Sec-Fetch-Site` 校验）。静态 Bearer Token 或未登录请求返回 `401`。
2. **内部认证头清洗与注入**：转发至 `SCAN_ICW_UPSTREAM_URL` 前，反代强制剥离客户端传入的 `Authorization`、`Cookie` 与外部伪造的 `X-Shen-Internal-Auth`；当配置了 `ICW_INTERNAL_PROXY_SECRET` 时，仅由控制面注入真实的 `X-Shen-Internal-Auth` 头。上游 `shen-icw-api` 校验不匹配时拒绝 `401`。
3. **路径重写与服务不可用（`503`）**：
   - `GET /api/icw/health` 重写为上游 `GET /api/health`；若未配置 `SCAN_ICW_UPSTREAM_URL`，控制面直接返回 `200 {"enabled":false,"status":"disabled"}`；已配置但上游不可达时返回 `503 {"error":"information collection service unavailable"}`。
   - `/api/icw` 或 `/api/icw/` 重写为上游 `/api/v1/`；其余 `/api/icw/<path>` 重写为上游 `/api/v1/<path>` 并透传查询参数。
   - 未配置 `SCAN_ICW_UPSTREAM_URL` 时，除 `/api/icw/health` 外的任意 `/api/icw/*` 请求均返回 `503 {"error":"information collection service not configured"}`；上游不可达或连接超时返回 `503 {"error":"information collection service unavailable"}`。
4. **绕过 gzip 缓冲支持 SSE**：控制面将 `/api/icw` 与 `/api/icw/` 独立挂载于 `gzipJSON` 压缩层之外（`FlushInterval: -1`、`DisableCompression: true`）。当路径以 `/events` 结尾或 `Accept` 含 `text/event-stream` 时，清除请求 `Accept-Encoding` 并取消写入超时（`SetWriteDeadline(time.Time{})`），响应头强制设置 `Cache-Control: no-cache` 与 `X-Accel-Buffering: no`，支持通过 `Last-Event-ID` 断点续传。

### 主要 `/api/icw/*` 路由族

| 路由族与路径 | 方法 | 说明 |
|---|---|---|
| `/api/icw/health` | `GET` | ICW 服务及 `SUBDOMAIN_CREDENTIALS_KEY` 可用性探活；未启用返回 `200 {"enabled":false,"status":"disabled"}` |
| `/api/icw/overview` | `GET` | 信息收集总览统计、活跃任务快照、近期任务与代理池概要（`proxies` 含 `icp_ready`/`tyc_ready`/`cn_ready`/`global_ready` 及 `manual_*`/`pool_*` 分组汇总） |
| `/api/icw/history`、`/api/icw/history/batch-delete`、`/api/icw/icp-domain-runs` | `GET` / `POST` | 统一情报任务台账分页检索（`keyword`/`status`/`kind`）、批量删除与可用于子域名任务的 ICP 域名历史 |
| `/api/icw/collection-runs`、`/api/icw/collection-runs/{id}`、`.../cancel`、`.../batch-delete` | `GET` / `POST` / `DELETE` | 创建、查询、取消与删除企业发现/股权穿透/ICP 备案异步任务 |
| `/api/icw/collection-runs/{id}/results`、`.../progress`、`.../events` | `GET` | 分页股权/ICP 结果、阶段进度与 SSE 实时事件流（`delta` / `progress` / `done` / `error`） |
| `/api/icw/collection-runs/{id}/icp-companies`、`.../retry-icp` | `GET` / `POST` | 按 `all/missing/pending/empty` 查看企业 ICP 状态，对缺失或失败企业发起补查子任务 |
| `/api/icw/queries`、`/api/icw/queries/{id}` | `POST` / `GET` | 同步执行企业查询及获取完整企业投资/ICP 结果快照（含事件游标） |
| `/api/icw/subdomain-runs`、`/api/icw/subdomain-runs/{id}`、`.../cancel` | `GET` / `POST` / `DELETE` | 创建（手动域名或 `source_run_ids`，上限 200 主域名）、查询、取消与删除子域名任务 |
| `/api/icw/subdomain-runs/{id}/results`、`.../sources`、`.../progress`、`.../events` | `GET` | 子域名分页结果（支持 `view=all\|web\|wildcard`、`http_alive=all\|alive\|dead`、`source`、`after_id`）、分源执行明细、阶段进度与 SSE 流（`result` / `progress` / `done` / `error`） |
| `/api/icw/proxy-pool`、`/api/icw/proxy-pool/summary`、`/api/icw/proxy-pool/manual`、`/api/icw/proxy-pool/{id}`、`.../batch-delete`、`.../cleanup` | `GET` / `POST` / `PATCH` / `DELETE` | 通用自动代理池列表筛选（`status`/`source`/`protocol`/`region`/`capability`/`keyword`）、全池健康汇总（含 5 态分态计数与 `icp_ok`/`tyc_ok`/`cn_ok`/`global_ok`）、手动入池、人工准入审批（`PATCH` `approved`）与一键清理（`scope=dead\|unhealthy`） |
| `/api/icw/proxy-pool/probe`、`/api/icw/proxy-pool/probe-all`、`/api/icw/proxy-pool/probe-status` | `POST` / `GET` | 通用代理池同步测活，以及全池后台异步测活（`probe-all` 或 `/probe` 传 `async_mode=true`/`probe_all=true` 返回 `202` + 单例防重入）与进度轮询 |
| `/api/icw/proxy-pool/queries`、`.../queries/{id}/run`、`/api/icw/proxy-pool/hunter/balance`、`/api/icw/proxy-pool/settings` | `GET` / `POST` / `PUT` / `DELETE` | Hunter 代理采集语法管理与运行、积分余额查询及代理池运行时设置（含 `allow_direct_bootstrap`、`hunter_egress_mode`、`hunter_source_daily_max_points`） |
| `/api/icw/proxy-sources`、`.../refresh-all`、`.../{id}/refresh`、`/api/icw/proxy-source-runs` | `GET` / `PATCH` / `POST` | 代理开源聚合源启停/刷新周期配置、全量或单源人工刷新（绕过退避冷却）及采集运行历史（终态含 `blocked` 与 `skipped_reasons`） |
| `/api/icw/settings`、`/api/icw/settings/manual-proxies/*`（含 `cleanup`、`probe-all`、`probe-status`）、`/api/icw/settings/subdomain-api` | `GET` / `POST` / `PUT` / `DELETE` | 代理与子域名 API 设置概览、ICP/天眼查手动代理增删改/批量导入/启停/单节点测活、一键清理（`scope=dead\|unhealthy`）及后台异步全量测活与进度轮询 |
| `/api/icw/settings/subdomain-sources`、`.../{id}`、`.../{id}/credentials`、`.../{id}/test`、`.../test-batch` | `GET` / `PATCH` / `DELETE` / `POST` | 37 源子域名配置中心：列表、按 `If-Match` 乐观锁更新 `enabled`/`proxy_mode`/`credentials`、清空凭据及单源/批量连通性与凭据测试 |

### v2.4.0 代理池 5 态健康状态机、一键清理与汇总契约

1. **5 态健康状态机与预算放行（迁移 `059_proxy_pool_health_statuses.sql`）**：
   - 自动代理池节点状态扩展为 **`active` | `degraded` | `error` | `probing` | `dead`**（同步修复历史全能力失败但仍标记 `active` 的僵尸节点，并按失败次数转入 `dead`/`error` 与写入 `proxy_dead_tombstones` 冷却墓碑）。
   - `claim_icp_budget` 与 [`ymicp_icp_budget.py`](../services/ymicp/ymicp_icp_budget.py) 放行 `active` 与 `degraded` 节点参与 ICP 全局并发容量核算与请求执行；主表按健康优先级排序并直显「无可用能力」标签与报错摘要。
2. **全池健康汇总（`GET /api/icw/proxy-pool/summary`）**：
   - 返回 `ProxyPoolSummaryResponse`，聚合自动池与手动入口实时可用容量：
     - 汇总计数：`total`、`routable`、`ready`、`cooling`、`probing`、`dead`、`disabled`、`icp_ok`、`cn_ok`、`tyc_ok`、`global_ok`；
     - 分组明细：`manual_total`、`manual_ready`、`manual_icp_ok`、`manual_tyc_ok` 与 `pool_total`、`pool_active`、`pool_degraded`、`pool_error`、`pool_dead`、`pool_probing`、`pool_icp_ok`、`pool_tyc_ok`（同步在 `GET /api/icw/overview` 的 `proxies` 对象提供 `icp_ready`、`tyc_ready`、`cn_ready`、`global_ready` 及上述分组计数）。
3. **一键清理失效节点（`POST /api/icw/proxy-pool/cleanup` 与 `POST /api/icw/settings/manual-proxies/cleanup`）**：
   - **自动代理池（`POST /api/icw/proxy-pool/cleanup`）**：请求体 `{ids?, days?, scope}`，返回 `{"deleted": N}`。未传 `ids` 时按 `scope` 清理：`scope="unhealthy"`（默认）清理 `dead`/`error` 及已完成探测但 `global_ok`/`icp_ok`/`tyc_ok` 均不可用的无能力节点；`scope="dead"` 仅清理 `dead` 节点（`days` 默认取 `proxy_pool_settings.cleanup_days`，支持传 `0` 立即清理）。
   - **手动代理（`POST /api/icw/settings/manual-proxies/cleanup`）**：请求体 `{scope}`（`"dead"` 默认，或 `"unhealthy"` 含 `dead` 与 `error`），无需勾选即可一键清理，返回 `{"deleted": N}`。
4. **后台异步全量测活与进度轮询**：
   - **自动代理池**：`POST /api/icw/proxy-pool/probe-all`（可选筛选体 `ids`/`node_ids`、`status`、`source`、`protocol`、`region`、`capability`、`keyword`/`q`、`include_dead`）或 `POST /api/icw/proxy-pool/probe` 传入 `async_mode: true` / `probe_all: true`，均返回 HTTP **`202`** 与 `ProxyProbeStatusResponse`；状态查询调用 `GET /api/icw/proxy-pool/probe-status`。未传 `async_mode` 且 `probe_all=false` 时，`POST /api/icw/proxy-pool/probe` 保持同步返回 `ProxyPoolProbeResponse`（触发全局冷却时返回 `429`）。
   - **手动代理**：`POST /api/icw/settings/manual-proxies/probe-all`（可选筛选体 `ids`、`status`、`protocol`、`keyword`/`q`）返回 HTTP **`202`**；状态查询调用 `GET /api/icw/settings/manual-proxies/probe-status`。
   - **单例防重入与状态结构（`ProxyProbeStatusResponse`）**：同一 `scope`（`"pool"` 或 `"manual"`）同时只运行一个后台作业；若已有作业在运行，新触发请求直接返回当前作业快照并置 `already_running: true`。响应包含 `job_id`、`scope`、`status`（`idle | running | succeeded | failed | cancelled`）、`running`、`already_running`、`total`、`done`、`healthy`、`ok`、`failed`、`skipped`、`limited`、`started_at`、`finished_at`、`message`、`filters`。服务优雅关闭时将取消在途作业并收敛为 `cancelled`。
5. **代理池运行时设置扩展（`GET/PUT /api/icw/proxy-pool/settings`）**：
   - 新增 3 个持久化字段（对应迁移 `058_proxy_pool_runtime_options.sql`）：
     - `allow_direct_bootstrap`（`boolean`，默认 `true`）：当自动/手动全球代理池为空时，是否允许对内置白名单 HTTPS 镜像（`follow_redirects=False`）直连冷启动拉取；
     - `hunter_egress_mode`（`"proxy" | "direct"`，默认 `"proxy"`）：Hunter 采集请求走已验证国内代理或服务器直连；
     - `hunter_source_daily_max_points`（`integer`，`0..500`，默认 `0`）：Hunter 渠道每日采集积分预算上限（`0` 表示禁用渠道消耗积分）。
   - 当数据库中 `hunter_egress_mode` 或 `hunter_source_daily_max_points` 为 `NULL` 时，自动回退至进程环境变量默认值。
6. **代理来源采集终态 `blocked` 与可读 `skipped_reasons`**：
   - `GET /api/icw/proxy-source-runs`、`GET /api/icw/proxy-source-runs/{id}` 与 `GET /api/icw/proxy-sources` 新增 `blocked` 状态及结构化跳过原因：
     - 常见 `skipped_reasons` 码：`automatic_budget_disabled`、`no_enabled_queries`、`source_cooldown`、`source_disabled`、`daily_budget_exhausted`、`no_hunter_key`、`query_not_due`、`blocked_or_rate_limited`、`bootstrap_direct_disabled`；
     - 运行与来源视图同步提供可读中文 `reason_message` / `status_note` 及实际出口 `egress_used`（`proxy_pool` / `direct_bootstrap`）；人工通过 `POST /api/icw/proxy-sources/refresh-all` 或 `.../{id}/refresh` 触发（`trigger="manual"`）时绕过源退避冷却。

## Worker 维护

管理员调用 `POST /api/workers/{id}/maintenance`，请求 `{"enabled":true,"expected_session_id":"当前会话"}`。开启时 session 可省略；提供但不匹配则返回409。关闭必须提交 `{"enabled":false,"expected_session_id":"当前会话"}`；缺少会话返回400，重注册导致会话变化时返回409，避免错误恢复节点。会话来自 Worker 列表或开启维护响应。

成功响应为 `{"worker_id":"...","session_id":"...","maintenance":true,"active_tasks":0}`。开关与 claim 使用同一 Worker advisory lock；开启响应前已提交的认领计入 active_tasks，开启后不再创建执行或启动额度。active_tasks 保守计入所有 leased 任务及 active/suspect/revoking 配额对应任务，不把过期租约当作已停证明。维护期间同一 request_id 的有效历史认领仍可重放，已有执行可以续租、回传和完成。开启后使用不同 request_id 的认领返回200和 `task:null`，原因 `worker_maintenance`。

维护标志在重注册和心跳后保留；它不更改 ready/running/draining/offline 状态、池 enabled/desired_workers 或 drain_reason。滚动升级先开启维护并等待 active_tasks 为0，再停止本机服务、安装并启动新 Agent，读取新 session_id 后关闭维护。不要用停用池或减少期望数量实现维护；这些仍属于云回收操作。

首次引入执行配额版本前，须在旧控制面以认领锁阻止新认领，等待所有 leased 任务自然完成，停止旧控制面后再次确认 leased 为0，再启动新控制面迁移。迁移不会为旧活跃任务伪造配额或停止证明。target_quotas保留独立的任务和实例/会话身份，删除run/task不会级联删除未知停止额度；仍需对应instance/session的真实停止证据释放。

## Agent 协议

独立 HTTP 选项使用 `supports_web_scan_options:true` 能力门槛；辅助工具需声明 `independent-web-options-v1`。浏览器子任务为 `type=http, phase=browser`，必须携带固定父观察记录、接受 attempt 和完成凭证，JS/DOM 与截图状态分别返回。Worker `spec` 增加 `browser_ready/browser_version/browser_unavailable_reason`，数值 metrics 增加 `browser_ready/browser_processes/browser_rss_mib/browser_cpu_percent`。浏览器 RSS 包括子进程，可能重复统计共享页。

Agent 以引导令牌调用 `POST /api/workers/register`，获得独立会话令牌。注册与 `POST /api/workers/heartbeat` 均上报 `nuclei_status`（`nuclei_ready`、`nuclei_version`），控制面投影至 `GET /api/workers`。随后通过 heartbeat、claim、renew、batches、complete、release 接口工作。

Agent 侧 Nuclei 4 协议安全隔离通道均在本地受控边界内执行：HTTP（`http-basic-v1`）通过 `scopeProxy` 限域代理并经 `http_permit` / `local-fetch-v1` 计费；TCP（`tcp-basic-v1`）与 SSL（`ssl-basic-v1`）通过 [`startTCPScopeProxy`](../internal/agent/tcp_scope_proxy.go)（绑定 `127.0.0.1` 临时端口锁定单目标 IP:Port，默认最多 16 连接、单连接 1 MiB / 总 4 MiB、10s 拨号 / 15s I/O 超时）与 [`admitTCPConnection`](../internal/agent/http_budget.go) 协作频控（兼容 `local-fetch-v1`）；DNS（`dns-basic-v1`）通过 [`admitDNSTarget`](../internal/agent/dns_guard.go) 校验公网多级域名并阻断裸 IP 与保留后缀（`.localhost`/`.local`/`.internal` 等），按域名以 `250ms` 最小间隔限流。

P2心跳响应增加`prefer_service`及`preference_ttl_seconds`（默认20秒），仅提示有空闲服务槽的Agent先尝试服务工作；不授予执行、连接或发包额度。旧Agent忽略新字段；新Agent对提示设本地有效期，失败或过期后恢复原顺序。`GET /api/scheduler/status`增加`service_pressure`，包括候选/采样数、窗口截断、队龄、成本样本和优先状态，不能将其估计当作完成倒计时。

Worker数值metrics增加`tools_processes`、`tools_rss_mib`、`peak_tools_rss_mib`，以及`masscan/nmap/httpx/web_probe/fingerprint/nuclei`各自的`*_processes`和`*_rss_mib`；还包括`connection_slots_used/connection_slots_limit`、`upload_queued_bytes`、`admission_paused`（0/1）。RSS仅统计直接受控进程，未知或不支持的指标缺省。详见[P2执行资源](P2_EXECUTION.md)。

Agent注册的`spec.port_cost_profile`报告实际Masscan可执行文件SHA-256（`masscan-sha256:<64位hex>`）。控制面在端口首attempt认领时冻结同名payload字段；它仅用于成本统计，不是claim能力门槛，重放和重试不重写。调度状态的`port_batch`增加`fixed_seconds:15`、`target_seconds:135`、`healthy_samples`、`variable_seconds_per_item`和`cost_profile`；原`seconds_per_item`仍表示观测总秒数/IP。可用节点身份混合或缺失时，`reason`为`cold_profile_missing_or_mixed`，使用原安全批次。详见[批次成本](P1_SCHEDULING.md)。

新版 Agent 在 claim 中必须声明 `supports_confirmed_stop:true`，表示执行器及其子进程退出后才发送 `release.stopped:true`。缺少该字段或为false的旧 Agent不能取得任何新执行或启动额度，认领返回200和 `{"task":null,"blocked_reason":"agent_upgrade_required"}`，仍可心跳和重放有效历史认领。新 Agent另提交 `use_rule_sets:true`。HTTP / service 任务返回 `rules_ref`，Agent 使用 Worker bearer token 调用 `GET /api/tasks/{id}/rules?worker_id=...&session_id=...&attempt_no=N` 下载冻结规则；控制面校验当前 lease、worker、session 和 attempt。

支持完整 Wapp 的 Agent 还提交 `supports_httpx_cff:true`。含 HTTPx 指纹的新 run 标记 `requires_httpx_cff`；未同时声明 rules_ref 和 HTTPx capability 的旧 Agent 不能领取该 run 的 HTTP task；已声明停止确认能力时，其他任务类型继续按各自能力过滤。这样不会把 `httpx-cff` 规则交给不认识该 engine 的旧节点。

`request_id` 保证认领重试幂等；`attempt_no` 隔离旧执行；`batch_seq` 和内容校验防止重复批次污染数据。任务在完成结果排空、批次确认和完成确认后才算完成。

P1新增 `supports_http_request_budget:true`，HTTP/PoC认领及历史claim重放均需该能力；端口与服务仍按已有能力过滤。兼容原始模板合批另需 `supports_nuclei_http_batch:true`，Agent实际检查Nuclei3.11.1和必要参数后才声明。批次payload的 `nuclei_batch_profile` 为 `nuclei-3.11.1-single-http-batch-v1`，最多4条同入口、单请求单matcher模板。任务存储保留原清单，认领响应只含无独立完成凭证的规则；已全部封账时可返回空rules，Agent无需再发送探测，仍须完成最终确认。合批不改变规则匹配范围或PoC默认关闭策略。

`POST /api/tasks/{id}/http-permit` 使用Worker会话令牌，请求：

```json
{"worker_id":"...","session_id":"...","attempt_no":1,"request_id":"1","connect_ip":"192.0.2.1","host":"example.test","port":443}
```

`request_id` 是每个执行内串行递增的十进制编号。成功或等待均返回200，字段为 `granted/server_time/valid_until/retry_after_ms/rate_rps/cluster_rps/burst`。发放许可的有效期至多500ms，重放不延长；等待期间在事务外重试。失败、过期、执行取消、session变化或额度冻结时不得写出HTTP请求。许可按实际连接IP归并，默认10/IP/s和250/集群/s，表示协作式请求准入速率，不等同网络到达的精确滑动窗口RPS。维护及回收排空状态中的现有有效执行继续受租约约束。

外部被动库任务另带 `fingerprint_bundle_schema`；Agent通过 `GET /api/tasks/{id}/fingerprint-bundle?worker_id=...&session_id=...&attempt_no=N` 下载该执行对应的固定包并校验SHA。管理员更新默认库不会改写已有任务的包身份。

租约 120 秒、发包许可 60 秒，Agent 每 15 秒续约。心跳与续约可携带停止动作；无有效许可不能继续发包。详细请求结构以 `internal/control` 和 `internal/agent` 的类型及处理器为准。

观测中的服务 Banner 或 HTTP 报文可以包含 NUL 字符。控制面在 JSONB 查询索引中以 `␀` 显示，另以 BYTEA 保存含该字符的完整回传观测；`GET /api/observations/{id}` 返回原始字段值。批次幂等校验仍使用原始内容，显示相同的不同报文不会被误认为同一批次。

## 规则与 PoC 数据

创建任务可设置 `poc_enabled:true`（允许 `http`、`port` 或 `service` 模式）及 `poc_dispatch_mode:"fingerprint" | "direct"`（默认 `"fingerprint"`）和 `poc_rule_ids:["poc-security-txt"]`。
- **`fingerprint` 模式**（省略 `poc_rule_ids` 或为空时自动选择）：只纳入 `vulnerability` 用途且无执行风险、带产品绑定的 Nuclei 规则，以及有产品绑定的 native 规则；`fingerprint`、catalog-only、不支持的 profile、`mixed`、`unknown`、`invalid` 和带 intrusive/fuzz/headless/code/OAST 等执行风险的模板不会自动进入快照。显式 `poc_rule_ids` 可以选中支持范围内的 mixed/unknown/风险模板，但不能绕过执行能力检查。
- **`direct` 模式**（指定 **1–20** 条 `poc_rule_ids`，必须同时设 `poc_enabled:true`）：支持已入库规则及上游 `nuclei-templates` 兼容目录模板直扫，跳过 `applies_to` 产品绑定门禁（`trigger_reason="explicit_direct_rule"`），但仍严格执行目标守卫、`validateRunPOCModeCompatibility` 模式约束（HTTP 需 `http` 模式、TCP 需 `port`/`service` 模式、SSL 需 `http`/`port`/`service` 模式、DNS 需合法公网多级域名目标）与执行通道校验；选中 `fingerprint`、不支持的能力或非法目标组合会在创建任务时返回 `400`。

默认 `poc_enabled:false` 不创建 PoC 任务。创建时保存 HTTP / 端口 / 所选 PoC 的规则快照、`poc_dispatch_mode` 及 `poc_decisions` 审计记录。

规则更新采用 `expected_revision` 乐观并发控制，冲突返回 409；详情和列表都有 `revision`。列表包含精简的 `match_summary`；完整定义从详情或导出接口获取。导入提交 `{ "format": "json" | "nuclei", "content": "原始文件内容" }`，JSON 一次最多 10,000 条。Nuclei 导入可指定 `execution_profile`（`http-basic-v1`、`tcp-basic-v1`、`ssl-basic-v1`、`dns-basic-v1`、`fingerprint-http-v1` 或 `legacy`），保存原始 YAML 字节并执行受支持的只读安全子集；省略该字段或传 `legacy` 保持旧版规范化导入。自定义模板创建前可调用 `POST /api/library/nuclei/validate`（请求体 `{"template":"...","applies_to":[...]}`，上限 1 MiB）执行干跑校验，返回 `valid`、`execution_profile`、`compatible_profile`、`suggested_applies_to`、`auto_run_eligible`、`execution_risk_flags` 与 `errors`。只有 `/api/library/import` 的请求体上限为 32 MiB，以容纳完整 Wapp 导出包经过外层 JSON 字符串转义后的膨胀；其他 JSON API 仍为 8 MiB。导出包可携带 `licenses` / `notices` 备份元数据。

执行型原始规则的 `nuclei` metadata 含 `template_id`、`execution_profile`（`http-basic-v1` / `tcp-basic-v1` / `ssl-basic-v1` / `dns-basic-v1`）、`content_sha256`、`request_count`、`purpose_class`、`purpose_reasons`、`risk_flags` 和原始 `info` / `classification`。平台规则 ID 与模板 ID 分开；导入、导出及 Agent 临时文件都保留原文字节。此类 PoC 规则必须是 `poc`、`applies_to` 产品绑定（`fingerprint` 派发要求）且 `catalog_only:false`。Agent 认领时声明 `supports_nuclei_http_original:true`；旧 Agent 不会领取新格式任务。

PoC 观测包含 `rule_id`、`rule_name`、`rule_revision`、`engine`、`severity`、`finding_status`、`evidence` 和 `purpose`；原始 YAML 执行另含 `template_id`、`execution_profile`、`content_sha256`。详情包含 `request_raw`、`response_raw`、`error`、`truncated`。verification 另含只读的 CVE / 类别 / 证据等级 / source pin metadata，以及按定义顺序排列的 `checks:[{request_raw,response_raw}]`。分类和 metadata 由控制面从冻结任务规则写入，不信任 Worker 自行上报。

`finding_status` 为 `matched`、`not_matched` 或 `error`。`findings` 接口返回 `{items,total,summary:{matched,not_matched,error,verification_matched,check_matched,discovery_matched}}`，只统计当前执行版本；`purpose` 可筛选列表。Run 的 `finding_count` 保持为全部 matched 的兼容总数，另有 `verification_finding_count`、`check_match_count`、`discovery_match_count` 和 `poc_checked_count`。

规则含 `applies_to:[产品名]`，多个产品为 OR 精确归一匹配；空绑定仅在任务显式选择或 `direct` 定向检测时执行。新快照持久化 `poc_policy:"fingerprint"`、`poc_dispatch_mode`、`explicit_poc_rule_ids` 和 `poc_decisions`；每条决策含 `selection`（auto/explicit/skipped/blocked/deduplicated/conflict/not_selected）、`class`、`execution_risk_flags`、`rule_revision`、`rule_source`、原因及源 source_id/revision/path/sha，去重条目另含 `duplicate_of`。旧快照兼容历史行为。findings 列表和观测详情包含 `matched_products`、`trigger_reason`（`http_technology`、`service_product`、`service_fingerprint_match`、`tls_endpoint_match`、`tls_product_match`、`domain_target_match`、`domain_product_match`、`explicit_direct_rule`、`explicit_unbound_rule` 或历史策略）。

规则列表响应的 `purpose_counts` 给出 PoC discovery / verification / check 数量。规则摘要和上游目录条目额外含 `purpose_class`、`purpose_reasons`、`purpose_risk_flags`（分类证据）、`execution_risk_flags`（实际能力风险）和 `auto_run_eligible`；legacy Nuclei 规则没有 `nuclei` 元数据，派生用途保存在顶层 `policy_class`，并由 `policy_class_version`、`policy_content_sha256`、`policy_source_path`、`policy_input_md5`、`policy_reasons`、`policy_risk_flags` 标识分类输入版本；`policy_input_md5` 是 `v1:` 前缀、模板字节长度+原文+来源路径的 MD5，仅用于缓存新鲜性，不是安全摘要。摘要和 `purpose_class` 筛选会同时识别顶层与 `nuclei` 字段，旧库缺失或过期值会在筛选前有界、CAS 安全回填。目录统计在 `GET /api/library/sources` 的 `stats.catalog` 中返回用途、协议、风险、完全重复/近似重复和冲突。HTTPx 规则的详情含单个 Wapp app 的原始 `fingerprint`；任务 rules_ref 只传执行所需字段。导出支持 `kind`、`purpose`、`q`、`enabled`、`engine`、`source_id`、`ids`（最多 1000 个）组合。

`purpose_class` 筛选在回填因并发修改达到两次写尝试仍未完成时返回 `503 Service Unavailable`、`Retry-After: 1` 和可重试的通用错误；不会用旧 `purpose_class` 继续返回 200/total。启动回填可记录未完成并继续启动，普通不带 `purpose_class` 的列表仅展示当前计算/回退值。下一次无并发请求会完成修复并返回准确集合。

`catalog` 响应为 `{items,total,revision,converter_version}`（当前 `ConverterVersion="9"`）。目录摘要含 `upstream`、`capabilities`、`purpose_class`、`purpose_reasons`、`purpose_risk_flags`、`execution_risk_flags`、`auto_run_eligible`、`default_disabled_reason`、`runtime_reason`、`catalog_only`、`execution_available`、`compatible`、`compatible_profile`、`http_basic_compatible`、`tcp_basic_compatible`、`ssl_basic_compatible`、`dns_basic_compatible` 与 `promoted`。Nuclei 上游同步会将可静态转换的 `fingerprint-http-v1` HTTP 指纹自动增量同步至 `rule_library` 并默认启用；PoC 模板仍严格保持 `catalog_only:true` / `enabled:false` 隔离，可通过 `POST /api/library/sources/{id}/catalog/promote` 审核入库（单次 1–100 条），`direct` 模式亦支持直接按兼容目录模板下发。若索引 metadata 含 PostgreSQL JSONB 不能保存的 NUL，摘要和详情增加 `catalog_sanitized_fields`，并用可见的 `␀` 展示索引值。

完整详情的 `template` 会按 Upstream revision / path 从 BYTEA 恢复，不取自 JSONB 索引副本。files 响应为 `{items:[{path,sha256,size,is_template}],total,revision}`；raw 响应带 `X-Content-SHA256`。raw 和 ZIP 始终返回未修改的源文件字节；ZIP 包含 `.shen-source-manifest.json`，不经过 JSON 导入端点。

Wapp source 更新会发布到可执行 `rule_library`；Nuclei source 更新除将 `fingerprint-http-v1` 增量发布至 HTTP 指纹库外，其余 PoC 模板仅发布到独立 catalog/files，不自动激活既有漏洞规则。catalog-only Rule 不能通过 CRUD 或 JSON 导入混入可执行规则库。

## 有限 Web enrichment 协议

新建 run 内部快照增加 `web_enrichment_profile:"bounded-enrichment-v1"`，初始及服务派生的 HTTP payload 继承该值。原 `web_profile:"bounded-passive-v1"` 保留；createRun 请求不新增 profile 开关。旧 run 缺字段时不自动开启重定向或补采。

Agent claim 增加 `web_enrichment_profile` 字符串。payload 非空时必须精确匹配，普通认领及同 request_id 重放均检查；不匹配返回 `task:null`，不改变原执行身份或额度。payload 字段为空时，新旧 Agent 继续经过原有能力检查。Agent 只有从实际 helper capability 得到 `enrichment_profile:"bounded-enrichment-v1"` 才声明该能力。

HTTP collection 规则使用已有规则库接口，列表摘要、详情、执行 rules_ref 和 JSON 导入导出均包含：

```json
{
  "collection": {
    "path": "/readme.html",
    "products": ["WordPress"],
    "source_rule_id": "poc-wordpress-readme",
    "source_rule_revision": 1
  }
}
```

该对象只适用于 native、info、discovery 的 HTTP 产品指纹，执行固定为静态同源路径 GET；产品绑定为 1–16 个。来源字段可同时省略，提供来源 ID 时版本必须为正整数。主页面匹配不会直接执行 collection 条件。先匹配主页面候选产品，再对选中规则对应的独立响应做确认；同 URL 多条规则共用响应。创建/修改、启停、删除及默认禁用的导入行为沿用现有接口，后续库变更不修改已冻结 run。

新 profile 最多跟随 3 跳严格同源重定向、使用 8 次逻辑 collect、额外请求 2 个不同补采 URL，最多保留 64 条候选规则。所有阶段共用入口的 90 秒父截止；重定向、图标、失败尝试和补采均占共用预算。PoC 仍须 `poc_enabled:true`，collection 响应不会生成独立 HTTP 任务或 PoC finding。

Agent→helper JSONL 请求增加 `enrichment_profile`、`step`（`entry` / `supplement`）和 `max_requests`。结果增加 `input_url`、`enrichment_profile`、`redirects[]`；每个 redirect 含 `from_url/to_url/status_code/outcome/attempt_index`，其中索引从 0 开始绑定源 attempt。被阻止的跨源目的地只能作为停止原因出现在证据中。enriched `attempts` 包含图标尝试，其数量等于 helper 的 `requests`，图标对应 attempts 尾部。

新 profile 的 token 化 loopback `/admit` 请求带逻辑序号：

```json
{"id":"<ITEM_ID>","url":"https://example.test/start","wait":true,"request_seq":1}
```

这不是公开控制面接口。序号范围为 1–8，同 item/序号只能对应同 URL；等待或 TLS 后刷新仍调用共享 HTTP 许可，但不重复扣逻辑 collect 预算。每条补采拥有独立 item ID，仅允许对应精确 URL 的一次逻辑 GET，主采集和补采共用总预算。公开 `http-permit` 的 request_id、有效期及协作式准入语义不变。

HTTP observation 的 `evidence` 仍为 JSON 字符串，enrichment 增加 `requests_budget_used`、`supplement_plan`、`supplements[]` 和 `storage`。supplement 含 `url/rule_ids/outcome/response/matches/rule_results/error/reused/storage`，各 rule result 含 `rule_id/rule_revision/outcome`。规则结论包括 matched/not_matched、partial/error，以及因预算、数量或不完整复用而 skipped 的状态；它们不属于 findings。

主 observation 保留原 `work_key` / Target，URL 可为合法同源最终路径。成功结果必须带绑定原 InputURL 的主 Probe 证据；明确的 setup 失败允许无 URL，但仍校验工作身份并记 partial。补采 response 正文最多保留 32 KiB 原字节（JSON base64），标明 complete/prefix；主 Probe 正文为 hash_only。新 profile 按完整 JSON 大小收敛，省略和截断有标志；仍无法放入 2 MiB 批次的单条 observation 按不可重试错误处理。详见 [Web enrichment 执行边界](WEB_ENRICHMENT.md)。
