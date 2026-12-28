# SHEN Scan

基于 **Go + Python (FastAPI) + PostgreSQL + React** 的一体化信息收集与分布式资产测绘平台，打通「**企业发现 / 股权穿透 / ICP 备案 / 37 源子域名收集 → 一键送扫 → TCP 全端口发现 / 多协议服务识别 / HTTP 指纹 IR / JS-DOM / WebP 截图 / 可选 Nuclei PoC 验证**」全闭环。支持本机一体部署、手动 Worker 与阿里云抢占式（Spot）弹性节点池。

本文对应版本 **`v2.4.0`**（代码基线 **`ec17c281`**，自 `v2.3.1` 起涵盖 **PR #78–#86**，包括 **前端分包/缓存/可见性轮询与 GPU 合成动效优化**、**ICW 代理池 5 态健康状态机与一键清理**、**ICP 近期探测跳过与无阻塞 16 路预热极速调度**、**指纹库 4 页签重组与 Nuclei HTTP 指纹自动同步**、**Nuclei 4 协议只读安全漏扫全链路（HTTP/TCP/SSL/DNS）与报告/复测闭环**及**空 CFF/RTSP 快路径/结果缓冲竞态稳定性修复**，更新于 **2026-12-28**）。仅用于自有或明确授权的目标。下文使用“示例 /24 网段（256 IP）”和匿名节点/目标类别，不披露实际环境地址、真实业务名称或云资源身份。

**目录**

- [项目目标与核心能力](#项目目标与核心能力)
- [系统架构与模块职责](#系统架构与模块职责)
- [核心机制与工程实现](#核心机制与工程实现)
- [扫描流程与调度参数](#扫描流程与调度参数)
- [快速上手与构建部署](#快速上手与构建部署)
- [脱敏实测数据与口径](#脱敏实测数据与口径)
- [当前边界与后续方向](#当前边界与后续方向)
- [文档索引与许可边界](#文档索引与许可边界)

## 项目目标与核心能力

平台的设计主线是：**输入企业/域名线索或授权目标 → 信息收集（企业发现/股权穿透/ICP 备案/37 源子域名与 HTTP 探活）→ 一键送扫分桶与目标守卫校验 → 分布式发现端口与服务 → 统一识别 HTTP 资产与页面证据 → 独立选择漏洞验证 → 持久化并展示覆盖结果**。Web UI、Control、ICW/YMICP、Agent、隔离 helper 与云池都服务于这个闭环。

| 核心目标 | 能力与边界 |
|---|---|
| 信息收集工作台（ICW + YMICP） | 内嵌 [`services/icw`](services/icw/app/main.py)（FastAPI + 异步 Worker）与 [`services/ymicp`](services/ymicp) 裸机侧车，共享同一 PostgreSQL 实例并通过独立 `icw` Schema 隔离：支持企业发现与多层股权穿透（天眼查，按每出口 IP 共享投资预算，具备 SOCKS 协议容错与 BFS 单企业异常隔离）、工信部 ICP 备案查询（`ICP_RECENT_PROBE_SKIP_SECONDS=900` 跳过近期测活二次探测、`ICP_WARMUP_CONCURRENCY=16` 16 路非阻塞预热、`ICP_PROXY_CONCURRENCY_PER_NODE=1`、查询期硬失败即踢与去重异步回写代理池、共享预算与 429/本地冷却严格隔离、失败企业一键补查 `retry-icp`）、**37** 源子域名收集与 HTTP 存活探活（含可选字典爆破与泛解析识别）；基于 PostgreSQL `LISTEN/NOTIFY` 的实时 SSE 流水线、交互式股权穿透树形视图与完整 Excel（`.xls`）多工作表导出；内置手动代理与开源聚合/Hunter 自动代理池（**5 态健康状态机 `active/degraded/error/probing/dead`**、主表直显「无可用能力」与报错摘要、无需勾选「一键清理失效」、后台异步全量测活与全池能力汇总）及 37 源凭据配置中心 |
| 「一键送扫至资产测绘」闭环 | 支持从 ICP 备案域名、交互式股权树选中子树或子域名结果一键打开 [`SendToScanModal`](web/src/intel/SendToScanModal.tsx) 送扫至 `POST /api/runs`（创建后自动清理加载缓存刷新任务列表）：自动按 **URL**（优先活跃 HTTP）/ **有效域名** / **解析公网 IP** 分桶，默认排除泛解析域名，并前置执行目标地址守卫校验，自动跳过/拦截内网、回环、链路本地、云元数据与文档保留网段 |
| 分布式全端口与服务发现 | IPv4 TCP **1–65535**，Masscan 单波次弹性分片发现开放端口；Go 原生多协议快路径（`go-fastpath-v1`，具备 **53** 项原生协议探测/解析能力并内置 **22** 条端口产品匹配规则）优先探测常见协议并分派端口优先级，仅对未确认且有未知响应字节的端口执行有界 **4s** Nmap 兜底；10 节点 `/24` 实测 `port` 阶段 **122.6s（~2.0 分钟）**、`service` 阶段 **296.2s（~4.9 分钟）** |
| 统一 HTTP 指纹与 IR | `agent-fetch-v1` Agent 本地代发与连接池、`httpx v1.12.0` Runner、`WappalyzerGo v0.2.96` 识别、[`http-ir-passive-v1`](internal/httpfpir) 被动 IR 内核与空 CFF 兼容；顶层 `HTTP 指纹` 页签默认去重视图（`dedup=unique`），「同步全部来源」默认 `scope="all"` 覆盖全部 3 源（`fingers`/`wappalyzer`/`nuclei-templates`），自动增量同步启用约 **546** 条 `fingerprint-http-v1` Nuclei HTTP 指纹（`fingerprint-worker` 内置 768 条 / 4 MiB LRU 缓存）；10 节点 `/24` 历史验证快照为 **7,732 条** HTTP 规则 |
| SPA 页面渲染与 WebP 截图 | 可独立选择 JS/DOM 与首页 **1280×720 WebP** 截图；默认 **Headless Chrome**（禁用自动 HTTPS 升级、`256` 槽防淘汰窗口、`httpsWriteMu` 防降级全序、关键资源优先级门控、最高 **8 MiB** 压缩子资源与 `OPTIONS` CORS、同源 SPA 路由重采、WAF 惰性隔离）；显式配置可选 **Obscura v0.2.8-shen.2**，无隐式回退 |
| 独立漏洞验证 | PoC 默认关闭，显式启用并形成完整闭环：`ConverterVersion="9"` 覆盖 **`http-basic-v1` / `tcp-basic-v1` / `ssl-basic-v1` / `dns-basic-v1`** 四协议只读安全执行通道（上游同步 PoC 严格保持 `CatalogOnly=true`、`enabled=false` 直至管理员审核晋升，支持最多 **100** 条批量入库）；支持 **`fingerprint`**（按 HTTP/端口服务/TLS/域名指纹匹配派发）与 **`direct`**（1–20 条指定模板直扫）双模式，严守目标守卫、`startTCPScopeProxy` / `dns_guard` / `admitTCPConnection` 频控与 `local-fetch-v1` 兼容；提供 `CustomNucleiModal` 自定义 YAML 干跑校验、[`EvidenceModal`](web/src/EvidenceModal.tsx) 证据弹窗、Markdown/CSV/JSON 导出与「一键复测 / 单漏洞检测」闭环 |
| 低成本弹性算力 | 支持本机一键默认安装 `scan-agent.service`（含 Chrome 隔离运行环境）与阿里云 Spot 按需扩缩容；支持多 SKU（最多 5 种非突发 2C x86_64 规格）轮询放置、优先 **`SpotDuration=1`** 并自动回退；平台 AES-GCM 加密保存 AK/STS，自动准备 VPC/vSwitch/SecurityGroup；无需手工设置云环境变量即可配置 |
| 3 + 3 零抽屉极简工作台 | React 19 + Ant Design 6 深海蓝 **3 + 3 全站零 Drawer 极简工作台**（**信息收集**：`ICP 查询` `#icp` / `子域名收集` `#subdomain` / `基础配置` `#intel-config`；**资产测绘**：`扫描任务` `#scans` / `指纹库` `#library` / `节点配置` `#workers`），所有交互均通过内联表单、内嵌详情与居中 Modal 完成；具备无循环依赖 vendor 分包、侧边栏悬停预取、epoch 防护 `SwrCache`、页面可见性轮询暂停与 `prefers-reduced-motion` 兼容 GPU 合成动效；采用账号密码 Cookie + CSRF 会话认证，支持全源异步同步漏斗、PoC 审阅晋升、速度预设、任务与目标告警分离及 WebP 截图画廊 |

“7,732”是最近一次验证部署冻结的 HTTP 规则数，**不是所有新安装的固定条数，也不是独立产品数或请求数**。Fingers 原始来源记录、统一目录条目、启用执行规则和漏洞模板各有不同口径；更新、导入及管理员启停会改变后续任务的快照。已有任务不随规则更新而变化。

## 系统架构与模块职责

```mermaid
flowchart TB
    UI["Web UI（React 19 + AntD 6 3+3 零抽屉工作台：信息收集 + 资产测绘）"] -->|"Cookie + CSRF REST API（gzip）"| C
    UI -->|"/api/icw/* 零缓冲反代 + SSE"| C
    subgraph ControlPlane["控制面与信息收集服务"]
        C["Control (scan-server)：调度、锁隔离、目标配额、http_credit / ownership、/api/icw/* 反代"]
        ICW["ICW API (shen-icw-api, 127.0.0.1:8000)：FastAPI + 37 源子域名 + 代理池 + SSE"]
        ICWW["ICW Worker (shen-icw-worker)：企业/股权/ICP/子域名/代理探测异步任务"]
        YM["YMICP Sidecar (shen-ymicp, 127.0.0.1:16181)：ICP 备案查询与 JSL/验证码"]
        PG[("PostgreSQL：public 资产测绘 + icw 独立 Schema + LISTEN/NOTIFY")]
        CC["云控制器：AK 加密、多 SKU 放置、Spot 生命周期"]
        C -->|"X-Shen-Internal-Auth"| ICW
        ICW <-->|"HTTP"| YM
        C <--> PG
        ICW <--> PG
        ICWW <--> PG
        YM <-->|"共享 ICP 预算"| PG
        C <--> CC
    end
    CC -->|幂等云操作| ALI["阿里云 Spot 节点池"]
    ALI --> A
    C <-->|"注册、心跳、claim、credit、ownership、批量上传"| A["scan-agent：本地准入、agent-fetch-v1 与进程管理"]
    A --> M["masscan：端口发现"]
    A --> S["go-fastpath-v1 原生探测 + 4s Nmap 兜底"]
    A --> W["web-probe-worker：httpx Runner、Wapp、浏览器 IPC"]
    A --> F["fingerprint-worker：http-ir-passive-v1 被动 IR + 主动引擎"]
    A -->|可选独立 PoC| P["nuclei"]
    W -->|显式选择| B["Headless Chrome / Obscura（WebP 截图）"]
    W -.->|本地回环 fetch / permit| A
    F -.->|本地回环 fetch / permit| A
    B -.->|本地回环 fetch / permit| A
    P -.->|http_permit| A
```

图中的扫描工具、两个 helper 与浏览器都是 Agent 管理的子进程边界；手动 Worker 使用相同执行链路。HTTP 主路径调用 SDK helper，发布包保留的 `httpx` CLI 不构成第二条主动识别链路。控制面与信息收集工作台通过独立 `icw` Schema 共用 PostgreSQL，对外仅暴露 `scan-server` 单一 HTTPS 入口。

| 组件 / 源码入口 | 职责 |
|---|---|
| [Control](cmd/server/main.go)、[internal/control](internal/control) | 提供 API、Cookie+CSRF 鉴权、gzip 压缩、前端静态文件与 `/api/icw/*` 反代；创建运行、冻结规则与速度档、弹性拆任务、认领/续约、`FOR NO KEY UPDATE` 隔离、结果接纳、截图鉴权、目标配额与全局 HTTP 信用/所有权管理 |
| [ICW 网关反代](internal/control/icw_proxy.go) | 将 `/api/icw/*` 独立挂载于 `gzipJSON` 之外，沿用 `shen_session` Cookie + CSRF 鉴权，剥离外部伪造头并注入 `X-Shen-Internal-Auth`；支持 `FlushInterval=-1` 零缓冲 SSE 转发与未启用/不可达 `503` 语义 |
| [ICW API 与 Worker](services/icw/app/main.py)、[worker](services/icw/app/worker.py) | 基于 Python 3.12+ / FastAPI / asyncpg 的信息收集服务，使用独立 PostgreSQL `icw` Schema 持久化任务与代理池；提供企业发现/股权穿透、37 源子域名收集与 HTTP 探活、手动/Hunter/开源聚合代理池及 `LISTEN/NOTIFY` SSE 事件流 |
| [YMICP 侧车](services/ymicp) | 裸机 systemd venv 服务（监听 `127.0.0.1:16181`），封装工信部 ICP 备案查询、JSL/验证码解析，并与 ICW 共用 PostgreSQL 共享 ICP 预算与冷却状态 |
| [数据库初始化](internal/control/server.go) | Control 与 ICW 启动分别自动执行 `public` 与 `icw` Schema 迁移、规则初始化和历史数据补齐；PostgreSQL（Control 默认连接池上限 `10`）是权威存储，无需 Redis 或独立消息队列 |
| [scan-agent](cmd/agent/main.go)、[internal/agent](internal/agent) | 心跳和任务续约、本地 CPU/内存/连接准入、工具与 helper 生命周期、`go-fastpath-v1` 原生服务探测、`agent-fetch-v1` 连接池与防降级出站、取消进程组、证据回传、Spot 排空与停止确认 |
| [internal/httpcredit](internal/httpcredit)、[internal/httpfpir](internal/httpfpir)、[internal/rulesource](internal/rulesource) | 分别为 HTTP 信用租约与 PG 时钟域协议、HTTP 被动指纹 IR 编译/评估内核（`http-ir-passive-v1`）、以及增量来源编译/Nuclei 文件目录盘点提供契约与实现 |
| [fingerprint-worker](cmd/fingerprint-worker) | 独立 Go module；装载冻结资源，分别通过 `http-ir-passive-v1`（及保留规则通道）与 `NewActiveHTTPEngine` 执行被动 IR、图标匹配及主动指纹模板，跳过约 164 MiB 传统被动 DFA 冗余内存 |
| [web-probe-worker](cmd/web-probe-worker) | 独立 Go module；httpx v1.12.0 Runner、WappalyzerGo v0.2.96、受控 HTTP 采集与浏览器通道（CDP Fetch 拦截、优先级门控、SPA 路由重采、WebP 截图编码） |
| [http-fp-offline](cmd/http-fp-offline) / [http-fp-incremental](cmd/http-fp-incremental) | 离线语料转换/重放验证工具，以及增量被动来源影子账本导入工具（无网络拉取、无数据库与生产发布权限） |
| [masscan](deploy/masscan/README.md) / [nmap](deploy/nmap/README.md) / [nuclei](deploy/nuclei/README.md) | 分别负责端口发现、深度服务兜底识别、可选漏洞验证；通过独立工具进程执行 |
| [Chrome](deploy/browser/README.md) / [Obscura](deploy/obscura/README.md) | 渲染页面、采集 JS/DOM 或 WebP 截图；独立 runtime、身份与网络预检；不会将目标页面代码放入 Control 执行 |
| [internal/cloud](internal/cloud) | 凭据验证与 AES-GCM 加密、网络与多 SKU 发现/放置、SpotDuration 协商与回退、实例创建/释放、抢占通知、注册超时和未知停止配额恢复 |
| [web](web)、[web/src/intel](web/src/intel) | React 19 + Ant Design 6 **3 + 3 零抽屉深海蓝工作台**（「信息收集」3 页签 +「资产测绘」3 页签，全站 0 Drawer），内置无循环依赖 vendor 分包、[`prefetch.ts`](web/src/prefetch.ts) 悬停预取、[`SwrCache`](web/src/swrCache.ts)、[`usePageVisible`](web/src/usePageVisible.ts)、SSE 实时流、[`EquityTreeView`](web/src/intel/EquityTreeView.tsx)、[`ProxySettingsModal`](web/src/intel/infra/ProxySettingsModal.tsx)、[`CustomNucleiModal`](web/src/CustomNucleiModal.tsx)、[`EvidenceModal`](web/src/EvidenceModal.tsx) 及 [`SendToScanModal`](web/src/intel/SendToScanModal.tsx) 一键送扫闭环 |

## 核心机制与工程实现

### 调度可靠性、PG 锁优化与可复现执行

Control 使用 **PostgreSQL 事务、行锁与 `pg_advisory_xact_lock`** 串行化冲突操作，领取与提交绑定 `task_id / attempt_no / worker_id / session_id`。任务 `lease_until` 默认 **150 秒**，发包/执行额度的 `rate_until` 默认 **105 秒**，Worker 心跳超时 `WorkerHeartbeatTimeout` 为 **90 秒**；Agent 心跳报告存活与能力，任务通过独立 renew 接口续约。过期执行不能把迟到结果写入新 attempt。实现见[任务协议](internal/control/agent.go)与[租期常量](internal/control/server.go)。

- **行锁与连接池保护**：在 `runs` 与 `tasks` 上全面使用 **`FOR NO KEY UPDATE`**（仅在需要派生子任务的 `port` 批次锁 `runs`），避免子表外键检查（`FOR KEY SHARE`）阻塞在父行更新锁上；`submitBatch` 支持死锁错误最多 **3 次**指数退避重试（`maxBatchDeadlockRetries = 3`）；PostgreSQL 连接池通过 `applyDBPoolConfig` 默认限制 `MaxConns = 10`、`MinConns = 2`（可通过 `SCAN_DB_MAX_CONNS` 或 `DATABASE_URL` 的 `pool_max_conns` 覆盖），保护低内存 Control 宿主在并发峰值下不发生后端 OOM。
- **单波次端口分片与速度档**：[`shardPortSeeds`](internal/control/admin.go) 基于活跃可用端口扫描节点数执行单波次均衡分片（`portShardTargetSeconds = 500`，超大规模再按整波分块），支持 `safe`（10k PPS / 5s / `safe` HTTP）、`fast-nomiss`（20k PPS / 5s / `fast-nomiss` 自适应 HTTP）与 `custom`（1,000–20,000 PPS、2–5s、`safe|fast-nomiss`）速度档位。
- **高效任务认领**：[`claimTask`](internal/control/claim_pipeline.go) 与 [`claimTaskOnce`](internal/control/agent.go) 支持 `transient_empty_claims`（空轮询回滚不写 `claim_requests` 行）、有界 `wait_ms`（最长 1,000ms）内存通道唤醒、游标环绕 `LIMIT 16` 候选发现与 `summarizeWorkerTasks` 合并摘要更新，避免全表扫描与空轮询写放大。
- **配额与池代际隔离**：[目标配额](internal/control/quota.go)以 `target_quotas` 管理 `reserved / active / suspect / revoking / released`，活动额度过期只转为 `suspect`，必须获得云侧两次直接 `DescribeInstances` 缺失确认并调用 `ConfirmWorkerStopped` 后才释放精确 session 额度；节点池通过 `expected_generation / generation` 做 CAS 乐观锁。
- **结果缓冲排空与引擎能力上报**：[`drainResults`](internal/agent/agent.go) 在响应周期性 `ticker.C` 前优先非阻塞排空 `results` 通道并重置计时器，消除高并发突发场景下的分片拆包与排空竞态；Agent 注册与心跳同步上报 `nuclei_ready` 与 `nuclei_version` 供 `GET /api/workers` 与节点详情展示。

### 共享速率、Agent Fetch（`agent-fetch-v1`）与防降级

- **信用租约、所有权与 Agent 本地代发**：在传统逐次 [`http_permit`](internal/control/http_budget.go) 之上，平台引入 [`http_credit_leases`](internal/control/http_credit.go)（单次可申请最多 **128** 槽、**15s** TTL、**110ms** 槽间隔、**90ms** 执行窗口，并支持通过 `POST /api/http-clock` 查询无锁无写操作的 PG 时钟域校准）、[`http_inflight_owners`](internal/control/http_ownership.go) 跨节点 IP 独占 epoch 与 `http_inflight_waiters` FIFO 排队，以及 **`agent-fetch-v1`** 架构（[`http_fetch.go`](internal/agent/http_fetch.go)）。在 `agent-fetch-v1` 下，Target I/O 由 Agent 本地连接池（`maxFetchIdleConns = 2`）统一代发，helper 通过带令牌的 `127.0.0.1` 回环接口提交请求；每个活跃 Fetch 节点分配 **25** 条 `http_credit_lanes`（单节点 **250 RPS** 簇内共享配额，N 个活跃节点集群总能力线性扩展为 `250 × N RPS`，同时单连接 IP 速率仍受严格控制）；`http_fetch_checkpoints` 持久化 `logical_attempts`、`actual_sent` 与 `reused_requests`。
- **自适应速度与保底回退**：`safe` HTTP 档位保持单 IP **10 RPS / 1 并发**；`fast-nomiss` 档位在目标健康（无重试/超时/重置、状态码 `<400` 且完整响应 `<=500ms`）时自适应升至 `40ms` 间隔（最高 **25 RPS / 2 并发**），一旦遭遇限流或网络异常立即退回 `100ms`（**10 RPS / 1 并发**）。
- **序列防淘汰与 `httpsWriteMu` 全序**：Agent Fetch 使用 **`maxFetchSequenceWindow = 256`** 滑动窗口跟踪已执行请求序号，彻底消除并发子资源乱序到达导致的 `fetch_sequence_evicted`；使用 **`httpsWriteMu`（`sync.RWMutex`）** 对 `httpsLocked` 状态发布与明文 HTTP 请求写入施加全序约束，配合槽位获取后与重试前的 `httpsLocked` 二次复检，消除并发升级竞态触发的伪降级阻断。
- **防误杀与 `open_flood` 控制**：`responded` 状态跨主动段传播，仅对从未响应的死端口触发连续失败熔断；[`open_flood`](internal/control/target_policy.go)（开放端口 `>=1,024` 且本轮粘性保留）即使在 `fast-nomiss` 下仍把下游指纹端口限制在 `SCAN_OPEN_FLOOD_FINGERPRINT_LIMIT`（默认 **64**），且 [`deriveServiceWebTasks`](internal/control/p0_pipeline.go) 对 `open_flood` 目标丢弃未知的非常见 Web、非 TLS 端口，防止高开放率靶机拖垮下游 HTTP 队列。
- **目标准入边界**：[Control 地址守卫](internal/control/admin.go)与 [Agent 目标策略](internal/agent/target.go)在创建运行与拨号前校验目标：始终阻断文档网段前缀（`192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、`2001:db8::/32`、`3fff::/20`）、未指定地址、组播地址、链路本地地址（含 `169.254.169.254`），Agent 侧与 `http_permit` 显式阻断云 metadata（`100.100.100.200`），Agent 侧还额外阻断 zone 作用域地址与控制面自身入口（`controlHost:controlPort`）；回环与私网地址仅在 Control 和 Agent 两端同时显式设置 `SCAN_ALLOW_PRIVATE_TARGETS=true` 时允许（仍不豁免文档网段与 metadata）。**这些检查不覆盖全部 IANA 通用保留网段（如除 `100.100.100.200` 外的 CGNAT `100.64.0.0/10` 等）**。

### Go 原生多协议服务探测（`go-fastpath-v1`）与 Nmap 兜底

[服务快路径](internal/agent/service_fast.go)与[协议探测目录](internal/agent/service_probes_catalog.go)取代了过去全量直连 Nmap 的串行瓶颈，[服务批次策略](internal/control/adaptive.go)采用固定 **32 端口微批**（`fixed_microbatch`），由 [`runServiceLanes`](internal/agent/service_lanes.go) 按节点池上限 **64** 并发、单 IP 上限 **4** 并发调度：

- **端口优先级分派**：对目标端口先读取短首包 Banner，按端口提示（`firstPreferredCatalogProbe`）与通用 Web/WinRM 启发式决定探测顺序（`preferred=true` 优先探测匹配端口，120ms/次；未命中再进入非标端口通配扫描，30ms/次；完整 ASCII 问候语如 `220`/`+OK`/`* OK` 仅匹配对应协议而不盲发二进制探测）。
- **源码实际验证的原生支持协议**：
  - **主动结构化目录探测**（`serviceProtocolProbes` 共 **32 个探测条目**，覆盖 **29 种服务名**）：`msrpc`、`netbios-ssn`、`microsoft-ds`（SMB）、`mysqlx`、`mysql`、`redis`、`memcached`、`postgresql`、`ms-wbt-server`（RDP）、`ldap`、`socks5`、`socks4`、`mqtt`、`amqp`、`kafka`、`mongodb`、`ms-sql-s`、`oracle-tns`、`rtsp`、`zookeeper`、`ajp13`、`jdwp`、`java-rmi`、`weblogic-t3`、`rustdesk`（覆盖 21115–21117 的 4 组帧变体）、`http2`、`smtp`、`imap`、`pop3`。
  - **被动帧 / TLS / HTTP / Echo 识别**：被动识别 `vnc`（RFB）、`telnet`（IAC 协商）、`chargen`、`rsync`、`ssh`、`ftp`、`mysql`/`mysqlx`、`postgresql` 错误帧；`fastTLS` 识别 `tls`（ALPN/SNI）及 `ldaps`、`smtps`、`imaps`、`pop3s`；`fastEchoVerify` 双包验证 `echo`；`fastHTTPProbe` 与 `confirmCatalogHTTP` 识别 `http`、`https`、`winrm` 及 HTTP 承载的 `grpc`、`elasticsearch`、`docker`、`etcd`、`consul`、`http-proxy`、`kubernetes-api`。
- **安全边界与有界 Nmap 兜底**：保留 `9100` 端口排除（`skipped_by_policy`），截断的二进制握手帧不盲发 HTTP 探测；[`fastCatalogProbe`](internal/agent/service_probes_catalog.go) 在 RTSP 等非 HTTP 目录探测收到 HTTP 响应（如 HTTPS 服务返回 HTTP 400）时禁止确认 `http`/`winrm`，防止快路径探测劫持并绕过 `fastHTTPService` 的 `http_permit` 计费与 TLS 回退；对纯网络黑洞超时的非常见高端口清除 `web_candidate`；仅当原生探测未确认且存在未解释响应字节时，才触发最长 **4 秒**的单端点 Nmap 兜底（节点并发上限 **2**、每任务运行每 IP 最多 1 次）。

### 统一 HTTP 指纹 IR、异步全源同步与 Nuclei PoC 闭环

- **被动 IR 内核、空 CFF 兼容与 DFA 内存消除**：[`http-ir-passive-v1`](internal/httpfpir) 将 Fingers、FPHub、EHole 与 Goby 的等价被动识别逻辑统一编译为只读 IR 索引（[`passive_runtime.go`](cmd/fingerprint-worker/passive_runtime.go)），在启用 `http-ir-passive-v1` 时由 `fingerprint-worker` 的 `NewActiveHTTPEngine` 仅装载主动模板，跳过约 **164 MiB** 的传统被动 Aho-Corasick 自动机编译，同时保留兼容的保留规则、WappalyzerGo、浏览器 JS/DOM 与 Nuclei 识别通道；当任务不存在已启用的 `httpx-cff` 快照时，[`fullProbeWebScanOptions`](internal/agent/web_full.go) 自动关闭 `web-probe-worker` 的 Wappalyzer 被动探测（保持原生规则与 `fingerprint-worker` 被动通道完整不变）。
- **指纹库重组、异步全源同步与 Nuclei HTTP 指纹增量启用**（PR #59 / #81）：
  - **顶层 4 页签按种类组织**：[`Library.tsx`](web/src/Library.tsx) 重组为 **`HTTP 指纹`**（默认 `dedup=unique` 去重视图，支持自动增量同步并默认启用约 **546** 条 `fingerprint-http-v1` Nuclei HTTP 指纹；[`cmd/fingerprint-worker/nuclei.go`](cmd/fingerprint-worker/nuclei.go) 配置 `768` 条 / `4 MiB` LRU 缓存容纳全量并避免淘汰抖动）、**`漏洞指纹`**（统一整合内置规则与 Nuclei 4 协议兼容模板，含 `全部/已启用/未启用/上游待审核` 子视图）、**`端口指纹`**（`go-fastpath-v1` 原生协议探针与产品匹配规则）与 **`数据来源`**（点击来源卡片或子来源芯片直达对应页签并预填 `source_id`/`engine` 筛选）。
  - **全源同步与漏斗概览**：[`source_sync_jobs.go`](internal/control/source_sync_jobs.go) 的 `POST /api/library/sources/sync-all` 默认 `scope="all"`，一次性异步同步 `fingers`、`wappalyzer`、`nuclei-templates` 全部 3 个官方源（亦支持传入 `scope="http"` 仅同步前两者），通过 `GET /api/library/sync-status` 与 `GET /api/library/sync-jobs/{id}` 实时追踪任务阶段、差分徽章及失败回退；`GET /api/library/overview` 汇总去重漏斗、4 协议 PoC 启用统计及 `go-fastpath-v1` **53** 项原生协议能力与 **22** 条内置端口产品匹配规则。
  - **增量明细与本地修改保护**：提供 `GET /api/library/sources/{id}/incremental/{snapshot}/detail` 增量差分明细与 `POST /api/library/{id}/reset` 一键还原上游规则；平台源更新（[`source_incremental.go`](internal/control/source_incremental.go)）通过 `shen-http-fp-incremental-shadow-v2` 与 `expected_generation` 乐观锁保护管理员本地修改/启停状态不被上游覆盖。
- **Nuclei 4 协议只读安全漏扫全链路与报告/复测闭环**（PR #60 / #81 / #84 / #86）：
  - **4 协议兼容盘点与审核晋升**：`rulesource.ConverterVersion` 升级至 **`9`**，[`ConvertNuclei`](internal/rulesource/nuclei.go) 对上游目录执行静态只读兼容性评估，覆盖 **`http-basic-v1`**、**`tcp-basic-v1`**、**`ssl-basic-v1`** 与 **`dns-basic-v1`** 四种只读安全执行通道；上游同步时 `fingerprint-http-v1` HTTP 指纹自动同步启用，而 PoC 模板严格保持 `CatalogOnly=true`、`enabled=false` 隔离，支持管理员通过 `POST /api/library/sources/{id}/catalog/promote` 进行单条或最多 **100** 条批量审核入库/启用，并配合 `POST /api/library/batch-enable` 批量启停。
  - **双派发模式与全协议守卫隔离**：[`deriveFingerprintPOCTasks`](internal/control/nuclei_products.go) 与 [`createRun`](internal/control/admin.go) 支持 `poc_dispatch_mode="fingerprint"`（结合 [`internal/productcatalog`](internal/productcatalog) 按 HTTP 技术栈、端口服务、TLS 与域名指纹精准匹配派发）及 **`poc_dispatch_mode="direct"`**（指定 **1–20** 条已入库或上游兼容目录模板直扫，跳过 `applies_to` 门禁但仍严守目标守卫、`validateRunPOCModeCompatibility` 模式约束与目标格式校验）。Agent 侧 [`runNucleiPoC`](internal/agent/nuclei.go) 与 [`poc.go`](internal/agent/poc.go) 针对 HTTP/TCP/SSL/DNS 分别通过 `scopeProxy` / [`startTCPScopeProxy`](internal/agent/tcp_scope_proxy.go) / [`admitDNSTarget`](internal/agent/dns_guard.go) 强制锁定单目标作用域与公网域名守卫，配合 [`admitTCPConnection`](internal/agent/http_budget.go) 频控、`local-fetch-v1` 兼容及 `sanitizeNucleiCurl` / `sanitizeTCPProxyText` 脱敏执行。
  - **自定义校验、报告导出与复测闭环**：新增 `POST /api/library/nuclei/validate` 干跑实时安全校验与 [`CustomNucleiModal`](web/src/CustomNucleiModal.tsx)（支持 HTTP/TCP/SSL/DNS 模板骨架与产品绑定推断）；新增 `GET /api/runs/{id}/findings/export`（及 `/export`）支持 `format=json|csv|markdown` 导出（CSV 防公式注入，Markdown 报告自动脱敏本地代理与凭据并按严重级别汇总）；工作台提供漏洞发现行「**一键复测**」与漏洞库「**单漏洞检测**」快捷入口直通 `direct` 定向扫描，配合 [`EvidenceModal`](web/src/EvidenceModal.tsx) 形成完整检测闭环。详见[用途与策略](docs/NUCLEI_POC_CATALOG.md)、[指纹包](docs/FINGERPRINT_BUNDLES.md)、[兼容范围](docs/NUCLEI_MIGRATION_PLAN.md)。
- **进程软内存限制与生命周期回收**：在未显式设置 `GOMEMLIMIT` 时，默认软限制为 Agent **`128 MiB`**（`GC=50`）、Web helper **`192 MiB`**（`GC=50`）、FP **`256 MiB`**（`GC=25`，Agent 拉起 FP 时对 `<=2560 MiB` 宿主传 `GOMEMLIMIT=256MiB`，更大宿主传 `280MiB`）——软限制**不等于 RSS 硬上限**。[helper 生命周期](internal/agent/helper_lifecycle.go)优先在可用内存低于 **768 MiB** 时回收空闲浏览器，在低于 **512 MiB** 且无活动 HTTP 时回收闲置 helper；浏览器任务准入下限为 **`420 MiB`**（`browserMinAvailableMiB = 420`），上下文并发按 `max(1, min(4, int((availableMiB-512)/512)))` 动态伸缩；Agent 通过 [`browserEnvironment`](internal/agent/browser_rpc.go) 转发 `BROWSER_IDLE_SECONDS`（5–300 秒，默认 **15 秒**）。详见[实现与有限本机性能验证](cmd/fingerprint-worker/PERFORMANCE.md)。

### SPA 渲染、WebP 截图与引擎隔离

[浏览器派生逻辑](internal/control/web_browser.go)只从真实接纳的 HTTP 父观察创建 `type=http, phase=browser` 子任务，绑定父 task、attempt、completion 与 observation：

- **消除 Chrome 自动 HTTPS 升级与乱序淘汰**：Chrome 启动参数显式禁用 `HttpsUpgrades`、`HttpsFirstBalancedModeAutoEnable`、`HttpsFirstModeV2ForEngagedSites` 与 `HttpsFirstModeV2ForTypicallySecureUsers`，阻止 80 端口 HTTP 目标被 Chrome 静默升至 HTTPS；配合 Agent 256 槽滑动窗口与 `httpsWriteMu`，消除跨资源竞争导致的白屏和升级错误。
- **关键资源优先级门控与大包解码**：[`browserResourceGate`](cmd/web-probe-worker/browser.go) 对单页最多 **8** 路并发资源（低优先级最多 6 路）实行 `Critical`（`Document` / `Script` / `Stylesheet`）> `Data`（`XHR` / `Fetch`）> `Low`（favicon/图片/字体/其它）调度，避免低价值资源挤占关键 JS/CSS 预算；允许 `GET / HEAD / OPTIONS`（支持 SPA CORS 预检）；脚本/样式等子资源单响应上限为 **`8 MiB`**（`webevidence.MaxBrowserResourceBody`，文档与默认仍为 `2 MiB`），支持安全解压 `gzip / deflate / br / zstd`（zstd 解码内存上限 16 MiB），同时单页内联保留正文总预算锁定为 `2 MiB`（超额在 `Fetch.fulfillRequest` 后降级为 `hash_only` 供 GC 回收）。
- **SPA 水合重拍、路由重采与 WAF 隔离**：[`browserCaptureReadyScreenshot`](cmd/web-probe-worker/browser_screenshot.go) 对近白色空壳自动触发有界水合等待与重拍（`blank-spa-recaptured` vs `blank-spa-shell`）；捕获中若检测到同源 SPA 路由切换，执行一次 `waitBrowserRouteSettled` 有界重采；命中 WAF 拦截页时保存原始静态体并注入惰性 CSP（`script-src 'none'; form-action 'none'`）区分原始响应与 DOM。
- **WebP 截图与 Obscura 显式选择**：截图通过 CDP 直接编码 **`1280×720` WebP**（上限 `768 KiB`，Chrome `Quality=75`，Obscura 使用原生无损 WebP 不传 quality 参数），Control 校验像素/尺寸/摘要/dHash 后生成 PNG 缩略图并鉴权提供。`WEB_SCREENSHOT_ENGINE=obscura` 仅在 Agent 显式启用，固定 **`v0.2.8-shen.2`**，无隐式回退；生产启用前仍需完成专用 UID、防火墙与隔离实机验收。

### 零云环境变量与 Spot 生命周期

[运行参数解析](internal/cloud/config.go)及[自动默认值](internal/cloud/defaults.go)从管理员 HTTPS 请求推导主控入口，自动扫描并流式计算/缓存 Agent 包 SHA-256。AK/STS 经 **AES-GCM** 加密存入数据库（独立 `0600` 密钥位于 `data/cloud-credentials.key`）。

[网络与规格准备](internal/cloud/setup.go)自动创建/复用本池 VPC、vSwitch、SecurityGroup 与 Ubuntu 22.04 x86_64 cloud-init 镜像，自动发现最多 **5 种**可用 2 核 x86_64 非突发（排除 `ecs.t*` 及突发信用规格）且满足 `min_memory_gib` 的 Spot SKU；[`createInstancesLoop`](internal/cloud/aliyun.go) 跨 SKU 与可用区交换机轮询放置，优先申请 **`SpotDuration=1`**（1 小时保护期）并在遇到不支持或无库存错误时自动回退至 `SpotDuration=0`。镜像、规格、带宽、注册超时（运行时默认 `30m`）等可在 UI 覆盖。Agent bootstrap 的浏览器安装超时边界为 **15 分钟**（`SCAN_BROWSER_INSTALL_TIMEOUT` 默认 `15m`），避免慢速上游源阻断普通 Worker 注册。

### 信息收集工作台（ICW）、SSE 流水线与一键送扫闭环

- **独立服务进程与 `icw` Schema 隔离**：[`services/icw`](services/icw/app/main.py)（FastAPI API `shen-icw-api.service` 监听 `127.0.0.1:8000` + 异步任务进程 `shen-icw-worker.service`）与 [`services/ymicp`](services/ymicp)（`shen-ymicp.service` 监听 `127.0.0.1:16181`）均运行于独立裸机 systemd venv；与资产测绘控制面共享同一个 PostgreSQL 实例，通过 `ICW_DB_SCHEMA=icw`（`search_path=icw,public`）隔离业务表，且 systemd 单元对 `postgresql.service` 采用 `After=` 软依赖，同时兼容本机系统库、Docker Compose PostgreSQL（`:15439`）与外部 PostgreSQL。
- **零缓冲鉴权网关与实时 SSE**：`scan-server` 通过 [`internal/control/icw_proxy.go`](internal/control/icw_proxy.go) 暴露 `/api/icw/*`，统一沿用 `shen_session` Cookie + `X-Requested-With: XMLHttpRequest` CSRF 鉴权，转发前剥离客户端伪造头并注入 `X-Shen-Internal-Auth`；路由独立挂载于 `gzipJSON` 之外（`FlushInterval: -1`、`X-Accel-Buffering: no`、`SetWriteDeadline(time.Time{})`），配合后端 [`PostgresEventHub`](services/icw/app/event_hub.py)（PostgreSQL `LISTEN/NOTIFY` + 轮询兜底）与前端 [`createSseParser`](web/src/intel/icwApi.ts) 实现企业穿透/ICP 与子域名发现的零缓冲增量实时流及 `Last-Event-ID` 断点续传。
- **企业发现、ICP、37 源子域名与代理池**：
  - **企业发现与股权穿透 / ICP 备案极速调度**：支持天眼查企业发现与多层股权穿透（按每出口 IP 共享投资预算 `60/min`、预留 `50/min` 限流防封）；[`tianyancha.py`](services/icw/app/providers/tianyancha.py) 显式捕获 `PROXY_PROTOCOL_ERRORS`（如 SOCKS5 `Malformed reply`）并对异常出口施加 `300s` 冷却，[`collector.py`](services/icw/app/collector.py) 在 BFS 遍历中按单企业隔离传输/解析异常不中断整轮任务；联动 YMICP 侧车执行 ICP 备案查询（24h 命中 / 6h 零记录缓存、支持对缺失或失败企业发起 `retry-icp` 补查），[`ymicp_patched.py`](services/ymicp/ymicp_patched.py) 与 [`query_routes_patched.py`](services/ymicp/query_routes_patched.py) 精准归类传输故障为 `502 proxy_connect_error`（排除裸 `TimeoutError`/`SocketTimeoutError` 误判），配合 [`miit.py`](services/icw/app/miit.py) 实现 `ICP_RECENT_PROBE_SKIP_SECONDS=900` 近期测活跳过二次首页探测、`ICP_WARMUP_CONCURRENCY=16` 16 路非阻塞预热、`ICP_PROXY_CONCURRENCY_PER_NODE=1` 单代理默认并发 1 防 429、查询期代理硬失败即踢与去重异步回写代理池（`schedule_proxy_failure_writeback`），以及坏代理冷却隔离与 429/本地共享冷却严格隔离（`rate_limit_isolated`）。
  - **情报详情与交互式股权穿透树**：[`IntelPipelineMonitor`](web/src/intel/IntelPipelineMonitor.tsx) 提供**单行紧凑流水线步骤条**（阶段进度、速率/耗时、冷却倒计时及详情悬浮提示），[`IntelTaskDetailPage`](web/src/intel/IntelTaskDetailPage.tsx) 提供**友好中文单行告警条**（支持展开查看原始错误）；[`EquityTreeView`](web/src/intel/EquityTreeView.tsx) 与 [`equityTree.ts`](web/src/intel/equityTree.ts) 实现**真正交互式股权穿透树形层级视图**，具备树形连线、自动阻断循环持股死循环、展开层级快捷切换（`仅1层` / `展开2层` / `全部展开` / `全部折叠`）、`仅看控股 ≥51%`、关键词高亮自动展开路径与级联选子树直通一键送扫或子域名收集，虚拟滚动（`VIRTUAL_THRESHOLD=100`）支持 **1,200+** 节点流畅渲染。
  - **37 源子域名收集与探活**：内置 [`catalog.json`](services/icw/app/subdomain_engine/catalog.json) **37** 个子域名数据源，支持从手动域名或历史 ICP 结果（单次最多 200 个主域名）发起，覆盖可选字典爆破（`off` / `small` / `medium` / `large`）、泛解析判定与 HTTP 存活探测；源凭据经 `SUBDOMAIN_CREDENTIALS_KEY`（Fernet）加密保存。
  - **代理池 5 态健康状态机、一键清理与异步全量测活**：迁移 [`059_proxy_pool_health_statuses.sql`](services/icw/migrations/059_proxy_pool_health_statuses.sql) 将代理池升级为 **`active` / `degraded` / `error` / `probing` / `dead`** 5 态健康状态机，`claim_icp_budget` 与 [`ymicp_icp_budget.py`](services/ymicp/ymicp_icp_budget.py) 放行 `degraded` 节点参与执行与容量核算；[`ProxyPoolTab.tsx`](web/src/intel/infra/ProxyPoolTab.tsx) 主表直显「无可用能力」与报错摘要，提供无需勾选即可使用的「一键清理失效」（`POST /api/icw/proxy-pool/cleanup` 支持 `scope=dead|unhealthy`，`POST /api/icw/settings/manual-proxies/cleanup` 支持手动代理失效/异常清理）及独立批量操作条；保留空池白名单 HTTPS 冷启动直连、[`ProxySettingsModal`](web/src/intel/infra/ProxySettingsModal.tsx) Hunter 预算/出口持久化、`blocked` 终态与 [`ProxyProbeJobManager`](services/icw/app/hunter_proxy_pool.py) 后台异步全量测活（`202` 单例防重入 + `GET /api/icw/proxy-pool/summary` 全池汇总）；前端 [`icwExport.ts`](web/src/intel/icwExport.ts) 支持完整 Excel（`.xls` 多工作表）与运行中/部分快照导出。
- **「一键送扫至资产测绘」闭环**：在情报任务台账或情报详情页（含交互式股权树选中子树）可随时打开 [`SendToScanModal`](web/src/intel/SendToScanModal.tsx) 将收集到的 ICP 备案域名或子域名结果送入 `POST /api/runs`（创建成功后调用 `clearLoadCache()` 刷新扫描台账）。[`sendToScanHelpers.ts`](web/src/intel/sendToScanHelpers.ts) 自动按 **URL**（优先活跃 HTTP）/ **有效域名** / **解析公网 IP** 分桶，默认排除泛解析域名，并同步控制面守卫规则自动跳过/拦截内网（RFC1918 / ULA）、回环、链路本地、云元数据（`169.254.169.254` / `100.100.100.200`）、组播、未指定与文档保留网段（单次上限 65,536 条，含域名/URL 时强制开启 `http`、含 IPv6 时禁用 `port`）。

### 前端工作台架构、认证与状态语义

Web UI 采用 **React 19.3 + Ant Design 6.6 + Vite 8** 懒加载工作台，坚持 **3 + 3 全站零抽屉（0 Drawer）极简工作台**（[`Workspace.tsx`](web/src/Workspace.tsx)、[`route.ts`](web/src/intel/route.ts)）：
- **信息收集**：`ICP 查询`（`#icp`，顶部内联发起 + 历史表 + 内嵌详情）、`子域名收集`（`#subdomain`，顶部内联发起 + 高级弹窗 + 历史表 + 内嵌详情）、`基础配置`（`#intel-config`，代理池 + 37 个子域名源，全居中 Modal 配置）；
- **资产测绘**：`扫描任务`（`#scans`，同页融合进行中进度条与历史任务表 + 内嵌结果工作台 + 居中新建扫描 Modal）、`指纹库`（`#library`，4 页签组织、默认 HTTP 去重与自定义 Nuclei YAML 校验弹窗）、`节点配置`（`#workers`，居中配置弹窗与 `nuclei_ready` / `nuclei_version` 状态展示）。
- 历史书签路由（`#intel-overview`、`#intel-tasks`、`#intel-detail`、`#intel-infra`、`#runs`、`#results`）自动静默重定向至对应新路由，全站所有弹窗统一使用内联面板与居中 Modal（不使用任何侧边抽屉）。
- **性能优化与 GPU 合成动效**（PR #78）：[`vite.config.ts`](web/vite.config.ts) 拆分为无循环依赖的 `vendor-react` / `vendor-icons` / `vendor-antd-runtime` / `vendor-antd` 分包；[`prefetch.ts`](web/src/prefetch.ts) 在侧边栏悬停/聚焦及页签切换前预加载异步页面与弹窗 chunk；[`SwrCache`](web/src/swrCache.ts) 提供全局与键级 `epoch` 竞态防护及引用计数 `AbortSignal` 取消；[`usePageVisible.ts`](web/src/usePageVisible.ts) 在标签页不可见时自动暂停轮询并在切回前台时立即补刷；[`routeTransition.ts`](web/src/intel/routeTransition.ts) 与 [`design.css`](web/src/design.css) 基于 `transform` / `opacity` 实现方向性 GPU 合成动效（模块切换/下钻/返回与 2px 顶部路由进度条），完整尊重 `@media (prefers-reduced-motion: reduce)`。

- **纯账号密码 Cookie 会话认证**：管理端统一通过 `POST /api/auth/login` 签发 7 天有效期的 `HttpOnly; SameSite=Lax` `shen_session` Cookie（PBKDF2-SHA256 210,000 次迭代 + 登录限流），变更接口统一校验 `X-Requested-With: XMLHttpRequest` / 同源 `Origin` CSRF 防护。

- **终态语义解耦与 `no_progress` 协调**：运行终态 `completed` 表示全部计划任务均成功结束且无 `failed / cancelled` 步骤；目标侧的 HTTP 无响应、跨站/降级重定向阻断、WAF 拦截、`open_flood` 限流与部分覆盖由 `GET /api/runs/{id}/overview` 的 `target_alerts`（`jsonb_to_record` 单遍投影）独立呈现。主动指纹若因 `no_progress` 结束且无剩余规则（且无失败/部分规则），在 [`http_full.go`](internal/control/http_full.go) 中升格 `coverage=complete`、`outcome` 按命中情况记为 `identified` 或 `processed`；若有剩余规则则保留 `coverage=partial` 与已识别结果（将 `incomplete` 修正为 `identified` / `processed`）。
- **载荷瘦身与轮询收敛**：`GET /api/runs?summary=true` 配合 `run_summaries` 终态缓存消除重复资产表扫描；Control API 启用 `gzip.BestSpeed` 响应池压缩；工作区仅在运行活跃时以 **6s** 间隔轮询，终态自动停止轮询并通过 `useResultLoad` 补读最终证据。

## 扫描流程与调度参数

### 从输入到结果

```text
IPv4 / CIDR 的端口模式
  port：Masscan TCP 1–65535（单波次弹性分片），流式保存阳性端口与独立覆盖清单
    → service：32 端口固定微批；go-fastpath-v1 多协议探测 + 4s 有界 Nmap 兜底
      → http：agent-fetch-v1 本地连接池代发；http-ir-passive-v1 被动 IR + 主动引擎 + Wapp
        → browser：可选 JS/DOM、1280×720 WebP 截图子任务，补全已接纳父观察
          → nuclei：仅在任务启用且满足产品/策略/执行能力时派生 PoC

域名 / 完整 URL / HTTP-only 输入 → 直接进入 HTTP 流程
```

这是**重叠流水线**，不是全网段每阶段完成后才开始下一阶段。开放端口的已接纳阳性批次可提前触发服务工作；确认的非 Web 协议会过滤下游 HTTP，但未知、TLS 和可能的 Web 服务仍保留候选（`open_flood` 目标丢弃未知高端口）。普通 HTTP 结果先展示，浏览器结果随后补全，PoC 可由已确认产品触发，不要求所有浏览器工作结束。

### HTTP 选项

| 选项 | 新建任务默认 | 实际行为 |
|---|---|---|
| 被动指纹 | 开启 | 通过 `http-ir-passive-v1`（及保留规则/兼容快照模式）复用响应头、HTML、标题、图标等证据匹配；基础采集仍有网络请求 |
| 主动指纹 | 开启 | `NewActiveHTTPEngine` 按受控链路请求对应路径；无需先被动命中，已知产品仅提高优先级 |
| JS/DOM | 关闭 | 采集 Wapp 运行时属性与 DOM 条件；单独开启使用 Chrome，与截图同时开启复用所选渲染器 |
| 首页截图 | 关闭 | 保存 **1280×720 WebP**（Chrome 质量 75 / Obscura 无损，上限 768 KiB），不完整时显式标记 `partial` |
| PoC | 关闭 | 独立于上述四项，必须显式启用且满足策略（`http-basic-v1` 子集） |

四个 HTTP 选项全部关闭仍执行基础 HTTP 采集；只开截图也需要运行页面 JS 完成渲染，但不执行 JS/DOM 指纹匹配。

### 调度参数与限制

| 机制 | `cb183e0a` 默认值 / 规则 |
|---|---|
| 速度预设 `ScanSpeed` | 创建任务时冻结：`safe`（10k PPS / 5s / `safe` HTTP 10 RPS）；`fast-nomiss`（20k PPS / 5s / `fast-nomiss` 自适应最高 25 RPS）；`custom`（1k–20k PPS、2–5s、`safe` / `fast-nomiss`） |
| 端口预算与弹性分片 | 未传 `ScanSpeed` 时，源码默认 **`20,000 PPS`**、`SCAN_PORT_SHARD_MAX` 上限 **`12 IP`**（经安全公式 `(180-wait-30)*rate/(2*65535)` 裁剪后有效 `12 IP`，供 `/api/scheduler/status` 展示）；`.env.example` 覆盖 `SCAN_PORT_RATE_PPS=5000`、`SCAN_PORT_SHARD_MAX=4`。[`shardPortSeeds`](internal/control/admin.go) 按活跃扫描节点做单波次均衡分片（目标 `500s`，收尾等待默认 `5s`） |
| 目标发现共享 PPS | `SCAN_TARGET_DISCOVERY_PPS`（`1000–200000`）未覆盖时跟随配置速率；在创建运行（上限裁剪 `rate_pps`）与任务认领配额准入（`acquireTaskQuota`）时读取 Control 当前配置，增加节点不突破单目标共享 PPS |
| 固定服务微批 `service_batch` | 固定 **`32 端口`**微批（`fixed_microbatch`），冷启即 32 端口；单次原生探测超时 `1.5s`（含 HTTP 准入窗口 `7s`），深度 Nmap 兜底单端点上限 `4s` |
| 服务优先 `service_pressure` | 对最旧服务队列做最多 **1,024** 候选的有界观察；等待 ≥ **30s** 且（端点 ≥ **8** 或估算工作 ≥ **90s**）时优先服务；回落条件等待 ≥ **10s** 且（端点 ≥ **4** 或估算工作 ≥ **45s**）；缓存 **5s**，Agent 偏好有效期 **20s** |
| 任务租期与心跳 | `lease_until` 默认 **150s**，`rate_until` 默认 **105s**，`WorkerHeartbeatTimeout` **90s**；`claimTaskOnce` 支持最长 **1,000ms** 阻塞唤醒 |
| 每 Agent 执行容量 | 总任务默认 **17**；`cmd/agent` CLI 默认 `AGENT_ENDPOINT_CONCURRENCY=16`（若直接调用 `agent.New` 且传入 `<=0` 则默认 **64**）；port **1**（connect 模式按 spec 上限 8）、service 默认 **3**（上限 **6**）、service 探测池总并发 **64 / 单 IP 4**、HTTP helper 默认 **2**（上限 **4**）、browser **1–4**（按可用内存伸缩）、PoC **1** |
| 同目标并行额度 | `service_jobs` **4**，`web_jobs` 默认 **4**（`SCAN_TARGET_WEB_JOBS` 可选 **1–16**，认领配额时读取）；并行任务额度不突破单目标 IP 速率 |
| HTTP 信用、Fetch 与许可 | 传统/fallback `http_permit`：`per_connect_ip_rps=10`、`cluster_rps=250`、`admission_burst=1`、有效期 **500ms**；信用租约：最多 **128** 槽、**15s** TTL、**110ms** 间隔、**90ms** 窗口；`agent-fetch-v1` 每活跃节点分配 **25** 条 lane（单节点 **250 RPS** 簇内共享，集群随节点扩展），`safe` 为 10 RPS / 1 并发、`fast-nomiss` 健康自适应 25 RPS / 2 并发，`maxFetchSequenceWindow=256` |
| 完整 HTTP 预算 | 入口累计最多 **16,384** 请求、**32 段**、绝对 **20 分钟**（任务执行超时配置 1,260s），触顶记 `partial` |
| 浏览器预算 | 累计最多 **96** 请求，入口累计 deadline **60s**；单次页面预算 JS/DOM **10s**、含截图 **25s**；资源优先级门控并发最多 **8**（低优 6），子资源单响应上限 **8 MiB**（页内保留总正文 **2 MiB**），空闲默认 **15s** 回收（`BROWSER_IDLE_SECONDS` 5–300） |
| 高开放率 `open_flood` | 开放端口 **≥1,024** 触发且本轮粘性保留；普通目标指纹预算 **1,024**，洪泛目标默认 **64**（`SCAN_OPEN_FLOOD_FINGERPRINT_LIMIT` 可配 **1–1,024**，在端口派生服务时读取），`fast-nomiss` 亦遵守此上限，并在派生 HTTP 时过滤未知高端口 |

`service_pressure` 是有界积压样本，**不是总队列长度或 ETA**。HTTP 许可是协作式请求准入，不等于网络到达的精确滑动窗口 RPS；PPS 只是发包预算，不等于有效 SYN 吞吐或远端完整接收量。

策略实现见[自适应批次](internal/control/adaptive.go)、[速度档位](internal/control/scan_speed.go)、[服务压力](internal/control/service_pressure.go)、[目标策略](internal/control/target_policy.go)、[HTTP 许可](internal/control/http_budget.go)、[信用通道](internal/control/http_credit.go)、[Agent Fetch](internal/agent/http_fetch.go)。

## 快速上手与构建部署

### 环境与真实构建入口

| 构建对象 | 模块要求 | 产物 |
|---|---|---|
| Control / Agent / IR 工具 | 根 [go.mod](go.mod)：**Go 1.25.0+** | `scan-server`、`scan-agent`、`http-fp-offline`、`http-fp-incremental` |
| fingerprint-worker | 独立 [go.mod](cmd/fingerprint-worker/go.mod)：**Go 1.25.0+** | `fingerprint-worker` |
| web-probe-worker | 独立 [go.mod](cmd/web-probe-worker/go.mod)：**Go 1.26.0+** | `web-probe-worker` |
| ICW / YMICP 服务 | [`pyproject.toml`](services/icw/pyproject.toml)：**Python 3.12+**（部署脚本兼容检测 `>=3.11` 与 `venv/ensurepip`，Ubuntu 22.04 可用 `deadsnakes` PPA） | `/opt/scan-platform/icw/venv`、`ymicp/venv` |
| Web UI | Node.js **22.12+**、npm（锁文件兼容 Node 20.19+；React `19.3.1`、AntD `6.6.6`、Vite `8.3.4`、TypeScript `7.0.2`） | `web/dist`（含预压缩资源） |
| 完整扫描包 | Linux **amd64**；Masscan 构建需 C 工具链与 libpcap，系统需完整 Nmap/data | Agent 压缩包与对应源码/许可证 |

用单套 Go 构建全部组件时选 **1.26+**，或允许 Go 自动获取所需 toolchain；不能把根模块的 1.25 要求套到 Web helper。仓库没有根 Makefile，实际构建与部署脚本在 [deploy](deploy)，前端辅助脚本在 `web/scripts`。

### 主控零云环境变量启动

准备 Go、Node/npm；默认数据库方式还需 Docker Compose，systemd 部署需管理员权限。先构建前端与 Control：

```sh
git clone https://github.com/yimingy72/shen-scan.git
cd shen-scan
npm ci --prefix web
npm run build --prefix web
go build -o bin/scan-server ./cmd/server
sudo deploy/deploy-platform.sh --host scan.example.com
```

`scan.example.com` 仅为控制面域名占位，部署时替换为自己的入口。脚本默认 HTTPS **`:8443`**，自动生成/保留 CA 与服务端证书、两个不同随机令牌和核心 `runtime.env`，安装 `scan-platform.service`；未传数据库连接串时尝试通过 [Compose](deploy/compose.yaml) 启动 PostgreSQL 16。数据库默认仅绑定回环 **15439**，UI/API 同由 Control 托管。健康接口为 **`/api/health`**。

同时，在 Linux amd64 + root/systemd 环境下，脚本**默认同步部署信息收集工作台与本机 `scan-agent.service`**：
- **信息收集服务（ICW + YMICP）**：检测到 Python >= 3.11（推荐 3.12+）与 `venv/ensurepip` 时，自动在 `/opt/scan-platform/icw/venv` 与 `/opt/scan-platform/ymicp/venv` 安装依赖，生成 `0600` 的 `icw.env`（含 `ICW_DB_SCHEMA=icw`、`ICW_INTERNAL_PROXY_SECRET`、`SUBDOMAIN_CREDENTIALS_KEY` 等），并在 `runtime.env` 写入 `SCAN_ICW_UPSTREAM_URL=http://127.0.0.1:8000` 与对应密钥，启用 [`shen-ymicp.service`](deploy/systemd/shen-ymicp.service)、[`shen-icw-api.service`](deploy/systemd/shen-icw-api.service) 与 [`shen-icw-worker.service`](deploy/systemd/shen-icw-worker.service)（可用 `--without-icw` 跳过或 `--with-icw` 强制校验）。
- **本机 Agent 与浏览器隔离**：按顺序查找 Agent 产物：`bin/release/scan-agent-linux-amd64.tar.gz` → `downloads/scan-agent-linux-amd64.tar.gz` → 本地构建二进制（`bin/scan-agent`、`bin/web-probe-worker`、`bin/fingerprint-worker` 及可选工具）。
- 生成/同步 `/opt/scan-platform/agent/agent.env`（`0600`，含 `AGENT_CONTROL_URL`、`AGENT_CA_FILE`、`SCAN_JOIN_TOKEN`、`AGENT_METADATA_URL=off` 及二进制路径），自动补齐系统 `nmap`，并执行 `deploy/browser/install.sh` 安装 Chrome、中文字体与 `/usr/local/libexec/shen-browser-chrome`（受 `SCAN_BROWSER_INSTALL_TIMEOUT` 默认 `15m` 约束；失败或超时降级警告，不影响控制面与普通扫描），让本机节点开箱即以 `browser_ready=true` 注册。
- 如需仅部署控制面或跳过本机浏览器安装，可传入 `--skip-local-agent` 或 `--skip-local-browser`。原地升级保留已有令牌、证书、数据库、`icw.env` 及 Worker 维护状态。

**“零环境变量”指无需手工注入云环境变量**；不是 Control 可以在没有数据库、认证与 TLS 配置时裸启动。部署参数、备份和原地升级语义见[部署说明](docs/DEPLOYMENT.md)及[部署脚本](deploy/deploy-platform.sh)。

### 构建并发布 Worker 包

先按 [Masscan 固定构建说明](deploy/masscan/README.md)安装构建依赖，并将公开 CA 保存到 `certs/public-ca.crt`（或由脚本自动探测已部署的公开 CA），再执行：

```sh
deploy/masscan/build.sh
deploy/nuclei/download.sh
deploy/httpx/download.sh
CONTROL_CA_FILE=certs/public-ca.crt deploy/build-release.sh
sudo deploy/deploy-platform.sh --host scan.example.com
```

| 产物 | 用途 |
|---|---|
| `bin/release/scan-server` | 控制面二进制 |
| `bin/release/tools/fingerprint-worker` | 控制面规则包编译检查器 |
| `bin/release/scan-agent-linux-amd64.tar.gz` | Agent、Masscan、Nuclei、HTTPx、两个 helper、公开 CA、bootstrap、浏览器安装策略与第三方声明 |
| `bin/masscan/masscan-source-1.3.2-scan-platform.tar.gz` 及校验文件 | 对应 Masscan 源码、补丁和分发合规材料，需与扫描器一起发布 |
| `web/dist` | 单独通过 npm 构建的 UI，发布脚本不会替代前端构建 |

发布包**不包含 Chrome 二进制**。bootstrap 先安装系统 Nmap 及数据并完成身份校验，再为可选浏览器安装设置默认 **15 分钟**（`SCAN_BROWSER_INSTALL_TIMEOUT`）进程组边界；超时或失败仅清除 `browser_ready` 标记，普通 Agent 仍可注册。Chrome 安装支持 Ubuntu 22.04+ / Debian 12+ amd64 与 systemd，最低版本由 [runtime.json](deploy/browser/runtime.json) 规定。

### 平台配置阿里云与接入手动 Worker

1. **本机扫描即开即用**：在 **资产测绘 → 节点配置**中确认本机节点已注册并就绪（含工具能力与 `browser_ready`），点击「**启动接单**」即可立即让本机 Worker 接单扫描。
2. **接入阿里云弹性调度**：在 **资产测绘 → 节点配置 → 云配置 → 阿里云账号**验证并保存 AK/SK 或 STS 凭据；默认 `auto` 模式可热切换为 `aliyun`。
3. 在「**资源与网络**」中核对地域/可用区、入口、CA 与包信息，建议将**最小内存设为 `4 GiB`**（代码最低默认仍为 `2 GiB`）。
4. 一键准备网络创建/复用 VPC、vSwitch、SecurityGroup 并发现多 SKU；设置期望节点数启动池，等待注册、工具能力与 `browser_ready` 后创建扫描任务。
5. 停池通过平台执行，观察排空、两次直接 `DescribeInstances` 释放确认与 `target_quotas` 回收。

如需额外手动 Worker 节点，使用相同的 Linux amd64 工具链与服务环境配置：

```dotenv
AGENT_CONTROL_URL=https://scan.example.com:8443
AGENT_INSTANCE_ID=manual-worker-01
AGENT_METADATA_URL=off
AGENT_CA_FILE=certs/control-ca.crt
```

并配置与 Control 一致的 `SCAN_JOIN_TOKEN`。如设 `SCAN_CLOUD_PROVIDER=manual` 会锁定手动模式，移除或设为 `auto` 方可切回云池。

### 常用配置与默认值

下表严格区分**源码默认值**与 [`.env.example`](.env.example) 示例覆盖值：源码端口速率默认为 `20000`、片宽上限 `12`，而 `.env.example` 显式覆盖为 `SCAN_PORT_RATE_PPS=5000`、`SCAN_TARGET_DISCOVERY_PPS=5000`、`SCAN_PORT_SHARD_MAX=4`，并预设 `aliyun`、`cn-hangzhou`、50 Mbps 带宽及 `12m` 注册超时。复制开发配置时请逐项核对。

| 位置 | 配置 | 默认 / 语义 |
|---|---|---|
| Control | `DATABASE_URL`、`SCAN_JOIN_TOKEN`（首次初始化另需 `SCAN_ADMIN_PASSWORD`） | 必填；管理采用账号密码（默认 `SCAN_ADMIN_USERNAME=admin`，初始凭据写入 `/opt/scan-platform/admin-credentials`）+ `HttpOnly` Cookie 会话，Worker 注册使用 `SCAN_JOIN_TOKEN` |
| Control / ICW | `SCAN_ICW_UPSTREAM_URL`、`ICW_INTERNAL_PROXY_SECRET` | Control 启用 `/api/icw/*` 反向代理（默认部署 `http://127.0.0.1:8000`）；`ICW_INTERNAL_PROXY_SECRET` 须在 `runtime.env` 与 `icw.env` 保持一致，通过 `X-Shen-Internal-Auth` 鉴权 |
| ICW / YMICP | `ICW_DB_SCHEMA`、`SUBDOMAIN_CREDENTIALS_KEY`、`MIIT_API_URL` / `YMICP_BASE_URL`、`ICP_RECENT_PROBE_SKIP_SECONDS`、`ICP_WARMUP_CONCURRENCY`、`ICP_PROXY_CONCURRENCY_PER_NODE`、`HUNTER_EGRESS_MODE`、`HUNTER_SOURCE_DAILY_MAX_POINTS` | `icw` Schema 隔离；Fernet 密钥加密 37 源子域名凭据；YMICP 默认监听 `http://127.0.0.1:16181`；ICP 调度默认 `900s` 跳过近期已测活代理探测、`16` 路非阻塞预热、单代理并发 `1`；可选 Hunter 出口（`proxy`/`direct`）与每日积分上限（`0–500`）环境变量兜底（UI 配置优先级更高，配置位于 `icw.env`） |
| Control | `SCAN_DB_MAX_CONNS` | 源码默认 `10`（`MinConns=2`；也可通过 `DATABASE_URL` 的 `pool_max_conns` 指定）；保护低内存宿主 |
| Control | `SCAN_LISTEN_ADDR`、`SCAN_STATIC_DIR` | `:8080`、`web/dist`；部署脚本监听 `:8443` |
| Control | `SCAN_TLS_CERT`、`SCAN_TLS_KEY`、`SCAN_CONTROL_CA_FILE` | TLS cert/key 成对提供；公开 CA 用于 Worker 信任，不能包含私钥 |
| Control | `SCAN_DOWNLOAD_DIR` | 未设置时若工作目录存在 `downloads/` 则启用；自动扫描包及计算摘要 |
| Control | `SCAN_CLOUD_PROVIDER` | 未设置或 `auto`：有已保存账号启用云模式，否则 `manual`；显式 `manual/aliyun` 锁定 |
| Control | `SCAN_CREDENTIAL_KEY_FILE` | `data/cloud-credentials.key`，自动创建 `0600`，需与数据库一起备份 |
| Control | `SCAN_ALI_REGION`、`SCAN_ALI_ZONE_ID` | 未覆盖时探测 metadata，再回退 `cn-beijing / cn-beijing-h`（`.env.example` 为 `cn-hangzhou / cn-hangzhou-h`） |
| Control | `SCAN_ALI_MIN_MEMORY_GIB`、`SCAN_ALI_PUBLIC_BANDWIDTH_MBIT` | 源码默认 `2`、`10`（`.env.example` 带宽为 `50`）；推荐扫描节点设 `4 GiB` |
| Control | `SCAN_ALI_REGISTRATION_TIMEOUT` | 运行时默认 `30m`（限 `5m–60m`，`.env.example` 与直接调用 `registrationWait()` 为 `12m`） |
| Control | `SCAN_PORT_RATE_PPS`、`SCAN_PORT_WAIT_SECONDS`、`SCAN_PORT_SHARD_MAX` | 未指定 `ScanSpeed` 时，源码默认 `20000 / 5 / 12`；`.env.example` 覆盖为 `5000 / 未覆盖(默认 5) / 4`；创建任务时冻结入载荷 |
| Control | `SCAN_TARGET_DISCOVERY_PPS`、`SCAN_OPEN_FLOOD_FINGERPRINT_LIMIT`、`SCAN_TARGET_WEB_JOBS` | 目标 PPS 未覆盖时跟随配置速率（`.env.example` 设为 `5000`）；后两项默认 `64 / 4`。分别在**派生服务 / 认领准入期**读取 Control 当前配置 |
| Control / Agent | `SCAN_ALLOW_PRIVATE_TARGETS` | 默认 `false`；私网/回环验证需两端显式开启，文档网段前缀、链路本地、组播、未指定及云 metadata 仍始终阻断（不覆盖全部 IANA 保留地址） |
| Agent | `AGENT_MAX_TASKS`、`AGENT_ENDPOINT_CONCURRENCY`、`AGENT_MAX_SERVICE_TASKS` | CLI 默认 `17 / 16 / 3`（`agent.New` 中 `EndpointConcurrency<=0` 回落为 `64`） |
| Agent | `HTTPX_MAX_PROCESSES`、`HTTPX_THREADS`、`SCAN_BROWSER_INSTALL_TIMEOUT` | 默认 `2 / 8 / 15m`（前两项上限 `4 / 16`） |
| Agent | `WEB_SCREENSHOT_ENGINE`、`BROWSER_IDLE_SECONDS` | 默认 `chrome`、`15`（限 `5–300`）；Agent 将 `BROWSER_IDLE_SECONDS` 与 `WEB_BROWSER_*` 转发给浏览器 helper |
| Agent | `WEB_PROBE_BINARY`、`FINGERPRINT_WORKER_BINARY`、`NMAP_BINARY`、`NUCLEI_BINARY` | 默认按 PATH 或约定路径发现对应可执行文件 |
| Control | `FINGERPRINT_CHECKER_BINARY` | 默认使用 Control 同级 `tools/fingerprint-worker`，供完整规则包更新校验 |

### API 与生产运维

| 接口 | 用途与权限 |
|---|---|
| `GET /api/health`、`POST /api/auth/login`、`POST /api/auth/logout`、`GET /api/auth/me`、`POST /api/auth/change-password` | 控制面健康与管理员账号密码 Cookie 会话认证（变更操作须携带 `X-Requested-With: XMLHttpRequest`） |
| `/api/icw/health`、`/api/icw/overview`、`/api/icw/collection-runs/*`、`/api/icw/subdomain-runs/*`、`/api/icw/proxy-pool/*`（含 `/summary`、`/cleanup`、`/probe-all`、`/probe-status`）、`/api/icw/settings/manual-proxies/*`（含 `/cleanup`、`/probe-all`）、`/api/icw/settings/subdomain-sources/*` | 信息收集工作台统一鉴权反代网关（Cookie+CSRF 鉴权、自动注入 `X-Shen-Internal-Auth`、绕过 gzip 缓冲支持 SSE 实时流、5 态代理池汇总与一键清理） |
| `POST /api/runs`、`GET /api/runs?summary=true`、`GET /api/runs/{id}` | 管理员创建（支持 `poc_dispatch_mode=fingerprint\|direct`）、精简列表（含 `run_summaries` 缓存）与详情（另有 `pause`/`resume`/`cancel`、`DELETE`、`poc-policy`） |
| `GET /api/runs/{id}/overview` | 管理员分阶段执行进度、耗时、HTTP Fetch 计数及 `target_alerts` 目标告警 |
| `GET /api/runs/{id}/results`、`/ports`、`/http`、`/findings`、`/findings/export`、`/export` | 管理员分页结果、漏洞发现及多格式脱敏报告导出（`json\|csv\|markdown`） |
| `GET /api/observations/{id}`、`GET /api/observations/{id}/screenshot` | 管理员获取单条观察详情、WebP 原图或 PNG 缩略图（`?thumbnail=true`） |
| `GET /api/library/http-fingerprints`、`POST /api/library/nuclei/validate`、`POST /api/library/sources/sync-all`、`GET /api/library/sync-status`、`GET /api/library/sync-jobs/{id}`、`GET /api/library/overview` | 管理员查询去重 HTTP 指纹、干跑校验自定义 Nuclei YAML、异步同步全部/HTTP 指纹源（默认 `scope="all"`）、追踪进度与漏斗概览 |
| `POST /api/library/sources/{id}/update`、`GET /api/library/sources/{id}/incremental`、`.../incremental/{snapshot}`、`.../detail`、`POST /api/library/{id}/reset` | 管理员触发单来源更新、查看增量 IR 快照差分明细与一键还原上游规则（含本地修改保护） |
| `GET /api/library/sources/{id}/catalog`、`POST /api/library/sources/{id}/catalog/promote`、`POST /api/library/batch-enable` | 管理员筛选上游目录（含 `compatible=true` 与 `execution_profile`）、单条/最多 100 条批量审核晋升 PoC 模板与批量启停规则 |
| `GET /api/scheduler/status`、`GET /api/storage/status` | 管理员调度、共享许可（含活跃 Fetch 节点并发）与存储状态 |
| `GET /api/workers`、`POST /api/workers/{id}/maintenance`、`GET/PATCH /api/worker-pool` | 管理员节点列表（含 `nuclei_ready` / `nuclei_version`）、维护（关闭维护必填 `expected_session_id`）与池配置（`PATCH` 必填 `expected_generation`） |
| `GET/PUT/DELETE /api/cloud/aliyun`、`POST /api/cloud/aliyun/verify`、`GET /api/cloud/aliyun/instances`、`POST /api/worker-pool/setup-cloud` | 管理员云账号配置、验证、实例查询与网络准备 |
| `POST /api/workers/register`、`POST /api/workers/heartbeat` | Join 引导注册与 Worker 会话心跳 |
| `POST /api/tasks/claim`、`GET /api/tasks/{id}/fingerprint-bundle` 与 `/rules`、`POST /api/tasks/{id}/renew`、`/http-permit`、`/http-ownership`、`/batches`、`/complete`、`/release`、`POST /api/http-ownership/status`、`POST /api/http-clock` | Worker 任务认领/规则获取、会话续约、信用/所有权准入、批量上传与 PG 时钟查询协议 |

完整接口见 [API 文档](docs/API.md)，路由以 [server.go](internal/control/server.go) 为准。升级采用 **维护 → 等待 `active_tasks=0` → 确认旧进程退出 → 替换并重启 → 校验新 session、能力与自然心跳 → 恢复调度**，先小批再推进。

## 脱敏实测数据与口径

下列数据来自独立核验记录（含 `cb183e0a` 实测归档及 `9bd3d193` 历史基线），**仅公开匿名工程汇总，不作为任意公网目标、长期负载或未来内存硬界保证**。节点组成、速度档与终止条件不同，实测对比需结合口径阅读。

### /24 全 TCP 端到端演进（5 节点基线 vs 10 节点 Spot）

统一范围：**示例 /24 网段（256 IP）、TCP 1–65535**，均开启 `port + http`（被动/主动/JS-DOM/截图全开，PoC 关闭），冻结 **7,732** 条 HTTP 规则，无人工追加或重放：

| 基线 / 节点配置 | 速度档 / 协议 | 耗时与任务终态 | 稳定性与云资源核验 |
|---|---|---|---|
| `49d1d877`（早期 10 云 + 主控） | 旧串行 Nmap | **4,816s** 完成 3,000/3,071 后尾部卡滞手动取消 | 未自然完成，不计入完整基线 |
| **`9bd3d193`**（2026-12-04，5 云：`3 × 2C/2GiB + 2 × 2C/4GiB`） | `10k PPS` + 逐次 `http_permit` + PNG | **2,828.94s（47 分 09 秒）**，**2,894/2,894** 任务完成（失败 `0`、取消 `0`） | 5 节点 `0` 重启，3,128 配额释放；2GiB 最低可用 108.5 MiB |
| **`cb183e0a`**（2026-12-09，**10 云 2C 非突发 Spot**，5 种 SKU 混编，`SpotDuration=1`） | **`fast-nomiss`**（20k PPS / 5s）+ `agent-fetch-v1` + `http-ir-passive-v1` + `go-fastpath-v1` + WebP | **1,277.193s（21 分 17.2 秒）**，较 `9bd3d193` 提速 **`2.21x`**；**941/941** 任务自然 **`completed`**（失败 `0`、取消 `0`、42 任务 47 次重试） | **10/10** 原生 Chrome 一次就绪（`678.96s–939.64s`）；全轮 18 台云实例（2,576 条 5s 采样）**`0` OOM / `0` 重启**；`0` 次 Spot 抢占；停池后 18 台实例双次 `DescribeInstances` 归零，**19,710** 行 `target_quotas` 100% `released` |

> 注：本轮 10 节点实测中途因控制面短时超时触发 `unconfirmed task stop; quota recovery` 自动排水替换 8 台节点（含在总墙钟 `21m17.2s` 与 18 台观察实例内），主控因受低内存宿主机换页约束已开启 4 GiB swap（`vm.swappiness=10`）与 `defaultDBMaxConns=10`，全程 PG `0` 死锁（`40P01`）、`0` HTTP `503`、`0` OOM。

### `cb183e0a` 10 节点分阶段耗时与覆盖

| 阶段 | 完成 / 失败 / 取消 | 阶段墙钟 (s) | exec p50 / p95 / max (s) | queue p50 / p95 / max (s) |
|---|---:|---:|---:|---:|
| `port` | `10`（`10 / 0 / 0`） | **122.589** | `104.240 / 119.381 / 122.521` | `1.259 / 2.315 / 2.422` |
| `service` | `373`（`373 / 0 / 0`） | **296.185** | `4.643 / 14.102 / 33.258` | `12.679 / 136.487 / 239.826` |
| `http` | `315`（`315 / 0 / 0`） | **1,267.847** | `66.516 / 285.461 / 659.110` | `375.375 / 839.064 / 1,021.671` |
| `browser` | `243`（`243 / 0 / 0`） | **1,248.456** | `9.796 / 58.957 / 309.260` | `3.280 / 38.883 / 170.744` |
| **总墙钟** | **`941`（`941 / 0 / 0`）** | **1,277.193（21m17.2s）** | — | — |

阶段时间彼此重叠，不能直接相加为串行耗时。本轮共发现 **3,879** 个开放端口，`http_fetch_checkpoints` 记录 `actual_wire_requests=6,669`、`reused_requests=261`、`782` 次检查点；PG `accepted service` 原生+兜底合计识别 **621/1,199（51.8%）**，`timeout=0`、`skipped_by_policy=1`。

### SPA 渲染专项改善对比（`61d6c1a1` → `cb183e0a`）

在同一授权 `/24` 环境对比 PR #55 末版（`61d6c1a1`）与 PR #56（`cb183e0a`）：

| 指标（PG `browser.attempts` / API `/http`） | `61d6c1a1` | **`cb183e0a`** | 变化 |
|---|---:|---:|---|
| `fetch_sequence_evicted` 失败子资源 / 受影响页面 | `269 / 69` | **`0 / 0`** | **`-100%` 彻底归零** |
| `browser.attempts` 总失败子资源 / 总子资源 | `288 / 1,216` | **`16 / 1,306`** | **`-94.4%`** |
| `critical-resource-failed`（API `/http`） | `26` | **`0`** | **`-100%` 清零** |
| `blank-spa-shell`（API `/http`） | `18` | **`1`** | **`-94.4%`**（典型 React/Vue SPA 控制台、登录页、对象存储管理界面与企业系统全部脱困） |
| `browser-network-partial`（API `/http`） | `78` | **`35`** | **`-55.1%`** |
| `browser=complete`（API `/http`） | `148` | **`154`** | `+4.1%` |
| `screenshot=complete` 占比（API `/http`） | `226/358`（`63.1%`） | **`218/308`（`70.8%`）** | **`+7.7` 个百分点** |
| `identified` 识别率（API `/http`） | `214/358`（`59.8%`） | **`207/308`（`67.2%`）** | **`+7.4` 个百分点** |
| WebP 截图总载荷（张数 / 总字节 / 中位数） | `272` 张 / `2,404,742 B`（`2.40 MB`） / `5,044 B` | **`219` 张 / `2,557,554 B`（`2.56 MB`） / `5,494 B`** | 总字节 **`+6.4%`** |
| `net::ERR_BLOCKED_BY_CLIENT` / `browser-rules-partial` | `0 / 0` | **`0 / 0`** | 保持 `0` |

### 10 节点组资源与稳态汇总（5s 采样）

全轮含排水替换共观察 **18 台**云实例（`2,576` 条有效 5s 采样），无任何真实实例身份或私有摘要随本文公开：

| 节点组别 | 实例数 | `scan-agent` 峰值 RSS (MiB) | `web-probe-worker` 峰值 RSS (MiB) | `fingerprint-worker` 峰值 RSS (MiB) | `chrome` 峰值 RSS (MiB) | 单节点合并峰值 RSS (MiB) | 最低可用内存 (MiB) | `oom_kill` / `NRestarts` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **2GiB 组**（非突发 2C/2GiB） | 8 台（6 台业务） | `55.94 – 217.49` | `95.27 – 316.16` | `549.74 – 584.26` | `333.52 – 954.03` | **`1,777.43`** | **`69.38`** | **`0 / 0`** |
| **4GiB 组**（非突发 2C/4GiB） | 10 台（9 台业务） | `56.70 – 212.55` | `112.38 – 378.23` | `490.41 – 610.22` | `966.43 – 1,322.20` | **`2,347.90`** | **`1,612.20`** | **`0 / 0`** |

有限 5s 采样可能漏掉极短峰值，且不保证未来任意并发下的 RSS 硬上界；2 GiB 组最低可用内存曾降至 **69.38 MiB**，而 4 GiB 组最低可用仍保持 **1,612.20 MiB**，因此生产环境仍强烈推荐选择 **2C/4GiB** 扫描节点。

### Chrome 与 Obscura：有限本机对比

| 受控本机样本 | Chrome | Obscura v0.2.8-shen.2 |
|---|---:|---:|
| 普通 / ES module 页面完整 | **12/12** | **12/12** |
| 加入 CSS redirect 场景后的完整数 | **15/15** | **12/15** |
| 成功 warm reuse 单页耗时 | **755.7–927.3ms** | **494.8–520.3ms** |

该比较来自仓库已记录的本机受控样本，**不代表任意公网网页、生产并发吞吐或 10 节点 `/24` 的引擎 A/B 测试**。CSS redirect 在 Obscura 仍为 partial；生产启用前仍需完成专用 UID、IPv4/IPv6 网络隔离、无代理 socket、DNS/TLS、wrapper 和安装重启实机验收。安装与仓库内验证见 [Obscura 说明](deploy/obscura/README.md)和[整合验证](docs/validation/obscura-integration/REPORT.md)。

### 自动化测试与 CI 状态

根模块不递归包含两个独立 helper Go module，需分别运行测试与检查（含 `CONTROL_TEST_DATABASE_URL` 时执行真 PG 用例，真实 Chrome/隔离用例需对应 Linux 与权限环境）：

```sh
go test -race ./...
(cd cmd/fingerprint-worker && go test -race ./...)
(cd cmd/web-probe-worker && go test -race ./...)
npm test --prefix web
npm run build --prefix web
```

基准对照与本地回归入口见 [bench/run_benchmark.sh](bench/run_benchmark.sh) 与 [bench/diff_baseline.go](bench/diff_baseline.go)；失败的实验边界与止损记录统一保留在 [IMPOSSIBLE.md](IMPOSSIBLE.md)。**当前代码树没有 GitHub Actions workflow**，合并前依赖本地定版测试、基准回归与人工独立审查。

## 当前边界与后续方向

以下是基于 `cb183e0a` 实现与 10 节点实测确认的剩余边界与优化方向，**不超出实测证据外推**：

1. **超大 SPA 单页 Chunk 超时（1 例残留 `blank-spa-shell`）**：某大型 SPA 配置控制台页面共 12 个子资源中 11 个（含 >1.6 MB JS bundle）成功返回，仅第 4 个超大独立编辑器 chunk（`context canceled`）未完成导致页面脚本初始化中断，属于超大 SPA 资源与页面预算切分问题而非 `fetch_sequence_evicted`。后续需评估关键初始化 chunk 优先调度与更大单页预算分级。
2. **持续动态重绘与长连接页面（`screenshot-document-changed` 4 例 / `request-drain` 1 例）**：对于持续轮询/动态变更 DOM 或长耗时 API 请求未排空的 SPA 界面，同源路由重采后仍可能触发 `screenshot-document-changed` 或 `controlled request drain deadline exceeded`。后续可优化首屏稳定窗口与非阻塞后台 XHR 排空阈值。
3. **控制面低内存宿主机换页压力**：2C / ~3.5 GiB 控制面宿主在扫描收尾阶段曾出现短时高换页（可用内存降至 `680,532 KiB`，依赖 `vm.swappiness=10` + 4 GiB swap 及 `defaultDBMaxConns=10` 保持 `0 OOM / 0 死锁`），中途控制面短时超时亦引发 8 节点排水重建。生产控制面建议独立部署或至少 **4 GiB+ RAM**，扫描节点明确配置 `SCAN_ALI_MIN_MEMORY_GIB=4`（避开 2 GiB 节点 `69.38 MiB` 紧张余量）。
4. **工程化与隔离验证补齐**：补齐 **GitHub Actions CI**；完善 Obscura 对 CSS redirect 的完整性支持及专用宿主机实机 UID/防火墙/DNS/TLS 隔离验收；持续改进多节点并发启动时的同地域包分发带宽与可观测性。

## 文档索引与许可边界

| 文档 | 内容 |
|---|---|
| [部署与升级](docs/DEPLOYMENT.md) / [Web helpers](deploy/WEB_HELPERS.md) | 环境配置、包构建、能力协议、维护与备份 |
| [任务管理](docs/TASK_OPERATIONS.md) / [API](docs/API.md) | 复制、导出、终态清理与接口 |
| [前端重构记录](docs/frontend-overhaul-v2.md) / [工作台设计（早期参考）](docs/WORKBENCH.md) | React 19 + AntD 6 工作台演进及早期信息组织设计（当前已演进为信息收集+资产测绘 3+3 全站零抽屉深海蓝工作台） |
| [弹性速度档位](docs/opt-scale-60s.md) / [V2 架构基线（历史设计）](docs/SCAN_ARCHITECTURE_V2.md) | 速度预设与早期架构设计背景；默认值以当前源码及本 README 为准 |
| [HTTP 选项与截图](docs/HTTP_BROWSER.md) / [浏览器验证](docs/HTTP_BROWSER_VALIDATION.md) | 四种选项、WebP 截图持久化、鉴权与有限验证 |
| [HTTP 执行方案](docs/HTTP_FINGERPRINT_FULL_IMPLEMENTATION.md) / [规则包](docs/FINGERPRINT_BUNDLES.md) | 快照、进度、主动/被动语义与来源；旧文档中的默认数值须结合本 README 基线与当前源码阅读 |
| [Nuclei 目录策略](docs/NUCLEI_POC_CATALOG.md) / [规则管理](docs/RULE_LIBRARY.md) | 用途分类、执行子集、产品匹配与风险 |
| [P1 调度](docs/P1_SCHEDULING.md) / [P2 执行资源](docs/P2_EXECUTION.md) / [早期 1000 IP 验收](docs/SCAN_SPEED_VALIDATION.md) | 调度、资源与早期测速背景，具体默认值与最新基线以当前代码为准 |
| [Obscura](deploy/obscura/README.md) / [整合验证](docs/validation/obscura-integration/REPORT.md) | 显式配置、兼容范围与隔离验收边界 |
| [失败边界登记本](IMPOSSIBLE.md) / [基准套件](bench/README.md) | 已否决方案（KILL）实测记录与本地性能基准验证方法 |

TCP 全端口执行器当前只支持 IPv4；受限指纹、无响应、超时和未执行分别保留覆盖状态。网页内容受同源、时间、请求与图片预算限制，不能保证任意页面完整渲染。当前不提供百万 IP 持续负载容量保证。

外部工具与规则数据保留各自上游条款；Masscan 分发需同时提供对应源码与 AGPL 材料，HTTP/Fingers 来源数据不因 matcher 的许可证而自动获得统一许可。对外分发预构建 helper/规则包前核对各来源条款，参见[第三方声明](internal/rulelib/THIRD_PARTY_NOTICES.md)与 [Masscan 源码说明](deploy/masscan/SOURCE.md)。
