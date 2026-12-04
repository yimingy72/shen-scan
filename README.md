# SHEN Scan

基于 **Go + PostgreSQL + React** 的分布式资产扫描与测绘平台，覆盖 TCP 全端口发现、服务识别、HTTP 主动/被动指纹、JS/DOM、网页截图和可选的 Nuclei 漏洞验证。支持手动 Worker 与阿里云抢占式（Spot）弹性节点池。

本文对应代码基线 **`9bd3d193`（PR #23 + PR #24）**，实测更新于 **2026-12-04**。仅用于自有或明确授权的目标。下文使用“示例 /24 网段（256 IP）”和匿名节点编号，不披露实际环境地址或资源身份。

## 项目目标与核心能力

平台的设计主线是：**输入授权目标 → 分布式发现端口与服务 → 统一识别 HTTP 资产 → 按需补全页面证据 → 独立选择漏洞验证 → 持久化并展示覆盖结果**。Web UI、Control、Agent、隔离 helper 与云池都服务于这个闭环。

| 核心目标 | 能力与边界 |
|---|---|
| 分布式全端口与服务发现 | IPv4 TCP **1–65535**，Masscan 发现开放端口，Nmap 对已发现端口做轻量服务识别；本次 /24 实测端口发现阶段为 **7.1 分钟**，不等于整轮扫描时间 |
| 统一 HTTP 指纹 | httpx Runner 基础采集、WappalyzerGo 响应识别、Fingers/FPHub/EHole/Goby 主被动 matcher；随 helper 提供内建规则资源，统一目录去重、按任务冻结；本次验证快照为 **7,732 条 HTTP 规则** |
| 页面渲染与证据 | 可独立选择 JS/DOM 与首页截图；默认 **Headless Chrome**，显式配置可选择轻量独立渲染器 **Obscura**，无自动隐式回退；生产启用 Obscura 前仍需隔离验收 |
| 独立漏洞验证 | PoC 默认关闭，显式启用后按产品、用途与执行能力选择 Nuclei 模板；HTTP 产品识别与漏洞 PoC 严格分离 |
| 低成本弹性算力 | 阿里云 Spot 按需扩缩容，平台加密保存 AK/STS，自动准备 VPC、vSwitch 与 SecurityGroup；无需手工设置云环境变量即可开始配置 |
| 围绕扫描闭环的 Web UI | 创建/复制任务、分阶段进度、调度与配额状态、资产/端口/HTTP/截图/漏洞视图、筛选分页、终态补读刷新、导出、节点维护及云账号/网络配置 |

“7,732”是这次验证部署冻结的 HTTP 规则数，**不是所有新安装的固定条数，也不是独立产品数或请求数**。Fingers 原始来源记录、统一目录条目、启用执行规则和漏洞模板各有不同口径；更新、导入及管理员启停会改变后续任务的快照。已有任务不随规则更新而变化。

![任务与端口结果工作台](docs/images/workbench.png)

## 系统架构与模块职责

```mermaid
flowchart TB
    UI[Web UI：任务、结果、指纹库、Workers] -->|鉴权 REST API| C
    subgraph ControlPlane[控制面]
        C[Control：持久化、调度、全局准入、http_permit]
        PG[(PostgreSQL：任务、租约、配额、规则快照、结果、截图)]
        CC[云控制器：账号、网络、Spot 生命周期]
        C <--> PG
        C <--> CC
    end
    CC -->|幂等云操作| ALI[阿里云 Spot 节点池]
    ALI --> A
    C <-->|注册、心跳、认领、续约、上传| A[scan-agent：本地准入与进程管理]
    A --> M[masscan：端口发现]
    A --> N[nmap：服务识别]
    A --> W[web-probe-worker：httpx Runner、Wapp、浏览器 IPC]
    A --> F[fingerprint-worker：主被动指纹]
    A -->|可选独立 PoC| P[nuclei]
    W -->|显式选择| B[Headless Chrome / Obscura]
    W -.->|每次请求经 Agent 回调| HP[共享 http_permit]
    F -.-> HP
    B -.-> HP
    P -.-> HP
    HP -.-> C
```

图中的扫描工具、两个 helper 与浏览器都是 Agent 管理的子进程边界；手动 Worker 使用相同执行链路。HTTP 主路径调用 SDK helper，发布包保留的 `httpx` CLI 不构成第二条主动识别链路。

| 组件 / 源码入口 | 职责 |
|---|---|
| [Control](cmd/server/main.go)、[internal/control](internal/control) | 提供 API 与前端静态文件；创建运行、冻结规则、拆任务、认领/续约、执行版本隔离、结果接纳、截图鉴权、目标配额与全局 HTTP 准入 |
| [数据库初始化](internal/control/server.go) | Control 启动自动执行 schema/增量迁移、规则初始化和历史数据补齐；PostgreSQL 是权威存储，无需 Redis 或独立消息队列 |
| [scan-agent](cmd/agent/main.go)、[internal/agent](internal/agent) | 心跳和任务续约、本地 CPU/内存/连接准入、工具与 helper 生命周期、取消进程组、证据回传、Spot 排空与停止确认 |
| [fingerprint-worker](cmd/fingerprint-worker) | 独立 Go module；装载冻结资源，执行统一主动/被动 matcher、图标匹配与受支持的指纹模板，隔离规则编译及执行内存 |
| [web-probe-worker](cmd/web-probe-worker) | 独立 Go module；httpx v1.12.0 Runner、WappalyzerGo v0.2.96、受控 HTTP 采集与浏览器通道；有界 JSONL/证据协议 |
| [masscan](deploy/masscan/README.md) / [nmap](deploy/nmap/README.md) / [nuclei](deploy/nuclei/README.md) | 分别负责端口发现、服务识别、可选漏洞验证；通过独立工具进程执行 |
| [Chrome](deploy/browser/README.md) / [Obscura](deploy/obscura/README.md) | 渲染页面、采集 JS/DOM 或截图；独立 runtime、身份与网络预检；不会将目标页面代码放入 Control 执行 |
| [internal/cloud](internal/cloud) | 凭据验证与加密、网络初始化、包检测、实例创建/释放、抢占通知、注册超时和未知停止配额恢复 |
| [web](web) | React + Ant Design 工作台，通过 Control API 展示生命周期与覆盖证据，不直接调用云凭据或扫描工具 |

## 核心功能如何落地：实现方式与工程手段

### 调度可靠性与可复现执行

Control 使用 **PostgreSQL 事务、行锁与 `pg_advisory_xact_lock`** 串行化冲突操作，领取与提交绑定 `task_id / attempt_no / worker_id / session_id`。任务 `lease_until` 默认 **120 秒**，发包/执行额度的 `rate_until` 默认 **60 秒**；Agent 心跳报告存活与能力，任务通过独立 renew 接口续约。过期执行不能把迟到结果写入新 attempt。实现见 [任务协议](internal/control/agent.go)与[租期常量](internal/control/server.go)。

[目标配额](internal/control/quota.go)以 `target_quotas` 管理 `reserved / active / suspect / revoking / released`。活动额度过期只转为 `suspect`，**不能仅因超时就释放并重放扫描**；必须获得相应执行已停止的证据。未激活的启动预留可按期限释放。云侧通过两次直接按实例查询的缺失确认，再调用 `ConfirmWorkerStopped` 释放精确 session 的额度，避免心跳丢失时旧执行仍在发包却又启动新执行。

节点池通过 `expected_generation / generation` 做 CAS 乐观锁，过期页面操作返回冲突，防止覆盖另一名操作者的最新池配置。扫描批次和服务压力策略详见下节，状态通过 `/api/scheduler/status` 暴露，而不是由前端猜测进度。

### 共享速率、目标准入与防降级

[`http_permit`](internal/control/http_budget.go)同时检查任务租约、配额、session、连接 IP、Host 和端口，持久化单调请求序号与 `grant_count` 回执。Agent 通过带短期身份的本地回调让采集、主动规则、图标、浏览器与受支持 PoC 请求共同受控；helper 不获得控制面凭据。许可以实际连接 IP 协作计费，增加 Worker 不会增加同 IP 的速率。

[`open_flood`](internal/control/target_policy.go)保留全部端口证据，仅收紧下游指纹派生范围。[目标地址守卫](internal/control/admin.go)在创建运行与 HTTP permit 拨号前检查地址，结合 [Agent 目标策略](internal/agent/target.go)明确阻断文档网段前缀及回环、私网、链路本地、组播、未指定和云 metadata 地址；域名延迟解析，最终连接 IP 仍受许可校验。普通部署默认不允许私网/回环，受控内网可显式开启私有目标，但不能豁免 metadata 与文档网段限制；这些检查不覆盖全部通用保留地址。

[完整 HTTP 采集](cmd/web-probe-worker/full.go)使用单调 `httpsLocked` 状态：显式 HTTPS 或真实跳转进入 HTTPS 后，禁止自动降级到 HTTP。合法 HTTPS 升级后的主动识别保留 HTTPS，隐式入口不凭空更换原分配端口。固定 IP、Host/SNI、预算与来源证据也由 Control 接纳链复核，安全失败保留为不完整结果。

### 低内存节点的进程隔离与背压

Agent 的心跳进程不加载大型扫描 SDK。两个独立 helper 使用懒启动、持久 IPC 与有界进程池；取消或协议身份错误时终止并回收相应进程组，避免坏进程污染后续任务。

- **PR #24：消除运行时双重编译。** [runtime bundle 装载](cmd/fingerprint-worker/bundle.go)校验 canonical schema、大小与各层摘要后构建引擎一次；准备包及 `--check-bundle` 仍保留完整语义重建。临时目录元数据在引擎装载前投影，减少启动期重叠内存。
- **PR #24：主动根路径批量化。** [主动执行器](cmd/fingerprint-worker/active.go)按实际展开 URL 对可共享的无状态根请求分组，一次受许可 GET 或匹配的完整既有响应可供多个 matcher 使用；独立主动单元有界并发与请求去重，状态链仍顺序执行。请求身份、Cookie、缓存策略和证据完整性决定能否复用，不按 URL 无条件混用响应。受支持指纹模板按 ID + SHA-256 缓存编译，最多 **128 条 / 16 MiB 源文大小**。
- **PR #23 及此前准入修复：回收空闲而保护活动执行。** [helper 生命周期](internal/agent/helper_lifecycle.go)在内存不足时优先回收空闲浏览器，必要时回收无活动 HTTP 所占用的闲置 Web/FP 进程；不抢走正在运行的 IPC 或活动任务拥有的进程。回收后等待真正的新内存采样，再决定准入。
- **冷启动围栏与本地背压。** 新任务已预留所需 helper 后，必须等待首个有效 IPC 及之后开始的内存采样，才继续放行。一般工作可用内存低于 **256 MiB** 或 CPU 达 **90%** 时暂停新增准入；浏览器还要求 **768 MiB** 可用内存、CPU 低于 **75%**、独立执行槽和连接余量。

当前默认 Go 软内存限制为 Agent **128 MiB**、FP **256 MiB**、Web helper **192 MiB**（未设置 `GOMEMLIMIT` 时），**不等于进程 RSS 硬上限，也不是防 OOM 保证**。浏览器默认空闲 **15 秒**释放；Web helper 自身支持 `BROWSER_IDLE_SECONDS`（**5–300 秒**），但当前 Agent 的隔离子进程环境不转发此变量，不能只在 Agent 服务设置它就声称生效。详见 [实现与有限本机性能验证](cmd/fingerprint-worker/PERFORMANCE.md)。

### 渲染截图、父子绑定与引擎隔离

[浏览器派生逻辑](internal/control/web_browser.go)只从真实接纳的 HTTP 父观察创建 `type=http, phase=browser` 子任务，绑定父 task、attempt、completion 与 observation；补全结果不能挂到已失效父执行上。JS/DOM 与截图同时开启时复用一次页面加载，各自记录覆盖状态。Chrome 安装脚本检查最低版本、保留沙箱并尝试安装中文字体；缺字体或浏览器不可用要在能力与诊断中体现。

默认 Chrome 通过专用非 root 身份及受控网络运行。`WEB_SCREENSHOT_ENGINE=obscura` 仅在 Agent 上显式选择；未知值明确失败，没有静默回退或第二次隐藏导航。固定 Obscura **v0.2.8-shen.2** 使用独立安装、启动 wrapper 和能力预检；CSS 与模块请求接入受控采集通道，CSS redirect 仍有完整性边界。它的生产专用 UID、防火墙、无代理 socket、DNS/TLS 验收不能以普通单元测试代替。

### 指纹与漏洞 PoC 治理

[不可变指纹包](internal/control/fingerprint_bundles.go)以内容摘要保存，运行创建事务冻结包摘要、manifest、规则与选项；跨节点只执行同一快照。统一目录保留来源原文、原始 pointer、重复关系及执行能力，不以同名产品覆盖不同语义。HTTP 主动识别统一进入 `fingerprint-worker`，不会同时再运行一条外部主动指纹 CLI 链路。

指纹规则、漏洞执行规则与上游原始 catalog 分别管理。Nuclei 的 `fingerprint / vulnerability / mixed / unknown` 用途与风险由共享分析器从原始元数据/内容提取；纯指纹模板可走 HTTP 指纹执行范围，**不作为漏洞命中**。漏洞 PoC 默认关闭；自动策略只选择可执行且无风险的 `vulnerability` 模板与已确认产品，候选产品或未知资产不触发全库遍历。显式选择仍不能绕过执行能力检查，逐模板回执支持受控合批和审计。详见 [用途与策略](docs/NUCLEI_POC_CATALOG.md)、[指纹包](docs/FINGERPRINT_BUNDLES.md)。

当前漏洞执行兼容旧规则及 **`http-basic-v1`**：GET/HEAD、最多 3 个静态同源请求、word/regex/status matcher。DSL、extractor、动态变量、raw、payload、fuzz、race、flow、重定向、code、headless、OAST 与其它协议不在该执行子集内。全量同步上游模板不代表全部可执行。每 Worker 默认一个 PoC 任务，仍共享 HTTP 许可，Nuclei 自身另有限制，见 [兼容范围](docs/NUCLEI_MIGRATION_PLAN.md)。

### 零云环境变量与 Spot 生命周期

[运行参数解析](internal/cloud/config.go)及[自动默认值](internal/cloud/defaults.go)从管理员 HTTPS 请求推导主控公网入口，自动扫描下载目录并流式计算/缓存 Agent 包 SHA-256。平台验证 AK/STS 后用 **AES-GCM** 加密保存到数据库，独立 `0600` 密钥文件默认位于 `data/cloud-credentials.key`；界面不返回原始秘密。

[网络与规格准备](internal/cloud/setup.go)自动创建/复用属于本池的 VPC、vSwitch、SecurityGroup，并可选择官方 Ubuntu 22.04 x86_64 cloud-init 镜像。**当前自动规格筛选实际要求恰好 2 核**、达到配置的最小内存、x86_64、非突发型并支持 Spot；不是任意“2 核以上”都自动入选。镜像、规格、带宽、注册超时等可在 UI 覆盖。

[云操作](internal/cloud/aliyun.go)把 `ClientToken` 幂等身份和进展写入 `cloud_operations`，保留未知创建/删除的容量占位，释放前直接复核池标签，避免误删无关实例。缩容规划扣除已经退出的供给，不把一次缩容再次放大。

停池会立即停止新认领，Agent 通过 `drainPoolPaused` 暂停；收到无永久排空截止的 `continue` 时可恢复。**这只是 Agent 的可逆暂停，不承诺停池保留 ECS**：阿里云控制器仍会排空并释放实例；Spot 回收或永久 drain 不可逆恢复为普通暂停。删除 API 成功和列表暂时缺失都不等于已停发，必须两次直接 `DescribeInstances` 缺失确认，才标记 `release_confirmed` 并恢复对应未知额度。见 [Agent 状态处理](internal/agent/agent.go)与[云侧配额恢复](internal/cloud/quota.go)。

### Web UI 与 Control 的衔接

[ApiClient](web/src/api.ts)通过 Bearer 鉴权访问 REST API，管理员、Join 引导与注册后的 Worker 会话使用不同认证边界。[结果页](web/src/Results.tsx)的 `useResultLoad` 在运行从活跃转为终态后补读结果，利用序号/abort 隔离旧请求，避免浏览器子观察与截图晚到后页面仍停留在旧缓存；终态不持续无期限轮询。

[截图组件](web/src/HTTPScreenshot.tsx)按需鉴权获取 Blob，缩略图进入可见区域后加载；[Workers 页面](web/src/Workers.tsx)把维护开关、实时资源/配额状态、池代际更新、账号验证与网络准备接到 Control。前端展示 `complete / partial / incomplete`，不把任务 `completed` 翻译成所有证据完整。任务复制使用当前规则创建新运行，PoC 仍默认关闭；CSV/JSON 导出覆盖整任务，终态删除会拒绝仍有活跃执行或未确认停止的任务。

## 扫描流程、工具链与核心调度策略

### 从输入到结果

```text
IPv4 / CIDR 的端口模式
  port：Masscan TCP 1–65535，流式保存阳性端口与独立覆盖清单
    → service：Nmap 轻量识别，按目标与端口批次执行
      → http：Web / TLS / 未知候选进入基础采集与主被动指纹
        → browser：可选 JS/DOM、截图子任务，补全已接纳父观察
          → nuclei：仅在任务启用且满足产品/策略/执行能力时派生 PoC

域名 / 完整 URL / HTTP-only 输入 → 直接进入 HTTP 流程
```

这是**重叠流水线**，不是全网段每阶段完成后才开始下一阶段。开放端口的已接纳阳性批次可提前触发服务工作；确认的非 Web 协议会过滤下游 HTTP，但未知、TLS 和可能的 Web 服务仍保留候选。普通 HTTP 结果先展示，浏览器结果随后补全，PoC 可由已确认产品触发，不要求所有浏览器工作结束。

输入支持逐行录入及 TXT/CSV 导入。域名不自动把解析 IP 加入 TCP 全端口扫描；HTTP-only 的裸 IP/域名探测 HTTP 与 HTTPS，完整 URL 保留指定端口和路径。单 IP 扫描在校准、额度和收益条件满足时可跨 Worker 拆端口范围；/24 则先展开 **256 IP** 再按批次/范围拆任务。服务按已选端口继续拆批，HTTP 还可能分段续跑，浏览器是有父执行绑定的独立子任务，所以 **IP 数、任务数、HTTP 记录数与截图行数不能互相替代**。

端口完整覆盖按每目标 TCP 范围清单封账，已发现端口证据不会因下游预算而丢弃；HTTP 覆盖还取决于入口是否响应、指纹执行进度、请求/时间预算和浏览器子阶段。单目标成功不代表 /24 全量完成；全端口 complete 也不代表该目标全部 Web 证据 complete。

### HTTP 选项

| 选项 | 新建任务默认 | 实际行为 |
|---|---|---|
| 被动指纹 | 开启 | 复用响应头、HTML、标题、关联图标等证据做匹配；基础采集仍有网络请求 |
| 主动指纹 | 开启 | 原生规则/模板按受控链路请求对应路径；无需先被动命中，已知产品仅提高优先级 |
| JS/DOM | 关闭 | 采集 Wapp 运行时属性与 DOM 条件；单独开启使用 Chrome，与截图同时开启复用所选渲染器 |
| 首页截图 | 关闭 | 保存 1280×720 PNG，按图片预算保留有效证据，不完整时显式标记 partial |
| PoC | 关闭 | 独立于上述四项，必须显式启用且满足策略 |

四个 HTTP 选项全部关闭仍执行 httpx 基础采集；只开截图也需要运行页面 JS 完成渲染，但不执行 JS/DOM 指纹匹配。

### 调度参数与限制

| 机制 | `9bd3d193` 默认值 / 规则 |
|---|---|
| 端口预算 | 源码默认 **10,000 PPS**；`SCAN_TARGET_DISCOVERY_PPS` 未单独覆盖时，同目标共享 PPS 跟随配置的扫描速率（默认亦为 **10,000**）；增加节点不自动提高同目标额度；`.env.example` 示例将两者覆盖为 **5,000 / 5,000** |
| 自适应端口批次 `port_batch` | `SCAN_PORT_SHARD_MAX` 未配置时上限 **12 IP**，可选 **1–16**；默认经安全公式 `min(12, floor((180 - 5 - 30) × 10000 / (2 × 65535)))` 裁剪后有效批宽为 **11 IP**，再按有效成本样本自适应调整；`.env.example` 示例上限为 **4 IP**；接收尾等待默认 **5s**，目标批次 **135s**、硬边界 **180s** |
| 自适应服务批次 `service_batch` | 按目标冷启 **4 端口**，最多 **16 端口**，目标 **30s**；至少有充分完整样本才增长，异常/慢样本收紧；Nmap 任务共享 **60s** host timeout，不能按每端口重新获得 60s |
| 历史服务大批次 | 只拆从未领取、无执行/接纳证据的旧任务，不改正在租赁或已尝试任务的范围 |
| 服务优先 `service_pressure` | 对最旧服务队列做最多 **1,024** 候选的有界观察；等待 ≥ **30s** 且（端点 ≥ **8** 或估算工作 ≥ **90s**）时优先服务；保持偏好的回落条件为等待 ≥ **10s** 且（端点 ≥ **4** 或估算工作 ≥ **45s**）；缓存 **5s**，Agent 偏好有效期 **20s** |
| 每 Agent 执行容量 | 总任务默认 **17**，端点并发默认 **16**；port **1**、service 默认 **3**（上限 **6**）、HTTP helper 默认 **2**（上限 **4**）、browser **1**、PoC **1**；仍受本地资源与目标配额限制 |
| 同目标并行额度 | `service_jobs` **4**，`web_jobs` 默认 **4**（`SCAN_TARGET_WEB_JOBS` 可选 **1–16**）；并行任务额度不等于请求速率 |
| HTTP 全局许可 | `cluster_rps=250`、`per_connect_ip_rps=10`、`admission_burst=1`，单个请求许可有效期 **500ms** |
| HTTP 批量许可 | 回执 `grant_count`，Control 接受最多 **10** 个预约槽；当前 Agent 的完整 HTTP 分段在能力确认等条件满足后可申请 **8** 个，按 **100ms** 间隔使用；回执终点为最后槽起点 + 500ms，并受任务/速率租期及入口 deadline 截断；不用或过期仍计费 |
| 完整 HTTP 预算 | 每段最多 **1,024** 请求许可，主动段约 **45s**；入口累计最多 **16,384**、**32 段**、绝对 **20 分钟**，触顶记 partial |
| 浏览器预算 | 累计最多 **96** 请求，入口累计 deadline **60s**；单次页面预算 JS/DOM **10s**、含截图 **20s**；资源并发最多 **8**，空闲默认 **15s**回收 |
| 高开放率 `open_flood` | 开放端口 **>1,024** 触发且本轮粘性保留；普通目标指纹预算 **1,024**，洪泛目标默认 **64**（可配 **1–1,024**）；优先常见 Web/服务端口及分散抽样，原始端口不截断 |

`service_pressure` 是有界积压样本，**不是总队列长度或 ETA**。HTTP 许可是协作式请求准入，500ms 许可窗口可能使实际请求开始靠近，不能宣传成网络到达的精确滑动窗口 RPS。PPS 也只是发包预算，不等于有效 SYN 吞吐或远端完整接收量。

策略实现见 [自适应批次](internal/control/adaptive.go)、[服务压力](internal/control/service_pressure.go)、[目标策略](internal/control/target_policy.go)、[HTTP 许可](internal/control/http_budget.go)、[Agent 许可消费](internal/agent/http_budget.go)。

## 构建、部署与快速上手

### 环境与真实构建入口

| 构建对象 | 模块要求 | 产物 |
|---|---|---|
| Control / Agent | 根 [go.mod](go.mod)：**Go 1.25.0+** | `scan-server`、`scan-agent` |
| fingerprint-worker | 独立 [go.mod](cmd/fingerprint-worker/go.mod)：**Go 1.25.0+** | `fingerprint-worker` |
| web-probe-worker | 独立 [go.mod](cmd/web-probe-worker/go.mod)：**Go 1.26.0+** | `web-probe-worker` |
| Web UI | Node.js **22.12+**、npm；锁文件也接受 Node 20.19 系列 | `web/dist` |
| 完整扫描包 | Linux **amd64**；Masscan 构建需 C 工具链与 libpcap，系统需完整 Nmap/data | Agent 压缩包与对应源码/许可证 |

用单套 Go 构建全部组件时选 **1.26+**，或允许 Go 自动获取所需 toolchain；不能把根模块的 1.25 要求套到 Web helper。最新发布记录实际以 Go **1.25.3** 构建 Control/Agent/FP，以 **1.26.0** 构建 Web helper。

仓库没有根 Makefile，也没有根 `scripts/` 构建目录；实际脚本在 [deploy](deploy)，前端辅助脚本在 `web/scripts`。以下命令供部署者按环境执行，不需要先进行全仓编译。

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

`scan.example.com` 仅为控制面域名占位，部署时替换为自己的入口。脚本默认 HTTPS **`:8443`**，自动生成/保留 CA 与服务端证书、两个不同随机令牌和核心 `runtime.env`，安装 `scan-platform` systemd 服务；未传数据库连接串时尝试通过 [Compose](deploy/compose.yaml)启动 PostgreSQL 16。数据库默认仅绑定回环 **15439**，UI/API 同由 Control 托管。健康接口为 **`/api/health`**。

**“零环境变量”指无需手工注入云环境变量**；不是 Control 可以在没有数据库、认证与 TLS 配置时裸启动。脚本仍生成并加载必需核心配置。首次只有 Control/UI 时会提示 Agent 包/helper 尚未安装，先不要启动云池。管理员从安装目录受保护的 `runtime.env` 读取登录配置，通过 HTTPS 登录平台。

部署脚本默认会启动服务；已有环境可用 `--no-start` 先布置文件，用 `--database-url` 指向外部 PostgreSQL，或传 `--tls-cert / --tls-key / --ca-file` 使用自己的证书。部署参数、备份和原地升级语义见 [部署说明](docs/DEPLOYMENT.md)及[脚本](deploy/deploy-platform.sh)。

### 构建并发布 Worker 包

先按 [Masscan 固定构建说明](deploy/masscan/README.md)安装构建依赖，并将前一步部署生成的**公开 CA**保存到构建用户可读的 `certs/public-ca.crt`，再执行：

```sh
deploy/masscan/build.sh
deploy/nuclei/download.sh
deploy/httpx/download.sh
CONTROL_CA_FILE=certs/public-ca.crt deploy/build-release.sh
sudo deploy/deploy-platform.sh --host scan.example.com
```

`build-release.sh` 要求可用的**公开 CA 证书**；有读取权限时也可省略 `CONTROL_CA_FILE`，由脚本探测前一步部署生成的 CA。不得放入 CA 私钥、服务端私钥、管理员令牌或云凭据。脚本验证工具哈希，构建 Control/Agent 与两个 helper；单独构建 helpers 可使用 `deploy/build-web-helpers.sh`，默认输出 `bin/web-helpers/`。

| 产物 | 用途 |
|---|---|
| `bin/release/scan-server` | 控制面二进制 |
| `bin/release/tools/fingerprint-worker` | 控制面规则包编译检查器 |
| `bin/release/scan-agent-linux-amd64.tar.gz` | Agent、Masscan、Nuclei、HTTPx、两个 helper、公开 CA、bootstrap、浏览器安装策略与第三方声明 |
| `bin/masscan/masscan-source-1.3.2-scan-platform.tar.gz` 及校验文件 | 对应 Masscan 源码、补丁和分发合规材料，需与扫描器一起发布 |
| `web/dist` | 单独通过 npm 构建的 UI，发布脚本不会替代前端构建 |

发布包**不包含 Chrome 二进制**。bootstrap 安装系统 Nmap 及数据，再为可选浏览器安装设置最多 **5 分钟**的进程组边界；失败/超时清除 readiness 并记录原因，普通 Agent 仍可注册。Chrome 安装支持 Ubuntu 22.04+ / Debian 12+ amd64 与 systemd，最低版本由 [runtime.json](deploy/browser/runtime.json)规定；已满足要求的版本不降级。包可携带校验过的 Obscura 产物，但不会自动启用。

再次部署后，脚本把 Agent 包与源码放入下载目录，并安装 Control checker。Control 自动识别 canonical 包名及 SHA-256，无需手工填写包哈希环境变量。公开 `/downloads/` 仅放可发布的包、公开 CA、源码和许可证。

### 平台配置阿里云与接入手动 Worker

1. 在 **Workers → 阿里云账号**验证并保存 AK/SK 或 STS 凭据；STS 需要在失效前续期，失败诊断保持脱敏。默认 `auto` 模式可热切换为 `aliyun`，无需重启 Control。
2. 在资源配置中核对地域/可用区、入口、CA 与包信息，建议把**最小内存设为 4 GiB**，选择 **2C/4GiB** 扫描节点。当前代码最低默认仍为 2 GiB，推荐值不等于已修改默认值。
3. 一键准备网络只创建/复用本池网络，不创建 Worker。再设置期望节点数并启动池，等待真实注册、工具能力与 `browser_ready`，然后创建授权扫描任务。
4. 停池通过平台执行，观察排空、云侧释放确认和配额状态；只停止 Control/Agent 进程不能证明 ECS 停止计费。

批量冷启下载共享包服务器的出口，调高单 Worker 带宽不能解决主控总带宽瓶颈。可使用同地域 HTTPS 包分发或预装工具镜像；保留 CA 与 SHA-256 验证。注册超时从**真实 ECS 创建时间**起算，Control 重启不会重置计时。

手动 Worker 同样需要 Linux amd64、完整 Nmap/data、Masscan 原始套接字权限，以及位于 PATH 或显式指定的 Agent/helper 工具。需要截图时执行 [浏览器安装](deploy/browser/README.md)与隔离预检。Worker 服务环境示意如下，秘密通过受保护配置注入，不在文档或命令历史中保存：

```dotenv
AGENT_CONTROL_URL=https://scan.example.com:8443
AGENT_INSTANCE_ID=manual-worker-01
AGENT_METADATA_URL=off
AGENT_CA_FILE=certs/control-ca.crt
```

另外设置与 Control 一致的 `SCAN_JOIN_TOKEN`；`AGENT_INSTANCE_ID` 要稳定且唯一，CA 相对路径以服务工作目录为基准。启动 Agent 后在平台启动手动池；如设 `SCAN_CLOUD_PROVIDER=manual`，它会锁定手动模式，必须移除锁定或改为 `auto` 才能在界面切到云池。首次需要 Wapp 被动/浏览器规则时，在 **指纹库 → 来源与更新**同步 Wapp；Fingers 可使用 helper 内建包，在线完整包更新还需 Control checker。

### 常用配置与默认值

下表区分**源码默认值**与示例覆盖值：未配置时扫描速率为 **10,000 PPS**，目标 PPS 跟随配置速率，片宽上限 **12 IP** 经默认安全公式裁剪为有效 **11 IP**；[.env.example](.env.example)则显式覆盖为 **5000 / 5000 / 4**，还设置了 `aliyun`、其它地域/带宽以及 **12m** 注册超时，不能当作当前 `auto / 30m` 等源码默认。若选择复制该文件做开发配置，需逐项核对覆盖值。普通本地开发可设 `manual`，自行配置数据库和两个随机令牌，以 `go run ./cmd/server` 启动，默认 HTTP **`:8080`**；`npm run dev --prefix web` 的 Vite 会代理 `/api`。

| 位置 | 配置 | 默认 / 语义 |
|---|---|---|
| Control | `DATABASE_URL`、`SCAN_ADMIN_TOKEN`、`SCAN_JOIN_TOKEN` | 必填；管理与 Join 使用不同秘密 |
| Control | `SCAN_LISTEN_ADDR`、`SCAN_STATIC_DIR` | `:8080`、`web/dist`；部署脚本监听 `:8443` |
| Control | `SCAN_TLS_CERT`、`SCAN_TLS_KEY`、`SCAN_CONTROL_CA_FILE` | TLS cert/key 成对提供；公开 CA 用于 Worker 信任，不能包含私钥 |
| Control | `SCAN_DOWNLOAD_DIR` | 未设置时若工作目录存在 `downloads/` 则启用；自动扫描包及计算摘要 |
| Control | `SCAN_CLOUD_PROVIDER` | 未设置或 `auto`：有已保存账号时启用云模式，否则 manual 兜底；显式 `manual/aliyun` 锁定模式 |
| Control | `SCAN_CREDENTIAL_KEY_FILE` | `data/cloud-credentials.key`，自动创建 `0600`，需与数据库一起备份 |
| Control | `SCAN_CONTROL_PUBLIC_URL`、`SCAN_AGENT_PACKAGE_URL`、`SCAN_AGENT_PACKAGE_SHA256` | 可选运行参数覆盖；通常从平台 HTTPS 入口与下载目录自动推导 |
| Control | `SCAN_ALI_REGION`、`SCAN_ALI_ZONE_ID` | 未覆盖时尝试 metadata，再回退 `cn-beijing / cn-beijing-h` |
| Control | `SCAN_ALI_MIN_MEMORY_GIB`、`SCAN_ALI_PUBLIC_BANDWIDTH_MBIT` | 源码默认 `2`、`10`；推荐扫描节点设 4 GiB，带宽单位 Mbps |
| Control | `SCAN_ALI_REGISTRATION_TIMEOUT` | 默认 `30m`，可选 `5m–60m`，兼容 UI 的 `registration_timeout` |
| Control | `SCAN_PORT_RATE_PPS`、`SCAN_TARGET_DISCOVERY_PPS`、`SCAN_PORT_SHARD_MAX` | 源码速率默认 `10000`，目标 PPS 未覆盖时跟随配置速率；片宽配置上限默认 `12`、经默认安全公式裁剪有效 `11`；`.env.example` 示例覆盖为 `5000 / 5000 / 4`；创建任务 payload 时保存 `rate_pps` 与目标范围；共享目标 PPS 上限（`SCAN_TARGET_DISCOVERY_PPS`）在任务认领准入时读取 Control 当前配置，调整后重启 Control 会影响既有任务的后续准入 |
| Control | `SCAN_OPEN_FLOOD_FINGERPRINT_LIMIT`、`SCAN_TARGET_WEB_JOBS` | 默认 `64 / 4`，分别是洪泛目标指纹端口预算与同目标 Web 任务额度 |
| Control / Agent | `SCAN_ALLOW_PRIVATE_TARGETS` | 默认 false；受控私网/回环验证需两端明确配置，文档网段前缀、链路本地、组播、未指定及云 metadata 地址限制仍有效，不代表过滤全部通用保留地址 |
| Agent | `AGENT_MAX_TASKS`、`AGENT_ENDPOINT_CONCURRENCY`、`AGENT_MAX_SERVICE_TASKS` | 默认 `17 / 16 / 3`，不能代替资源准入 |
| Agent | `HTTPX_MAX_PROCESSES`、`HTTPX_THREADS` | 默认 `2 / 8`，上限 `4 / 16` |
| Agent | `WEB_PROBE_BINARY`、`FINGERPRINT_WORKER_BINARY`、`NMAP_BINARY`、`NUCLEI_BINARY` | 默认查找对应的 `web-probe-worker / fingerprint-worker / nmap / nuclei` |
| Agent | `WEB_SCREENSHOT_ENGINE` | 默认 `chrome`；Obscura 显式 opt-in，Agent 将选择传给浏览器 helper |
| Web helper | `BROWSER_IDLE_SECONDS` | 默认 `15`，限 `5–300`；当前 Agent 不转发此环境变量，直接运行 helper 时才可通过其环境覆盖 |
| Control | `FINGERPRINT_CHECKER_BINARY` | 默认使用 Control 同级 `tools/fingerprint-worker`，供完整规则包更新校验 |

云资源运行参数覆盖一般遵循**环境变量 > 数据库配置 > 自动探测/默认值**；已保存的加密账号凭据优先于兼容环境凭据。Agent 变量应配置在 Worker 服务环境，不能假设 Control 的环境会自动转发到节点。

### API 与生产运维

| 接口 | 用途与权限 |
|---|---|
| `GET /api/health` | 数据库与服务健康 |
| `POST /api/runs`，`GET /api/runs/{id}` | 管理员创建/观察运行 |
| `GET /api/runs/{id}/results`、`/ports`、`/http`、`/findings`、`/export` | 管理员分页结果、漏洞与导出；后四项沿用同一运行路径前缀 |
| `GET /api/observations/{id}/screenshot` | 管理员鉴权图片，支持缩略图；不会把截图作为公开静态文件 |
| `GET /api/scheduler/status`、`GET /api/storage/status` | 管理员调度、共享许可、资源/存储状态 |
| `POST /api/workers/{id}/maintenance` | 管理员节点维护；恢复需当前 `expected_session_id` |
| `GET/PATCH /api/worker-pool` | 管理员观察/修改池，修改带 `expected_generation` |
| `GET/PUT/DELETE /api/cloud/aliyun`、`POST /api/cloud/aliyun/verify` | 管理员读取配置、保存/删除/验证账号 |
| `POST /api/worker-pool/setup-cloud` | 管理员准备网络 |
| `POST /api/workers/register`、`POST /api/workers/heartbeat` | Join 引导注册与 Worker 会话心跳 |
| `POST /api/tasks/claim`、`/api/tasks/{id}/renew`、`/http-permit`、`/batches`、`/complete`、`/release` | Worker 会话执行协议；后四项同样位于对应任务路径下 |

完整接口见 [API 文档](docs/API.md)，路由以 [server.go](internal/control/server.go)为准。当前是单管理员令牌，尚无多用户细粒度 RBAC。保护环境文件、加密密钥、TLS 私钥与数据库备份；公开 CA 与私钥必须区分。云权限按实际 ECS/系统事件读取/VPC 管理能力最小化授予，扫描器的原始套接字权限与浏览器非 root 沙箱分别配置。

升级采用 **维护 → 等待 `active_tasks=0` → 确认旧进程退出 → 替换并重启 → 校验新 session、能力与自然心跳 → 恢复调度**，先小批再推进。上传新包仅影响后续新节点，不自动滚动重启现有节点；不要用停池代替维护。数据库会在 Control 启动迁移，升级前备份数据库、配置及凭据加密密钥，保留旧包回退。当前没有自动数据过期清理或存储熔断，需观察数据库体量与磁盘容量。

## 脱敏实测数据与口径

下列数据从已验证发布 `REPORT.md`、`rescan-final-statistics.json`、`telemetry-summary.json`、`rescan-error-classification-sanitized.json` 及既有发布记录交叉核对，仅公开匿名工程汇总，私有原件不随公有 README 发布。**这是有限范围的工程实测，不是任意公网目标、长期负载、识别准确率或未来内存上界保证。** 历史取消运行、冷启动故障与自然终态分别保留，不混算提速倍率。

### /24 全 TCP 端到端演进

统一描述范围为**示例 /24 网段（256 IP）、TCP 1–65535**；版本、节点组成、参与者和终止条件不同，不是严格单变量 A/B 测试。

| 版本 / 条件 | 耗时与任务 | 实际结论 |
|---|---|---|
| `49d1d877`，10 云 + 主控 | **4,816s** 后完成 **3,000/3,071**，尾部高端口 service 卡滞后手动取消 | 未自然完成；不能把 4,816s 当作完整耗时 |
| `c0a2ee6`（PR #22），5 云冷启故障基线 | 2 GiB 节点 FP 双重编译与首任务/其它阶段叠加，最低可用约 **46 MiB**，FP RSS 约 **801 MiB**；memory full PSI avg10 **33.22**、I/O full **63.35**，心跳年龄达 **43.49s** | 内存/I/O 压力与心跳失联故障，未完成验收；原生日志存在缺项，不能直接称为已证实 OOM |
| **`9bd3d193`（PR #23 + #24）**，5 云：**3 × 2C/2GiB + 2 × 2C/4GiB**，主控 `maintenance` 不参扫 | **2,828.94s（47 分 09 秒）**，**2,894/2,894** 完成，失败 **0**、取消 **0**；**3,128** 配额全部 released | 自然终态 **`partial`**，不是全部采集 complete；主控 **190 个样本**的 `master_oom_kills = 0`，5 台云节点 **0 Agent 重启**，最大自然心跳年龄 **10.55s**；节点侧未单独采集全窗口内核 OOM 计数 |

最新一轮开启 `port + http`，被动/主动/JS-DOM/截图全部开启，**PoC 关闭**，冻结 **7,732** 条 HTTP 规则。任务与配额自然收敛，无人工停止、追加或重放扫描；本轮没有发生云生命周期操作。稳定性结论不应外推到本次未启用的漏洞负载。

### 分阶段耗时与覆盖

| 阶段 | 完成 / 总任务 | 首领取 → 末终态 | 覆盖与备注 |
|---|---:|---:|---|
| `port` | **24/24** | **428.2s（7.1 分）** | **256/256 IP** 全端口 complete，发现 **4,867** 个开放端口 |
| `browser` | **222/222** | **1,051.0s（17.5 分）** | **222** 条有效父子绑定，持久化截图 **149 行** |
| `service` | **742/742** | **2,201.3s（36.7 分）** | 所有任务 completed，其中采集 coverage 为 **741 complete / 1 partial** |
| `http` | **1,906/1,906** | **2,808.1s（46.8 分）** | 含 **2** 次执行前资源压力退回重领，最高 attempt=2；执行失败 **0** |

**阶段时间彼此重叠，并包含领取后的准入/排队等待，不能直接相加当作串行纯执行耗时。** 任务数受批次、分段、历史成本和实际配置影响，不能用这轮 24 个 port 任务反推默认片宽。`completed` 表示执行协议终结，`coverage` 描述采集完整性，两者独立。

### HTTP、Browser 与截图覆盖

| 口径 | 数量 / 分布 |
|---|---|
| HTTP 结果记录 | **386** 条，其中有响应 **232** 条；不等于 HTTP 任务数 |
| HTTP `outcome\|coverage` | `identified\|complete` **99**；`incomplete\|partial` **133**；`error\|incomplete` **154**；`unknown\|complete` **0** |
| 浏览器子任务 coverage | **complete 89 / partial 133**；共 222，均 completed 且父绑定有效 |
| 截图 API 状态（386 条 HTTP 记录） | **complete 107 / partial 115 / absent 154 / not_applicable 10** |
| 实际持久化截图 | **149 行**；API 状态、浏览器覆盖与数据库图片行数的对象/语义不同，不能据前两项相加推算图片行数 |

**浏览器任务终态 `completed` 不等于 `coverage=complete`，有效 PNG 也不等于页面资源和 JS/DOM 规则都完整。** 防降级、限额与超时等 guard 仍按 partial/incomplete 展示，不改写为成功。

### 观测错误与浏览器诊断

| 分类 | 数量 | 统计口径与含义 |
|---|---:|---|
| 有错误的观测记录总数 | **1,677** | 观测行级，不是失败任务总数 |
| `https to http downgrade blocked` | **1,600** | 观测行；严格防降级阻断，不能为了降噪而放开 |
| 本地准入 `503` | **8 + 1** | HTTP 观测 **8**；浏览器实际结果另有 **1** 项，表示本地背压，不直接归咎目标网站 |
| `icon exceeds profile` | **2** | 观测行；错误文本混入外部资源日志，根因仍需独立核读 |
| 其它观测错误 | **67** | TLS/握手 **46**、EOF **14**、连接关闭 **1**、超时 **5**、Nmap profile 排除 **1** |
| `ERR_BLOCKED_BY_CLIENT` | **64** | 浏览器实际结果诊断，需区分安全拦截与可优化的资源策略 |
| `context canceled` | **17** | 浏览器实际结果诊断，保留真实取消/预算语义 |
| 规则输出预算截断 | **1** | 浏览器结果，不能当作全规则执行完整 |

观测行分类与浏览器内嵌结果是**不同统计层级**，下半表诊断不能继续加到 1,677 上；同一端点可能出现在多个层级。另有 **2 条**任务错误/退回记录，对应执行前资源压力重领，最终失败/取消任务仍为 0。

### 5 台云节点资源与稳定性

资源/PSI/进程约 **5 秒**采样，PG 任务/心跳约 **15 秒**采样。编号仅在以下两表保持对应，**不代表云资源身份**。内存单位为 MiB；PSI 为该采样窗口的 `some/full avg10` 观察最大值。

| 匿名节点 | 实测总内存 | 最低可用 | 最大自然心跳年龄（秒） | memory PSI some/full | I/O PSI some/full | 原生累计 helper 回收 |
|---|---:|---:|---:|---:|---:|---:|
| 云节点 1（2C/2GiB） | **1,736.9** | **271.2** | **8.592** | **1.22 / 0.92** | **3.97 / 1.63** | **17** |
| 云节点 2（2C/2GiB） | **1,736.9** | **262.4** | **10.550** | **10.93 / 8.64** | **14.30 / 10.65** | **34** |
| 云节点 3（2C/2GiB） | **1,736.9** | **108.5** | **9.626** | **25.86 / 10.85** | **35.78 / 12.61** | **75** |
| 云节点 4（2C/4GiB） | **3,623.1** | **1,697.1** | **10.057** | **0.18 / 0.00** | **0.70 / 0.18** | **0** |
| 云节点 5（2C/4GiB） | **3,623.1** | **1,791.5** | **10.244** | **0.00 / 0.00** | **0.79 / 0.00** | **0** |

| 匿名节点 | Agent RSS | FP RSS | Web RSS | Chrome RSS | masscan RSS | nmap RSS | 最大样本间隔（秒） | Agent 重启 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 云节点 1（2C/2GiB） | **113.6** | **593.6** | **404.8** | **823.6** | **101.7** | **163.9** | **5.059** | **0** |
| 云节点 2（2C/2GiB） | **121.1** | **556.3** | **391.9** | **962.6** | **101.7** | **164.6** | **6.125** | **0** |
| 云节点 3（2C/2GiB） | **108.0** | **571.4** | **392.0** | **1,026.5** | **101.8** | **165.4** | **9.007** | **0** |
| 云节点 4（2C/4GiB） | **123.3** | **572.3** | **516.5** | **1,052.1** | **101.7** | **164.7** | **5.017** | **0** |
| 云节点 5（2C/4GiB） | **127.9** | **468.4** | **516.5** | **989.2** | **101.7** | **165.2** | **5.015** | **0** |

RSS 是同类匹配进程的 VmRSS 采样和的**独立峰值**，Chrome 包括多进程，共享页可能重复计数；**不同列峰值发生时刻不同，不可相加推算同时刻总占用**。心跳列是 PG 轮询观察的 heartbeat age，不是精确相邻心跳发送间隔。helper 回收是同一 Agent session 原生累计值，随自然心跳缓存，不是单纯用 5 秒样本数计算的本轮事件数。

有限采样可能漏掉更短峰值；主控采样窗口的 `master_oom_kills = 0`（**190 个样本**），5 台云节点的 `known_nrestarts` 均为 **`[0]`**（Agent 重启计数为 0），但**节点侧未单独采集全窗口内核 OOM 计数**，不能据 Agent 零重启推断所有 helper / Chrome 子进程全程零 OOM，也**不能保证未来 RSS 硬界**。2 GiB 节点仍存在明显内存与 I/O 压力，4 GiB 节点更有余量。

### Chrome 与 Obscura：有限本机对比

| 受控本机样本 | Chrome | Obscura v0.2.8-shen.2 |
|---|---:|---:|
| 普通 / ES module 页面完整 | **12/12** | **12/12** |
| 加入 CSS redirect 场景后的完整数 | **15/15** | **12/15** |
| 成功 warm reuse 单页耗时 | **755.7–927.3ms** | **494.8–520.3ms** |

该比较来自已验证的本机受控样本，**不代表任意公网网页、生产并发吞吐或本轮 /24 的引擎 A/B 测试**。CSS redirect 在 Obscura 仍为 partial；生产启用前仍需完成专用 UID、IPv4/IPv6 网络隔离、无代理 socket、DNS/TLS、wrapper 和安装重启实机验收。安装与仓库内验证见 [Obscura 说明](deploy/obscura/README.md)和[整合验证](docs/validation/obscura-integration/REPORT.md)。

### 自动化测试与 CI 状态

本地测试覆盖调度/配额/租约合同、PG 迁移与结果接纳、HTTP 许可、指纹包与 matcher 语义、helper 并发及回收、浏览器安全/截图、云 API 模拟与 bootstrap、前端 API 和状态刷新等。根模块不递归包含两个独立 helper module，需要分别检查：

```sh
go test ./...
(cd cmd/fingerprint-worker && go test ./...)
(cd cmd/web-probe-worker && go test ./...)
npm test --prefix web
npm run build --prefix web
```

PG 集成用例需要 `CONTROL_TEST_DATABASE_URL`，未提供时相关用例会跳过；真实 Chrome/隔离用例需要对应 Linux、launcher 与权限环境。既有发布验证记录保留了环境缺失、基线失败与定向复审结果，**不能据部分通过宣称整仓全绿**；本轮 /24 发布验收也没有重新执行全部历史套件。

**当前代码树没有 GitHub Actions workflow，已有发布核对也确认没有线上实际 CI 检查。** 合并前依赖固定候选的本地定版测试与人工独立审查，空 check suite 或没有检查记录都不代表“CI 已通过”。

## 性能瓶颈与优化路线（P0 / P1 / P2）

以下是基于当前实现和脱敏实测提出的后续方向，**不是已实现功能或承诺的提速结果**。

### P0：非洪泛高端口目标拉长 service / HTTP 尾部

| 匿名目标 | 开放端口 | `open_flood` | 本轮进入下游指纹的端口 / 预算 |
|---|---:|---|---:|
| 目标 A | **868** | false | **868 / 1,024** |
| 目标 B | **225** | false | **225 / 1,024** |
| 目标 C | **162** | false | **162 / 1,024** |
| 目标 D | **2,744** | true | **64 / 64** |

目标 A/B/C 未超过洪泛阈值，所选端口全量进入服务识别与后续候选探测；目标 D 反而受 64 端口保护。少数密集但非洪泛单机叠加服务多批次探测、Nmap 批内探测波次/等待和同 IP **10 RPS** 共享 HTTP 准入，构成长尾；service 首领取到末终态 **36.7 分钟**、HTTP **46.8 分钟**，整轮约 47 分钟。这个判断结合了端口分布与机制，尚不是逐请求耗时归因，不能声称 47 分钟全部由限速造成。

后续优先做三件事：

1. **端口分级与优先级收敛**：在现有洪泛/提前派生优先端口基础上，把非洪泛密集目标的常见 Web/服务端口与长尾端口分层，先提供高价值资产结果，保留完整端口证据和明确的剩余覆盖。
2. **加强 service 结果预筛**：已有实现会过滤确认的非 Web 协议；继续改善可验证的协议证据与候选判断，减少非 HTTP 端口上的无效 HTTP/TLS 建连，同时避免把未知服务直接丢弃。
3. **高端口单目标细粒度调度**：在现有 4→16 自适应批次基础上，协同服务批次、目标任务额度与 HTTP 速率，减少单批慢端口占槽和排队；不能只增加 Worker 或提高并发绕过同目标额度。

验收应对比整轮自然终态、service/HTTP 尾部、有效覆盖和每目标许可等待；不能只展示提前出现的首批结果或小样本倍率。

### P1：1,600 条防降级阻断的无效探测与噪声

**严格保留 HTTPS → HTTP 禁止自动降级的安全红线。** 优化方向是利用已有服务证据与前置 TLS/HTTP 判断调整探测顺序，识别已经锁定的协议，避免跨协议重复无效重试；把安全策略阻断与真实网络错误清楚分开呈现。效果应以重复建连、阻断记录与覆盖是否变化验证，不通过允许降级来“提高成功率”。

### P1：HTTP / Browser 采集完整率

本轮 HTTP **partial 133**，Browser **partial 133 / complete 89**，浏览器含 **64** 条 `ERR_BLOCKED_BY_CLIENT`、**17** 条 `context canceled`。应逐类核读资源来源与停止原因，在保留 SSRF、同源/固定 IP、重定向和请求预算守卫的前提下，细化静态资源拦截粒度；区分许可排队、网络等待与页面稳定等待，优化超时分配和页面稳定性判定。

验收同时观察 JS/DOM 规则完成度、截图可见内容与 partial 原因，不能仅以“已存 PNG”作为采集完整率。上表给出的是诊断分布，尚不能把所有客户端阻断统一归因为同一个实现缺陷。

### P2：低内存平滑背压与节点规格

2C/2GiB 节点最低可用仅 **108.5 MiB**，memory PSI some avg10 最高 **25.86**，并有 HTTP/Browser **8 + 1** 条本地准入 503。现有回收、首 IPC 围栏与准入保护已能自然收敛，后续可按实际压力引入更平滑的退避/恢复节奏，减少突发退回重领与反复冷启，保留活动期保护和停止确认合同。

部署推荐扫描云节点 **2C/4GiB**：本轮两台最低可用分别 **1,697.1 / 1,791.5 MiB**（约 **1.66 / 1.75 GiB**），memory/I/O PSI avg10 最大值均 **<1**，原生累计 helper 强制回收 **0**。这是样本中的更稳妥规格选择，不是未来无内存压力的保证；源码默认最低内存仍为 2 GiB，应由平台资源配置明确调整。

### P2：遗留细节与工程化补齐

- 修复 **2** 条 `icon exceeds profile` 错误文本混入外部资源调试日志的问题，先定位 stdout/stderr 与协议诊断边界，避免仅凭摘要推断根因。
- 评估大响应/大规则结果下 **1** 条输出预算截断的边界处理，明确保留证据、未完成规则与可恢复进度。
- 完善 Obscura 对 CSS redirect 的完整性支持及生产 UID/网络/DNS/TLS 隔离验收脚本与环境覆盖。
- 补齐 **GitHub Actions CI** 和完全脱敏的基准回归套件，区分单元、真实 PG、真实浏览器/隔离与有限性能样本，保留环境缺项和既有失败。
- 持续改善批量冷启包分发与注册可观测性；不要仅延长注册超时掩盖带宽、APT 或浏览器安装问题。

## 文档索引与许可边界

| 文档 | 内容 |
|---|---|
| [部署与升级](docs/DEPLOYMENT.md) / [Web helpers](deploy/WEB_HELPERS.md) | 环境配置、包构建、能力协议、维护与备份 |
| [任务管理](docs/TASK_OPERATIONS.md) / [API](docs/API.md) | 复制、导出、终态清理与接口 |
| [HTTP 选项与截图](docs/HTTP_BROWSER.md) / [浏览器验证](docs/HTTP_BROWSER_VALIDATION.md) | 四种选项、截图持久化、鉴权与有限验证 |
| [HTTP 执行方案](docs/HTTP_FINGERPRINT_FULL_IMPLEMENTATION.md) / [规则包](docs/FINGERPRINT_BUNDLES.md) | 快照、进度、主动/被动语义与来源；旧文档中的数量/预算须结合本 README 基线与当前源码阅读 |
| [Nuclei 目录策略](docs/NUCLEI_POC_CATALOG.md) / [规则管理](docs/RULE_LIBRARY.md) | 用途分类、执行子集、产品匹配与风险 |
| [P1 调度](docs/P1_SCHEDULING.md) / [P2 执行资源](docs/P2_EXECUTION.md) | 调度与资源设计背景，具体默认值以当前代码为准 |
| [Obscura](deploy/obscura/README.md) / [整合验证](docs/validation/obscura-integration/REPORT.md) | 显式配置、兼容范围与隔离验收边界 |

TCP 全端口执行器当前只支持 IPv4；受限指纹、无响应、超时和未执行分别保留覆盖状态。网页内容受同源、时间、请求与图片预算限制，不能保证任意页面完整渲染。当前不提供百万 IP 持续负载容量保证。

外部工具与规则数据保留各自上游条款；Masscan 分发需同时提供对应源码与 AGPL 材料，HTTP/Fingers 来源数据不因 matcher 的许可证而自动获得统一许可。对外分发预构建 helper/规则包前核对各来源条款，参见 [第三方声明](internal/rulelib/THIRD_PARTY_NOTICES.md)与 [Masscan 源码说明](deploy/masscan/SOURCE.md)。
