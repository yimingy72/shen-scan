# 部署说明

## 一键部署与原地升级（推荐，零云环境变量）

使用幂等部署脚本 `deploy/deploy-platform.sh` 可在新机器一键安装或对现有平台执行非破坏性原地升级：

```bash
sudo deploy/deploy-platform.sh --host <控制面公网IP或域名>
```

脚本会自动完成：
1. 若 `/opt/scan-platform/tls/` 下尚无证书，则自动生成 Root CA 与带 `--host` SAN 的 HTTPS 服务端证书，并校验后将公开 CA 同步到 `downloads/shen-scan-ca.crt`（原地升级时自动保留已有证书与私钥）。
2. 仅生成/保留精简核心 `runtime.env`（`DATABASE_URL`、`SCAN_ADMIN_USERNAME`、`SCAN_ADMIN_PASSWORD`、`SCAN_JOIN_TOKEN`、`SCAN_LISTEN_ADDR`、`SCAN_TLS_CERT`、`SCAN_TLS_KEY`、`SCAN_CONTROL_CA_FILE`、`SCAN_DOWNLOAD_DIR`、`SCAN_STATIC_DIR`），并将初始账号密码写入 `0600` 的 `/opt/scan-platform/admin-credentials`，**不写入任何 `SCAN_CLOUD_*` / `SCAN_POOL_ID` / `SCAN_AGENT_PACKAGE_*` 云环境变量**；原地升级会备份并完整保留已有配置、管理员账号与数据库数据。
3. 原子部署 `scan-server`、`tools/fingerprint-worker`、`web/dist` 与 `downloads/scan-agent-linux-amd64.tar.gz`，安装 `scan-platform.service` 并检查 `/api/health`。
4. **默认安装本机 Worker（`scan-agent.service`）与 Chrome 隔离运行环境**（在 Linux amd64 + root/systemd 环境下默认开启）：
   - 按顺序查找本机 Agent 产物：**① `<release-dir>/scan-agent-linux-amd64.tar.gz`** → **② `<install-dir>/downloads/scan-agent-linux-amd64.tar.gz`** → **③ 本地构建二进制**（`bin/scan-agent`、`bin/web-probe-worker`、`bin/fingerprint-worker` 及可选 `bin/masscan/masscan`、`bin/nuclei/nuclei`、`bin/httpx/httpx`）。
   - 安装系统 `nmap`（若缺失），并在 `/opt/scan-platform/agent/agent.env`（`0600`）写入 `AGENT_CONTROL_URL`、`AGENT_CA_FILE`（公开 Root CA）、与控制面同步的 `SCAN_JOIN_TOKEN`、`AGENT_METADATA_URL=off`、`AGENT_INSTANCE_ID` 回退标识及工具路径。
   - 调用仓库官方浏览器隔离安装器 `deploy/browser/install.sh` 安装 Chrome、中文字体与 `/usr/local/libexec/shen-browser-chrome`（受 `SCAN_BROWSER_INSTALL_TIMEOUT` 限制，默认 `15m`），使本机节点开箱即以 `browser_ready=true` 注册；若浏览器安装失败或超时，将降级输出警告，**不会阻塞控制面或本机 Agent 启动**。
   - 可选跳过参数：`--skip-local-agent`（仅部署控制面，不安装本机 `scan-agent.service`）和 `--skip-local-browser`（安装本机 `scan-agent.service`，但跳过 Chrome 与隔离启动器安装）。
   - 原地升级会完整保留已有数据库管理员账号、`SCAN_JOIN_TOKEN`、`DATABASE_URL`、TLS/CA 证书、`agent.env` 自定义参数及数据库中的 Worker 维护状态，并重启 `scan-agent.service`（若已安装）。

部署完成后直接通过 HTTPS 打开平台工作台 -> **Workers -> 节点**：
- **手动节点模式（默认）**：已注册的本机节点在 **Workers -> 节点** 中可见，点击「**启用调度**」即可立即开始本机扫描。
- **阿里云弹性调度**：前往 **Workers -> 阿里云账号**，输入 **AccessKey ID / AccessKey Secret** 点击「验证并保存」即可热切换至 `aliyun` 模式，无需修改服务器环境变量或重启控制面。

## 控制面

控制面由一个 Go 进程和 PostgreSQL 组成。前端构建后由 Go 静态托管；`deploy/compose.yaml` 仅启动数据库，不包含控制面或 Worker。

| 变量 | 说明 |
|---|---|
| `DATABASE_URL` | PostgreSQL 连接字符串 |
| `SCAN_ADMIN_USERNAME` | 可选：首次初始化创建的管理员用户名，默认 `admin`（工作台统一使用用户名密码登录 + `shen_session` Cookie 会话） |
| `SCAN_ADMIN_PASSWORD` | 首次启动（数据库 `admin_users` 为空时）必填的初始管理员密码；已初始化后的重启不再依赖该变量 |
| `SCAN_JOIN_TOKEN` | Worker 注册引导令牌（`POST /api/workers/register`），不得用于管理员登录 |
| `SCAN_LISTEN_ADDR` | 监听地址；默认 `:8080`，一键脚本默认 `:8443` |
| `SCAN_STATIC_DIR` | 前端构建目录，默认 `web/dist` |
| `SCAN_DOWNLOAD_DIR` | Agent 包和对应扫描器源码的下载目录（未设置时若工作目录存在 `downloads/` 则自动启用） |
| `SCAN_TLS_CERT` / `SCAN_TLS_KEY` | HTTPS 证书及私钥，必须同时设置 |
| `SCAN_CONTROL_PUBLIC_URL` | 可选覆盖：云 Worker 访问的控制面 HTTPS 地址；留空时管理员通过 HTTPS 在 UI 保存/准备网络会自动推导并持久化 |
| `SCAN_CONTROL_CA_FILE` | 可选覆盖：Worker 初始化信任的公开 CA 文件；留空时自动按序探测 `tls/ca.crt`、`downloads/shen-scan-ca.crt`、`downloads/ca.crt`、`SCAN_TLS_CERT`（严格校验不含私钥） |
| `SCAN_CREDENTIAL_KEY_FILE` | 云凭据加密密钥文件；默认 `data/cloud-credentials.key`（自动创建 `0600`） |
| `SCAN_CLOUD_PROVIDER` | 默认 `auto`（启动时若库中已有阿里云账号则自动启用 `aliyun`，否则以 `manual` 兜底并允许在平台直接配置阿里云）；显式设为 `manual` 可锁定手动模式，设为 `aliyun` 可锁定云模式 |

参考 `deploy/scan-platform.service` 部署时，创建独立 `scanplatform` 用户，将程序放入 `/opt/scan-platform/scan-server`，环境文件放入 `/opt/scan-platform/runtime.env`，并确保该用户可读证书和静态文件、可写 `data/`。环境文件、凭据密钥及 TLS 私钥应限制权限。不要用示例令牌暴露服务。

在已有服务器部署时选择独立目录和端口。数据库端口默认仅绑定回环地址。若使用反向代理，需要将 `/api/`、前端静态文件和 `/downloads/` 正确转发；公开下载目录内只放可发布的包与源码。

## 阿里云

默认采用零环境变量平台直配模式（`SCAN_CLOUD_PROVIDER` 未设置或为 `auto`）：
1. 管理员在工作台 **Workers -> 阿里云账号** 直接输入 AccessKey ID / AccessKey Secret 并点击「验证并保存」，控制面验证通过后立即加密保存凭据、热切换到 `aliyun` 模式并生效，无需改环境变量或重启服务。若停池且无存活实例，也可在账号页一键切回手动模式。
2. 地域与可用区自动探测阿里云 ECS 元数据（`<= 400ms` 超时），失败时默认 `cn-beijing` / `cn-beijing-h`，可在界面自由修改。
3. 资源池标识（`pool_id`）、控制面公网地址（`control_public_url`）、公开 CA 证书与 Agent 发布包（自动扫描 `downloads/scan-agent-linux-amd64.tar.gz` 或最新 `scan-agent-*.tar.gz` 并流式缓存 SHA-256）均提供自动默认值，也可在「资源配置 -> 高级运行与安装包设置」或环境变量中按需覆盖（环境变量优先级最高）。
4. 在 **Workers -> 资源配置** 中，**系统镜像 ID**（留空在准备网络时自动选择官方 Ubuntu 22.04 x86_64 cloud-init 镜像；填自定义镜像 ID 后优先保留且不被覆盖）、**候选实例规格**（留空自动筛选 2核+ 非突发抢占式规格；可填自定义规格列表）、**最小内存**（默认 `2 GiB`）、**公网出带宽**（默认 `10 Mbps`）、**抢占出价上限**（留空随市场价）、**节点注册超时**（平台默认 `30m`，允许 `5m`–`60m`）均为可选项并持久化在数据库中。

新实例从创建到注册要走完整个 cloud-init：下载发布包（约 90 MB）、安装 Nmap / Masscan、按需安装 Chrome，最后才启动 Agent 注册。`registration_timeout`（及兼容的 `SCAN_ALI_REGISTRATION_TIMEOUT`）控制整个冷启动的注册等待，平台默认 **30 分钟**，接受 `5m` 至 `60m` 的 Go duration。它始终从真实 ECS 创建时间起算；控制面重启不会重置计时，已过期的未注册 Running 实例仍会排空并释放。停池和缩容不等待这个预算。

多台同时下载会共享包服务器的公网出带宽，提高 Worker 的公网出带宽不能解决该瓶颈。持续超时应检查 cloud-init 日志、包服务总出带宽、APT 和浏览器安装状态；可把校验过的包放到同地域 HTTPS 存储并在界面覆盖包 URL 与 SHA-256，或填写预装工具的自定义镜像 ID。URL、公开 CA 和 SHA-256 必须对应实际发布包，不应关闭 TLS 或内容校验。

如需兼容传统环境变量注入，仍支持以下可选覆盖（环境变量优先于数据库覆盖值与自动探测值）：

```dotenv
ALIBABA_CLOUD_ACCESS_KEY_ID=
ALIBABA_CLOUD_ACCESS_KEY_SECRET=
ALIBABA_CLOUD_SECURITY_TOKEN=
SCAN_ALI_REGION=cn-beijing
SCAN_ALI_ZONE_ID=cn-beijing-h
SCAN_POOL_ID=shen-scan
SCAN_CONTROL_PUBLIC_URL=https://scan.example.com:8443
SCAN_AGENT_PACKAGE_URL=https://scan.example.com:8443/downloads/scan-agent-linux-amd64.tar.gz
SCAN_AGENT_PACKAGE_SHA256=填写真实的64位SHA256
```

界面保存的加密凭据优先于环境凭据。地域 / 可用区改变时需重新准备或绑定网络，已保存的 `pool_id`、控制面地址与自定义调度参数会被保留。`pool_id` 用于资源归属识别，同一账号内不同部署使用不同值。

其他兼容可选环境变量：`SCAN_ALI_IMAGE_ID`、`SCAN_ALI_INSTANCE_TYPES`、`SCAN_ALI_VSWITCH_IDS`、`SCAN_ALI_SECURITY_GROUP_ID`、`SCAN_ALI_MIN_MEMORY_GIB`、`SCAN_ALI_PUBLIC_BANDWIDTH_MBIT`、`SCAN_ALI_REGISTRATION_TIMEOUT`、`SCAN_ALI_PRICE_LIMIT`。

自动准备网络只创建或复用该平台管理的网络资源，不会启动 Worker。点击启动后才申请抢占式实例。启动和停止应通过平台完成，避免数据库记录与云资源状态脱节。

## 构建与发布 Agent

1. 在 Linux amd64 环境构建固定 Masscan，见 [构建说明](../deploy/masscan/README.md)。
2. 运行 `deploy/nuclei/download.sh` 下载并校验固定 Nuclei v3.11.1；运行 `deploy/httpx/download.sh` 下载并校验 HTTPx v1.12.0。详见 [Nuclei 引擎](../deploy/nuclei/README.md) 和 [HTTPx 引擎](../deploy/httpx/README.md)。
3. 准备公开 CA 文件（若已运行过 `deploy/deploy-platform.sh`，脚本会自动复用 `/opt/scan-platform/tls/ca.crt`）；仓库不携带任何现有部署证书。执行 `CONTROL_CA_FILE=/path/to/public-ca.crt deploy/build-release.sh`。
4. 执行 `sudo deploy/deploy-platform.sh --host <公网IP或域名>`，或将生成的 `bin/release/scan-agent-linux-amd64.tar.gz` 放入控制面 `downloads/` 目录，控制面会自动识别并缓存其 SHA-256，无需手动改环境变量。
5. 同时发布 `bin/masscan/masscan-source-1.3.2-scan-platform.tar.gz`，保留对应许可证。

发布包包含 Agent、Masscan、Nuclei、HTTPx、web-probe-worker、fingerprint-worker、公开 CA，以及第三方声明和 Masscan 对应源码。bootstrap 安装系统 Nmap 与 probes 数据；两个 helper 使用独立 Go module 构建。cloud-init 下载并校验固定包，安装必要依赖并启动 Agent。包不应包含 AK/SK 或管理员令牌；Worker 只获得注册所需的引导配置。

bootstrap 先验证必需工具和 ECS 身份，再给可选浏览器安装最多 `SCAN_BROWSER_INSTALL_TIMEOUT`（默认 `15m`）；超时终止安装进程组，删除浏览器 ready 标记并写入 `bootstrap-timeout` 状态，随后仍启动 Agent。普通安装失败保留浏览器安装阶段诊断。注册成功不代表浏览器可用，需检查 Worker 的真实浏览器能力；浏览器超时若中断了 APT/dpkg，应修复包管理状态后再单独重试安装。

更新 Agent 包地址和哈希影响后续新建实例。现有节点通过维护状态分批升级：

1. 先上传并校验新包、预装工具依赖，再为目标 Worker 开启维护；维护只阻止新认领，不更改节点池状态或缩容。
2. 等维护接口返回 `active_tasks=0` 后停止 Agent，确认服务及其进程组退出，备份并替换文件。
3. 重启 Agent，验证新版本、session、工具能力及心跳；用当前 `session_id` 关闭维护后继续下一批。建议先1台，再每批2台。
4. 保留包与旧二进制用于回滚。不能用停止节点池或 `draining` 充当升级维护，前者会释放实例。

从旧控制面迁移P0时，先阻止旧Worker认领并等已有执行自然结束；停旧服务后再次确认 `leased=0`，再启动新版迁移。新控制面只给声明 `supports_confirmed_stop` 的Agent新增执行，旧Agent仍可心跳和处理合法历史回放。不要把缺失停发确认解释为已经停止。

升级P1时使用相同维护/排空步骤。新HTTP/PoC执行还需要 `supports_http_request_budget`，Nuclei合批另需对应能力；不兼容节点不会接到新协议任务。新版本迁移共享HTTP预算、阳性端口和逐模板凭证表及成本查询索引。Web helper随Agent一同升级；仅替换控制面不能获得进程复用和统一请求限速。详情见[P1扫描调度](P1_SCHEDULING.md)。

维护接口：`POST /api/workers/{id}/maintenance`，请求 `{"enabled":true,"expected_session_id":"当前session"}`；关闭维护必须带当前session。响应包含 `maintenance` 和保守的 `active_tasks`。Worker页面提供维护/恢复调度按钮。自动滚动编排仍由发布流程完成，不会因为上传包就自动重启所有节点。

## 调整扫描策略

- `SCAN_PORT_RATE_PPS`：控制面创建新任务的发包预算，支持 1000–20000，默认 5000。
- `SCAN_PORT_SHARD_MAX`：候选片宽，支持 1–16，默认 4；平台会根据执行时间预算收缩片宽。
- `AGENT_MAX_TASKS`：Agent 总任务数，默认 17，预留端口执行槽。
- `AGENT_ENDPOINT_CONCURRENCY`：Agent 全局端点并发，默认 16。
- `HTTPX_BINARY`：HTTPx 路径，默认从 PATH 查找 `httpx`。
- `HTTPX_MAX_PROCESSES` / `HTTPX_THREADS`：HTTPx 默认最多 2 个进程、每进程 8 线程；进程上限 2，线程上限 16。
- `SCAN_MASSCAN_MAX_RATE_PPS`：Agent 接受的最大速率，默认及绝对上限 20000。

Agent 参数需要配置在 Worker 环境中，不是控制面 `.env` 的通用转发参数。调低 Agent 速率上限时，也要同步控制面的新任务速率；超过 Agent 上限的任务会明确失败。修改控制面环境变量后重启服务，只影响随后创建的任务，已创建任务保留自己的 payload。

提高 PPS 需同时核对实际出带宽、捕获丢包和结果回传能力，不能只放大一个数字。默认没有提高到实验高值。

## 备份与停止

备份 PostgreSQL、云凭据加密密钥和部署配置；只备份数据库而丢失密钥，会导致保存的云凭据无法恢复。运行环境文件和密钥不应进入 Git。

停止节点池后等待排空，并检查云端实例已经释放。仅停止控制面或 Agent 进程不等价于停止 ECS 计费。网络资源可保留供下次复用；删除云账号或卸载程序不会自动清理所有云资源。

## 指纹库与 Nuclei 升级

fingers被动库的一键更新需要控制面checker。将发布目录的 `tools/fingerprint-worker` 安装到 `scan-server` 同级 `tools/`（可执行权限0755），或设置 `FINGERPRINT_CHECKER_BINARY`。先升级Control/checker，再维护、排空并分批升级Agent，最后更新库。外部包schema不兼容的Worker不会收到对应HTTP任务。完整步骤见[被动指纹库](FINGERPRINT_BUNDLES.md)。

控制面启动时迁移执行库、上游 catalog / files 和任务规则快照；内置规则按 ID 首次插入，不覆盖管理员编辑或禁用状态。升级前备份数据库及运行配置。启动控制面不会自动开启处于停止状态的节点池。

推荐顺序为：先升级 Control，再升级 Agent 并安装 HTTPx，最后更新 Wapp source 和创建新任务。新版 Agent 在 claim 中声明 rules_ref 与 HTTPx capability；含 Wapp CFF 的 HTTP task 不会分配给旧 Agent。旧 Agent 仍可处理不要求 HTTPx 的历史快照和其他任务类型。不要在 Control 已升级而 Agent / HTTPx 尚未就绪的间隙启动新的 Wapp HTTP 任务。

手动 Worker 的 `NUCLEI_BINARY` 可指定引擎路径，默认从 PATH 查找 `nuclei`。云发布包安装到 `/usr/local/bin/nuclei`。缺失引擎或执行失败会记录“检测错误”，不会当作未命中。新版 Agent 认领时会检查二进制及原始 YAML 所需参数，并上报 `supports_nuclei_http_original`；旧 Agent 不会领取 `http-basic-v1` 任务。滚动升级时先停止创建新格式任务，等空闲 Worker 分批替换，再恢复派发。每 Worker 最多一个 PoC 任务；Nuclei 不使用用户 HOME、云账号、外部回连或自动模板下载。

手动 Worker 的 `HTTPX_BINARY` 可指定 HTTPx 路径，云发布包安装到 `/usr/local/bin/httpx`。缺少 HTTPx 的新任务会 retryable release，不把规则记成永久失败。Nuclei 全量上游原库不会打包进任务，也不会由当前 Nuclei 二进制执行。

规则修改只影响随后创建的任务；已有任务继续使用快照。旧版历史任务没有快照时保留原识别逻辑，且不会被追溯追加 PoC。

扩库升级增加 `rule_library.deleted_at` 和 `seed_version`。补种只添加新 ID；旧内置 PoC 首次回填绑定时保留用户对启用状态和匹配定义的修改，增加规则版本。已删除的内置规则不复活。重新导入删除项会恢复为默认禁用的自定义规则；旧任务的已冻结规则不受影响。
