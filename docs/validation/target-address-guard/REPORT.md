# 文档地址目标准入修复

2026-12-03 UTC，工作项 47，作者工作区 `target-address-guard-fix`，独立分支 `yimingy72/target-address-guard-fix`。仅本地代码、隔离 PostgreSQL、离线目标声明与 loopback 测试；没有生产访问、公网扫描、push、PR、merge 或部署。候选提交与 tree 以本报告所在固定 HEAD 的 `git rev-parse HEAD HEAD^{tree}` 和 worker_done 交接值为准；报告不自引用尚未生成的提交 hash。

## 基线与根因

GitHub GET `repos/yimingy72/shen-scan/git/refs/heads/main`、对应 Git commit/tree，与本地起点均为 `df098a8af8f23f93a8c8d40a7d08a9efb4d2df87` / `aed09007fc6bbfe30584b8560cd376bdc5a74cde`；origin 为 `https://github.com/yimingy72/shen-scan.git`，初始工作区干净，身份无差异。Git 本地作者为 yimingy72，与项目身份一致。未更改其它工作区。

`allowedAddress` 只有私有、回环、未指定、组播、链路本地及 metadata 检查，其余地址默认 true；文档前缀不属于这些类别。对 `49d1d877` 与正式 main 提取该函数至下一函数之前的文本，SHA-256 都是 `3fdf5a85e354318e78357698a56684a8c1c90cb3ad61cdb35fdf850fd2342a9b`。**这是既存准入缺口，不是 service-tail 合并的回归。**

只读核对原证据 `/var/lib/orca/orca/workspaces/shen-scan/prod-deploy-rescan-20261203/.cache/deployment-service-auth/guard-findings.stdout`。部署 worker 在 `SCAN_ALLOW_PRIVATE_TARGETS=false` 下观察到回环/私网 400，而 `http://192.0.2.1/` 为 201。运行 `aba546fe-c034-4b44-b7f8-b8717931ca5e` 产生 1 task、attempt 1、requests_used 1；首次执行到完成约 10.535 秒，网络超时后先进入 `partial`。随后的 cancel API 200 是终态无操作，最终仍为 `partial`，不是成功取消阻止了请求。本轮未重放该网段请求，也未改写原证据。

## 官方依据与本次合同

浏览并核对以下一手资料（2026-12-03）：

| 资料 | 本次采用的语义 |
|---|---|
| [IANA IPv4 Special-Purpose Address Space](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml)、[RFC 5737 §§3–4](https://www.rfc-editor.org/rfc/rfc5737.txt) | `192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24` 为文档用途，不是本地测试网络；IANA 对 Destination / Forwardable / Globally Reachable 标为 false。 |
| [IANA IPv6 Special-Purpose Address Space](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml)、[RFC 3849 §§2–4](https://www.rfc-editor.org/rfc/rfc3849.txt) | `2001:db8::/32` 为文档用途，不能因为它属于单播格式而视作公网扫描目标。 |
| [RFC 9637 §§4–6](https://www.rfc-editor.org/rfc/rfc9637.txt) | 新增 `3fff::/20` 文档前缀，同样不用于实际通信；并非整个 `3fff::/16`。 |
| [RFC 4291 §2.5.5.2](https://www.rfc-editor.org/rfc/rfc4291.txt) | IPv4-mapped IPv6 用 `::ffff:0:0/96` 表示 IPv4 节点；判断底层 IPv4 地址时要先 Unmap，而不是禁掉所有 mapped 公网地址。 |
| [Go net/netip](https://pkg.go.dev/net/netip) 及本机 Go 1.25 源码 | `IsGlobalUnicast` 是地址类别判断，不是本产品公网准入策略；`Prefix.Contains` 不匹配带 zone 的地址，且不会隐式 Unmap。 |

唯一产品代码修改位于 `internal/control/admin.go`：增加五个文档前缀，在共享 `allowedAddress` 中 Unmap 后检查；仅在前缀匹配时去掉 zone，防止 `http://[2001:db8::1%25fixture]/` 绕过。没有引入地址策略包、依赖、配置项或全面特殊用途网段列表。

- 五个文档前缀在默认和显式私有模式下均拒绝；IPv4-mapped、大小写/压缩形式、CIDR 展开及文档 IPv6 zone 不能改变这一结论。
- 显式私有目标开关原有合法用途保留：RFC1918、IPv6 ULA、回环仍可在 opt-in 时声明；没有改 `.env.example`，验证环境显式为 false。单个测试 Server 的 true 只用于断言 opt-in 合同，未执行目标连接。
- 无效、未指定、组播、链路本地、`169.254.169.254` 的保护没有放宽。Unmap 也使原本漏过的 mapped unspecified `::ffff:0.0.0.0` 与 IPv4 unspecified 一致；HTTP permit 原来已 Unmap，新增的是 intake 的一致性。
- 本次**不是所有非公网地址都已阻断**的证明。协调者已确认不扩展到完整特殊用途治理：例如 `100.64.0.1`、`198.18.0.1`、`100::1` 仍符合旧 Control 放行逻辑；Agent 另外阻断 `100.100.100.200`，Control 的既有差异仍在。IPv4-compatible、NAT64/6to4 等不能都当作 mapped Unmap，本次不新增转换或转发策略。

## 所有调用方、入口与执行边界

| 入口/路径 | 核查与保证 |
|---|---|
| `POST /api/runs` → `createRun` → `buildTaskSeeds` | 种子校验在调度规划和数据库事务之前。任何成员失败返回 nil seeds / API 400，整批没有新 run/task。 |
| URL → `ParseRequestURI` → `ParseAddr(Hostname)` → `allowedAddress` | 直接 IP URL 在入队前拒绝；保留原 HTTP/HTTPS 模式约束。不能直接解析成 IP 的 hostname 仍沿用延迟解析设计。 |
| CIDR → `ParsePrefix` → Masked / Next → `allowedAddress` | 逐地址检查，含网络/末尾地址；测试包括带 host bits、跨文档边界 /23、IPv6 /126、mapped /120、/126、/128。中途遇到文档地址也整批拒绝。 |
| 裸 IP → `ParseAddr` → `allowedAddress` | HTTP 支持 v4/v6。port 模式仍只接受原生 IPv4；mapped IPv6 不因本补丁获得 port 模式支持。 |
| 裸域名 → `validHostname` → 两个 HTTP seeds | 不在 Control 建任务时解析 DNS；域名即使与 port 模式一起输入，也只生成 HTTP 任务；只有 port 模式则拒绝域名。 |
| `POST /api/tasks/{id}/http-permit` → ParseAddr / Unmap → `allowedAddress` | 第四处调用。在认证会话、租约、quota、endpoint 等进一步判断及任何许可凭证/binding/请求预算写入前拒绝最终文档 IP，返回 400。覆盖此 API 支持的 HTTP、browser HTTP 和 HTTP PoC 执行。 |

全仓 `allowedAddress` 调用只有上表 URL、CIDR、IP、http-permit 四处。没有另一个独立版本留在 Control。

对 DNS 最终解析的核查：`internal/agent/target.go:resolve` 使用 `LookupNetIP`，`httpDialHost` 选择/固定 IP；native HTTP 的 `safeDialer` 先 `httpadmission.BeforeDial` 才 `net.Dialer.DialContext`。HTTP/helper 的 `main.go`、`full.go` 固定 connect IP，先经过同一共享 pre-dial gate；Agent `web_probe.go` 把 helper permit 转发到 Control。`runHTTP`、`runPOC`、browser 阶段都设置 `withHTTPBudget`，native PoC/scope proxy 使用 budget transport。没有修改 Agent/helper 生命周期文件。

本轮执行证明是**真实 Go 隔离 DNS 解析 → 真实 Control API/PG → 共享 HTTP pre-dial transport**；不是完整 Agent/helper 二进制 E2E 扫描。DNS 回答经 `net.Pipe` 注入，解析确实发生，但无外部 DNS 查询；文档地址没有到达拨号出口。混合 A/AAAA 中每个可能的选定最终 IP 分别重放检查，允许的另一条 DNS 记录不能授权文档 IP。公网正例只到离线出口计数即返回错误，永不创建目标 socket。

port/service 不是 HTTP permit 的用户：新 port 种子必须来自已校验的原生 IPv4；`observationTarget` 把正端口归属限制到该任务目标，`insertPortServiceBatch` 从这些凭证派生 service IP。因而新 API 提交不能用文档 IP 导出这条链。**没有在 Agent port/nmap 的独立 validateIP 加文档策略，也不撤销历史已入队的文档 port/service 任务**；审核后部署前要由拥有生产权限的 worker 检查并处理旧队列。本补丁不宣称对手工 SQL、独立 Agent 调用或旧 port/service 任务也有拨号期防护。

## 可复现验证与夹具兼容

环境：Go 1.25.0，独立 PostgreSQL 16.2，`127.0.0.1:15453`，数据在本工作区 `.cache/target-address-guard/pg`；各 PG 用例使用独立随机 schema。所有 Go/PG 重任务通过共享锁，`GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB`，分次释放；`GOPROXY=off` 阻止构建时取外网依赖。没有外部扫描目标服务。

新增 `target_address_guard_test.go` 覆盖五前缀首末地址、相邻地址、mapped、zone、私有 opt-in 的不变保护；相邻地址仅证明前缀没有扩大，**不宣称相邻地址有公网路由或可达**。22 个 HTTP 入队输入含混合目标、URL、CIDR；每例断言 400、0 run、0 task。正例包括公网形式 IP/v6/CIDR/URL/域名，仅创建 pending 任务。隔离 DNS 还校验 HTTP/PoC permit 400、0 receipt、0 binding、0 target-dial-attempt；有效 IP 则 200 并进入离线 sink，证明测试不是无条件拒绝。

| 检查 | 退出码及结果 |
|---|---|
| 正式 main 原函数 + 新反例 | exit 1，`before.txt`：文档字面输入实际 201 并建任务；文档 DNS 最终 IP permit 200、receipt/binding 各 1、离线拨号出口 1。公网正例通过。 |
| 同一最终测试源码 + 原 admin.go 的 Go overlay | exit 1，1.482s，`before-final-tests.txt`；最终新增的私有 opt-in 与混合 DNS 检查也在旧函数上失败，公网正例仍通过。 |
| 修复后的定向 PG/合同/service-tail/全授予探针 | exit 0，21.234s，`after.txt`。五类前缀与等价形式拒绝，合法声明通过，原四个全授予案例 valid=200/1 asset，其余=422/0 asset；授予数仍为 2/1/3/3，拒绝上传不改变计数。 |
| 全 Control 包（修复夹具后） | exit 0，63.316s，`control-final.txt`；数据库用例实际执行。 |
| Agent 原目标策略、HTTP 许可失败、scope proxy，以及共享 pre-dial/cancel/queue 测试 | exit 0，Agent 0.342s / httpadmission 0.288s，`transport-regression.txt`；只使用受控 loopback。 |
| `go vet ./internal/control` 与 `git diff --check` | 均 exit 0；vet 记录在 `vet.txt`。 |

开发中如实保留的失败：首次 PG 启动未用 `flock -o` 导致守护进程继承锁；已停掉本任务集群后更正启动方式，首轮连接拒绝未算业务证据。隔离 DNS 的首版未剥离 EDNS 附加记录，修正后重新跑旧函数，未把 NXDOMAIN 算作 guard 拒绝。加入产品 guard 后的第一次全 Control 包 35.741s/exit 1 找出 30 个顶层夹具失败；首次调整后的全包 60.067s/exit 1 只剩共享 `enrichmentFixture` URL/IP 与新声明不一致的 422，随后同步 helper 与同源断言并定向/全包复核。这些中间日志留在 `.cache/target-address-guard`，没有倒写成通过。

夹具调整清单见 [fixture-changes.json](fixture-changes.json)，按观察到的 intake/permit 失败函数及其共享 helper 定位修改，而不是全仓替换 TEST-NET。采用生产 guard 合法的**公网形式声明地址** `93.184.216.*` / 少量 `93.184.217.*`、`2606:4700::1`，同步该用例 task payload、target key、permit host/IP、离线响应和断言。`callAPI`/`earlyEvidenceCaller` 使用进程内 Handler；没有 Agent 或目标 dialer。未经过准入的纯策略、SQL 历史数据和其它测试仍使用 TEST-NET；service-tail 历史样本与 scheduling 手工 backlog 特意保留。

service-tail 的 5 档 streaming、并发 slices、终态取消/失败及 quota/fairness 保留全部原阈值与数量断言；navigation 11 场景保留真实 permit grant 与事务归属检查。原 reviewer 全授予探针只读保留，`prepare_review_overlay.py` 校验原 SHA-256 后生成局部副本，只将该探针的 `192.0.2.199` 声明替成 `93.184.216.199`；无改动原报告或原探针，也不放宽生产 guard。

条件集成用例 `integrationHTTPToNucleiClosure` 的声明目标及报告标识也作同样调整，否则它原本对规则错误的 400 会被地址拒绝假冒，后续 201 会直接失败。其现有任务改写至自建 loopback、精确匹配 fixture port、先断言生产 guard 拒绝再由本地 wrapper 授予的隔离机制均保留。**本轮没有执行真实 Nuclei、浏览器二进制集成、远程 source、历史实际 navigation artifact 导入**；这些需专门 opt-in 的用例照原条件跳过，不算通过。本轮也没有改 Nuclei 策略。

### 重放命令

从仓库根目录运行；工具路径可换成同版本本地安装。独立 PG 端口如被占用，换一个未使用端口并相应调整 URL；不要复用其它 worker 数据库。第一次 initdb 和启动同样放锁内，启动用 `-o` 防止后台 postgres 继承锁。

```sh
flock /tmp/shen-scan-heavy-build.lock /tmp/pglib/pgserver/pginstall/bin/initdb -D .cache/target-address-guard/pg -A trust -U orca --no-locale -E UTF8
flock -o /tmp/shen-scan-heavy-build.lock /tmp/pglib/pgserver/pginstall/bin/pg_ctl -D .cache/target-address-guard/pg -l .cache/target-address-guard/pg.stdout -o '-h 127.0.0.1 -p 15453 -k /tmp' -w start
export CONTROL_TEST_DATABASE_URL='postgres://orca@127.0.0.1:15453/postgres?sslmode=disable'
export GOTOOLCHAIN=local GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB GOPROXY=off SCAN_ALLOW_PRIVATE_TARGETS=false
python3 docs/validation/target-address-guard/prepare_review_overlay.py
flock /tmp/shen-scan-heavy-build.lock /tmp/shen-go-toolchain/go/bin/go test -overlay=.cache/target-address-guard/review-overlay.json ./internal/control -run 'TestDocumentation|TestPostgresDocumentation|TestHTTPEnrichment|TestPostgresHTTPEnrichment|TestPostgresSchedulingInvariants|TestPostgresPortBatch|TestServiceTail|TestReviewGranted' -count=1 -v -timeout=2m
flock /tmp/shen-scan-heavy-build.lock /tmp/shen-go-toolchain/go/bin/go test ./internal/control -count=1 -timeout=3m
flock /tmp/shen-scan-heavy-build.lock /tmp/shen-go-toolchain/go/bin/go test ./internal/agent ./internal/httpadmission -run 'TestTargetPolicy|TestHTTPPermitFailureClosesBeforeHeaders|TestHTTPSProxyCountsInnerRequestsAndScopesBeforePermit|TestQueueDoesNotConsumeNetworkBudgetOrOpenSocket|TestNoRetryAfterHTTPWriteAndCancellationBeforeDial' -count=1 -v -timeout=1m
flock /tmp/shen-scan-heavy-build.lock /tmp/shen-go-toolchain/go/bin/go vet ./internal/control
flock /tmp/shen-scan-heavy-build.lock /tmp/pglib/pgserver/pginstall/bin/pg_ctl -D .cache/target-address-guard/pg -m fast -w stop
```

旧失败复现：将 `git show df098a8a:internal/control/admin.go` 输出到 `.cache/target-address-guard/admin-before.go`，创建 Go overlay 的 `Replace`，键为本工作区 `internal/control/admin.go` 绝对路径，值为该旧文件绝对路径；保持最终测试源码不变，运行同样资源前缀下的 `go test -overlay=.cache/target-address-guard/before-overlay.json ./internal/control -run 'TestDocumentation|TestPostgresDocumentation' -count=1 -v -timeout=2m`，预期 exit 1。此操作不修改工作树的实现文件。

## 清理、审核及部署复验（尚未部署）

已核对测试库 schema 清单（含失败反例留下的三个 results_test schema），随后在共享锁内停止本任务 PostgreSQL，确认 postmaster 退出后删除本任务整个 PG 数据目录；最终目录不存在、15453 无监听、本任务 postgres 进程为 0。见 `cleanup.txt`；没有停止或删除其它 worker 的进程/数据库。所有 Go 子进程已结束，工作树只留下本次候选文件与忽略的本地验证缓存。

1. 协调者将固定提交交独立 reviewer，核查唯一产品差异、官方前缀、全部调用方、基线失败和修复后结果；不要将“文档地址已拒绝”扩大成完整特殊用途地址策略结论。
2. 生产仍由原 deployment worker 独占。获准推广后先核对部署 HEAD/tree、`SCAN_ALLOW_PRIVATE_TARGETS=false`，保持全部认证、metadata、控制端点、资源与 Nuclei 限制。先在不允许运行新任务/目标出站的验收环境测试拒绝接口，不重复向文档网段发扫描请求。
3. 对三个 IPv4 TEST-NET、两个 IPv6 文档前缀的裸 IP、URL、CIDR、mapped/zone、合法+非法混合输入，验证 API 400 且 run/task 计数不增加、无 worker claim/attempt。部署前检查旧队列是否有已接受的文档 port/service 目标，按现有确认停止流程处理，不恢复本次已终态 partial 的运行。
4. DNS 场景用隔离 resolver/fixture 重放，区分 DNS 查询与目标拨号；最终文档 connect_ip 的 HTTP permit 应 400，零授权、零预算推进、零目标连接。保留域名可入队语义，不能把其已有 HTTP task 说成“零新任务”。合法目标仍用获准的自建受控 fixture 验证原有 pipeline，不拿公网第三方作验收目标。
5. 如出现误拒绝或生命周期问题，停止新增验收并由协调者决定回退；本补丁没有数据迁移，不修改历史任务或凭证。回退旧 Control 会恢复文档地址准入缺口，应继续阻止相关目标提交，不能以回退后扫描 TEST-NET 作为复验。

## 完整文件清单

产品实现 1 文件；现有测试夹具 20 文件；新增合同测试 1 文件；其余为说明和验证证据。

```text
README.md
docs/validation/target-address-guard/REPORT.md
docs/validation/target-address-guard/after.txt
docs/validation/target-address-guard/before-final-tests.txt
docs/validation/target-address-guard/before.txt
docs/validation/target-address-guard/cleanup.txt
docs/validation/target-address-guard/control-final.txt
docs/validation/target-address-guard/fixture-changes.json
docs/validation/target-address-guard/prepare_review_overlay.py
docs/validation/target-address-guard/transport-regression.txt
docs/validation/target-address-guard/vet.txt
internal/control/adaptive_test.go
internal/control/admin.go
internal/control/early_port_test.go
internal/control/http_budget_test.go
internal/control/http_enrichment_test.go
internal/control/http_full_test.go
internal/control/http_navigation_test.go
internal/control/http_nuclei_integration_test.go
internal/control/maintenance_test.go
internal/control/nuclei_original_integration_test.go
internal/control/observation_storage_integration_test.go
internal/control/p0_pipeline_test.go
internal/control/partition_test.go
internal/control/port_batch_test.go
internal/control/results_integration_test.go
internal/control/scheduling_integration_test.go
internal/control/service_coalescing_test.go
internal/control/service_tail_test.go
internal/control/target_address_guard_test.go
internal/control/targets_test.go
internal/control/web_browser_test.go
internal/control/web_scan_options_test.go
```
