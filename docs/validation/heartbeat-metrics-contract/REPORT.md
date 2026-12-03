# 工作项 47：Agent 心跳指标接收契约

本轮从正式 main `fb9ad1f928bf05f4c2eaa03e813adefdb040e5a1`、tree `41dbcb978f8a79c2b993301beaaaf0457027ce06` 建立分支 `yimingy72/heartbeat-helper-metrics-contract`。原作者分支 `yimingy72/helper-idle-memory-fix` 仍指向 `38af9e47435ab00de87b344cbfcbe41b413eed9b`，原提交和验证资料未改写。本报告随新候选提交固定，精确 HEAD/tree 另见作者交付及 `git show -s --format='%H %T %P' HEAD`。

## 根因及最小修复

`Agent.sendHeartbeat` 无条件发送 `idle_helpers_reclaimed_total` 和 `browser_memory_paused`，即使两者都是零。fb9ad1f 的 Control `workerMetricLimits` 没有这两个名字，真实 `/api/workers/heartbeat` 在完成 worker token/session 鉴权后，以 HTTP 400 拒绝未知指标；更新 `last_heartbeat` 和 `metrics` 的 SQL 位于校验之后。注册成功不能证明持续心跳成功。

产品只改 `internal/control/agent.go` 的现有校验：

- 将回收累计数加入允许表，接受有限、非负、整数 `0..1_000_000_000`；沿用现有有界整型指标（如 `upload_queued_bytes`）的 1e9 上限，区别于同时存活进程数的 1000 上限。允许重复值、旧 Agent 缺字段及进程重启归零，不额外引入数据库单调计数状态。
- 浏览器内存暂停指标接受整数 `0/1`，与 `admission_paused` 相同。没有改变普通/browser 的 256/768 MiB 准入或采样屏障。
- 数字解码改用指针辨别字段值 `null`，拒绝其被 Go 默认为数值零；这是对既有错误类型处理的显式收紧，避免非法值被当成健康零。整个 `metrics` 缺省或为 `null` 的原有空指标策略仍保留。

未知名字继续拒绝，原范围、整型、4096-byte 指标对象及 8 MiB 请求体限制不放宽；鉴权/会话与 worker 绑定不变。Agent 仍发送完整指标，Control/cloud 45 秒失联语义、生命周期回收、默认 Chrome/显式 Obscura、Nuclei、HTTP 许可与其他执行策略都没有修改。

## 固定旧失败 → 新结果

测试 `TestAgentHeartbeatControlContract` 在未改产品的 fb9ad1f 上新增并运行。它创建独立 schema，用 `agent.New`、真实 `register`、`sendHeartbeat` 和生产 Client 编码/HTTP 发送到 `control.New(...).Handler()`；使用实际路由、worker bearer token/session 校验和 PostgreSQL 写入。资源数值受控，心跳字段列表由生产者产生，未手写第二份完整指标 fixture。

旧失败（`before.txt`，exit 1）：

```text
zero_metrics HTTP=400
{"error":"unsupported metrics field \"idle_helpers_reclaimed_total\""}
before last_heartbeat = 2026-12-03T20:17:59.598638Z, metrics = {}
after  last_heartbeat = 2026-12-03T20:17:59.598638Z, metrics = {}
```

日志保留实际 Agent 完整 JSON（含正常零值），不保存 Authorization header 或注册返回的 token。相同测试在最小修复后 `after.txt` exit 0：

| 生产发送路径的受控状态 | 回收累计数 | 普通暂停 | browser 暂停 | HTTP / PG |
| --- | ---: | ---: | ---: | --- |
| 1100 MiB，初始零值 | 0 | 0 | 0 | 200，心跳推进，完整指标相等 |
| 700 MiB | 3 | 0 | 1 | 200，心跳推进，完整指标相等 |
| 170 MiB | 5 | 1 | 1 | 200，心跳推进，完整指标相等 |
| 1100 MiB，恢复 | 5 | 0 | 0 | 200，心跳推进，完整指标相等 |

另外两个正例从真实 payload 派生：只删除新增两字段模拟旧 Agent；计数达到 1e9 上界。都返回 200、推进时间且库中指标逐项等于实际发送内容。20 个反例覆盖未知额外字段、负值、小数、超界、字符串/bool/null/数组/对象、溢出非有限数、NaN 语法、既有 CPU 上界、指标/请求体大小、缺 token、join token 冒用和错误 session；全部返回预期 400/401，`last_heartbeat`、status、完整 metrics 前后严格相等。

新测试若生产者未来新增无条件字段，字段会自然进入这里的完整请求；接收端遗漏会使第一条正例失败，不能再由两端各自维护小 fixture 蒙混通过。测试需要设置本地 `CONTROL_TEST_DATABASE_URL`，未配置时会明确 SKIP；本轮会记录实际执行次数，不能把 SKIP 计为通过。

## 注册、持续心跳与云生命周期

`TestAgentHeartbeatKeepsCloudWorkerHealthy` 使用真实 `Agent.Run`、Control HTTP/鉴权、PG 和 `reconcileAliyun`。测试将注册响应的心跳周期改为 1 秒以缩短等待，生产仍为 10 秒；只移动本 fixture 数据库的 heartbeat 时间至 44/46 秒前，不修改生产 SQL 的 45 秒阈值。SDK 的全部传输（含 endpoint discovery）由既有 fixture 拦截，真实云 API 调用数为零。

`cloud-final.txt` exit 0，实际三次心跳为 20:40:53.448039、20:40:54.449034、20:40:55.446854 UTC，均 HTTP 200、两指标持久化且时间递增。实际 sampler 第一轮尚无 CPU 差分，指标数 31，后两轮 33；不是删掉新增字段获得通过。每次新心跳和模拟 44 秒年龄时都保持 healthy=1、持久 drain reason 空、fake create/delete=0。停止 Agent 并关闭本地 HTTP listener 以排空请求后，模拟 46 秒年龄走原 `worker heartbeat lost` 路径，fake delete 恰为一次，重复 reconcile 仍复用同一个已完成 delete operation。此处的三次 1 秒周期与数据库时间偏移不是三次真实 45 秒墙钟观测。

保留三项先前失败，不计为通过：首次 `cloud.txt` exit 1 只留下 `FAIL`，不足以断言该次的具体失败原因；随后 `cloud-diagnostic.txt` exit 1 明确报 `/tmp/go-build...: no space left on device`，尚未进入测试。协调者安排所属 worker 释放可再生成构建空间后，`cloud-retry.txt` 真正运行并完成三次健康心跳、46 秒失联后一次删除，但第二次 reconcile 的额外原因断言失败。

该断言误以为 `cloud_instances.details.drain_reason` 会跨同步保存；基线 `upsertVisibleInstance` 用 `EXCLUDED.details` 刷新云端元数据，`drain_started` 和 `workers.spec.drain_reason` 才持久保存实际 drain 指令。已保留该初版测试 `cloud-first-executed_test.go` 及失败，最终仅把原因读取改为 `workers.spec`；健康、失联、实例身份、零 create 和 delete 幂等断言均保留。没有改动云产品代码，也没有把临时详情的基线行为外推成已观察到的生产现场报错。

## 前轮为何漏检

原 Agent `TestHelperMemoryPressureThresholdsAndHeartbeat` 将完整心跳送到 httptest stub，只检查输出字段。独立 PG 的 `TestPostgresSchedulingInvariants` 则手写 `active_tasks/cpu_percent/mem_total_mib` 三字段心跳；两者均未把真实生产者和接收校验连起来。前轮 14 项 PG 合同测试了真实数据库，但不等于真实 Agent 全 payload 心跳合同。另一个 renderer 端到端测试依赖额外 helper opt-in，未在该组合执行。

这次新增的两条持续回归只需根模块 Go 和独立 PG，无需 Chrome、native renderer 或完整 helper 包；它们分别覆盖完整 payload/拒绝不写入和真实 Run/云失联判定。没有为了通过删除生产指标、放开所有未知字段、延长失联超时或关闭自动回收。

## 原始记录、工具链与复现

原始记录目录（只属于本 worker）：
`/var/lib/orca/orca/workspaces/shen-scan/helper-idle-memory-fix/.cache/heartbeat-metrics-contract/`。

每个运行有 `<mode>.txt` 和 `<mode>.command.json`，包含实际 argv、UTC 时间、退出码、Go 版本、资源约束和独立本地 DSN。`baseline-control.go` 来自精确 fb9ad1f 的 `git show`，`baseline-producer_test.go` 保留首次失败探针。没有写独立 reviewer 的工作区或使用其 PG。

本轮根模块一律 `/var/lib/orca/.local/go/bin/go`（Go 1.25.3），`GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off`；未更改 go.mod/依赖、未重编无变化的 Go 1.26 helper。重 Go/PG 命令共用 `/tmp/shen-scan-heavy-build.lock`，`GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB`。独立 PG 16.2 在 loopback 40677、数据目录在本记录目录 `pgdata`；启动 `flock -o`，已检查 postmaster 没有继承构建锁。

复现时自建独立 PostgreSQL 并将 URL 指向自己的空测试数据库（测试自行创建/删除独立 schema），不要使用生产 DSN：

```sh
export GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export CONTROL_TEST_DATABASE_URL='postgres://orca@127.0.0.1:YOUR_OWN_PORT/postgres?sslmode=disable'
flock /tmp/shen-scan-heavy-build.lock /var/lib/orca/.local/go/bin/go test ./internal/agent -run '^TestAgentHeartbeatControlContract$' -count=1 -v -timeout=120s
flock /tmp/shen-scan-heavy-build.lock /var/lib/orca/.local/go/bin/go test ./internal/cloud -run '^TestAgentHeartbeatKeepsCloudWorkerHealthy$' -count=1 -v -timeout=120s
```

旧失败只需 overlay 替换接收校验文件，当前测试及生产者仍是真实路径；不会重置或改写作者分支：

```sh
HEARTBEAT_PROBE_DIR=$(mktemp -d /tmp/heartbeat-contract.XXXXXX)
git show fb9ad1f928bf05f4c2eaa03e813adefdb040e5a1:internal/control/agent.go > "$HEARTBEAT_PROBE_DIR/control-before.go"
python3 -c 'import json,pathlib,sys; d=pathlib.Path(sys.argv[1]); (d/"overlay.json").write_text(json.dumps({"Replace":{str(pathlib.Path.cwd()/"internal/control/agent.go"):str(d/"control-before.go")}}))' "$HEARTBEAT_PROBE_DIR"
flock /tmp/shen-scan-heavy-build.lock /var/lib/orca/.local/go/bin/go test -overlay "$HEARTBEAT_PROBE_DIR/overlay.json" ./internal/agent -run '^TestAgentHeartbeatControlContract$' -count=1 -v -timeout=120s
# 预期 exit 1，真实完整心跳 HTTP 400，而 PG 写入不发生。
```

必要回归与构建命令（沿用上面的 env 和自己的独立 PG）：

```sh
flock /tmp/shen-scan-heavy-build.lock /var/lib/orca/.local/go/bin/go test ./internal/control ./internal/agent ./internal/cloud -run '^Test(ValidateWorkerMetrics|PlatformAuthBoundaries|PostgresSchedulingInvariants|HeartbeatServiceHintAndNilClaimFallsBackToPort|HelperMemoryPressureThresholdsAndHeartbeat|RegistrationTimeoutReconcile)$' -count=1 -v -timeout=120s
flock /tmp/shen-scan-heavy-build.lock /var/lib/orca/.local/go/bin/go test -race ./internal/agent ./internal/cloud -run '^Test(AgentHeartbeatControlContract|AgentHeartbeatKeepsCloudWorkerHealthy)$' -count=1 -v -timeout=120s
mkdir -p "$HEARTBEAT_PROBE_DIR/bin"
flock /tmp/shen-scan-heavy-build.lock /var/lib/orca/.local/go/bin/go build -trimpath -o "$HEARTBEAT_PROBE_DIR/bin/agent" ./cmd/agent
flock /tmp/shen-scan-heavy-build.lock /var/lib/orca/.local/go/bin/go build -trimpath -o "$HEARTBEAT_PROBE_DIR/bin/server" ./cmd/server
```

实际结果如下；没有重跑无关 helper/native 或全仓套件：

| 记录前缀 | exit | 实际结果 |
| --- | ---: | --- |
| `before` | 1 | 精确旧产品的完整心跳 400；PG 不更新 |
| `after` | 0 | 1 顶层合同，6 个接受心跳、20 个拒绝且不写入用例 |
| `cloud` | 1 | 仅 `FAIL`，原始记录不足以确定具体原因 |
| `cloud-diagnostic` | 1 | 编译期间磁盘耗尽，未进入测试 |
| `cloud-retry` | 1 | 已实际运行；额外临时云详情持久性断言不符合基线行为 |
| `cloud-final` | 0 | 三次真实心跳健康，停止后超时删除一次，重复 reconcile 不重复删除 |
| `contracts` | 0 | 6 顶层：3 Control、2 Agent、1 cloud；全部执行，无 SKIP |
| `race` | 0 | 上述两个新增集成测试、20 拒绝用例，无 race / SKIP |
| `build-agent` / `build-server` | 0 / 0 | Go 1.25.3，本地构建 |
| `pg-init/start/check/stop` | 全 0 | 独立 PG，结束没有遗留测试 schema |

本地产物（非已部署包）：Agent SHA256 `57a6d4e2b0c2bae744c7a13fd8c4fbd74309f921b79441ff55602d2854a01809`；server SHA256 `c769a1c151080cf1e1b2651d10b41b0768ac28ed0ddc2559b08b94f186fcaea3`。实际 buildinfo、编译命令、版本和源码 SHA 分开记录在 `build-*.command.json`；来源靠固定源码及摘要核对，不声称 buildinfo 存在任何 VCS 字段。

空间恢复后的每个重命令前均记录实际剩余字节，使用共享锁串行运行。测试结束 Agent.Run 已返回、本地 HTTP fixtures 关闭；PG fast stop exit 0、postmaster.pid 消失、40677 不监听，已删除自己的数据/socket 目录，详见 `cleanup.json`。没有操作他人 PG、服务、共享 Go 缓存或原证据。

## 本轮完整变更列表

1. `internal/control/agent.go`：唯一产品改动，14 行新增 / 3 行删除。
2. `internal/agent/heartbeat_control_integration_test.go`：真实完整心跳、PG 更新、兼容与拒绝不污染的持续回归。
3. `internal/cloud/heartbeat_integration_test.go`：真实 Agent.Run 与云生命周期判定的持续回归。
4. `docs/validation/heartbeat-metrics-contract/REPORT.md`：本报告。

没有改 Agent 生产构造/发送/准入/取消、原 helper 缓存/生命周期、HTTP 事务与许可、目标 guard、cloud 生产逻辑、数据库 schema 或依赖。原始完整日志留在本轮 `.cache` 证据目录，没有把重复大日志追加入仓库。

## 生产证据及仍待验收

只读一手来源为协调者共享目录
`/var/lib/orca/.orca/bots/bot-4/.cache/tail-prod-evidence-20261203/deployment-helper-memory-fb9ad1f/`
的 `INCIDENT.md`、`lifecycle-audit.stdout`、`rollback-control.stdout`，读取时的时间/大小/SHA 记录在本轮 `production-sources.json`。

两台新版本节点各注册后 metrics 为空，约 51 秒后平台按 `worker heartbeat lost` 删除；窗口没有 CMS 抢占证据。原 journal 随释放丢失，尚无两节点真实 HTTP 400 原文。本地真实 HTTP/PG 已证明确定源码契约缺口，但不能把本地错误文字冒充已抓到的线上响应。

原运维已在 20:08–20:10 将 Control/canonical 回退至旧版本；同目录最终 `REPORT.md`（读取摘要见 `production-recovery-source.json`）记录 20:24 时 10 云+1 主控旧版 ready/维护，补位同 PID 有 102.7 秒、11 次 PG 心跳，回退后未再释放/补建。这仅证明旧包恢复稳定，第三台自动补位为 4GiB，不能当作本修复或真实 1.7GiB 验收，新版本三轮仍 0/3。

本 worker 没有生产访问、真实云创建/删除、扫描、push、PR、merge 或部署。候选必须交同一独立 reviewer 审核后再由协调者发布；真实新包持续心跳超过 45 秒窗口及原 1.7GiB/Chrome/生产 PG 的三轮 HTTP→browser→HTTP 仍由原运维验收。

版本配套边界：新 Control 兼容缺少两字段的旧 Agent；旧白名单 Control 仍拒绝发送两字段的新 Agent，因此只回退 Control 而保留新 Agent 不兼容。发布/回退由协调者及原运维按配套版本执行，注册成功或进程 active 不能替代真实持续心跳验收。
