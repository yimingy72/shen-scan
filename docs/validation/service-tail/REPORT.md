# Service 尾部、HTTP incomplete 与准入验证

日期：2026-12-03。工作项 47。本阶段仅做本地修复和离线验证；未推送、创建 PR、部署、改变生产状态或恢复已取消扫描。独立审核与发布由协调者安排。

## 基线与交付范围

开始时既有工作区干净，旧分支 `yimingy72/scan-strategy-tail-fix` 保留在 `162237cd7526e6543a9ae9ad64f3df14c8daf0be`；旧提交和证据未覆盖。重新 fetch 后 main 仍是 `49d1d8779c144e63f0ad2f6a33d855f2a4268654`，tree `ef97aa3303b7870b8c63966764c0be47ddac66e7`。新分支为 `yimingy72/service-tail-dispatch-fix`。

已实现的三个本地提交：

| 主题 | 完整 commit | tree |
|---|---|---|
| CDP 空响应体 | `3a1beeb465927e4c3187586c386dd7b2d8723e29` | `7afeb81581af06661857369bd4edd31ec9c5576e` |
| 流式服务预算与批次估计 | `30f7b4059431cfd79b645f94cd62b4004ab31fc1` | `41922d6331e0f84c01d934cc15e16d4f334c042a` |
| HTTP 报告契约和失败证据 | `91d1a216710e8cee26102e4e702ec1b1d030c0b5` | `0dd004fd6a9864e2e931e9a3d26e6d5d88e41e83` |

上表标识实现快照；本报告及证据随后单独提交。相对上述最新 main 的完整路径见 [FILE_LIST.txt](FILE_LIST.txt)，证据来源、校验和、验证范围及复现命令见 [evidence/manifest.json](evidence/manifest.json)。没有改 Nuclei PoC/执行策略。`web/src/api.ts` 仅增加 `PortResult.service_state`、`PortResult.service_reason` 两个可选字段，未包含认证候选 `c01fe2f`，供协调者与认证分支整合。

## 已证实的生产原因与边界

生产统计由独立只读 worker 提供，本 worker 未重复 SSH/生产查询。来源为 `/var/lib/orca/.orca/bots/bot-4/.cache/tail-prod-evidence-20261203/REPORT.md` 及其中列出的 CSV；该 worker 校验了全部 6,579 个任务、两 IP 跨运行的 851 个 service，并完成 14 项完整性检查。以下生产数字与后面的离线夹具分开解释。

复扫运行 4,816.095 秒后取消，3,000/3,071 完成。剩余 62 个 service 从未领取，attempt=0、first_started_at=NULL；另 8 个 service 取消时只执行了 6.521–20.376 秒，一个 HTTP 只执行了 6.149 秒，全部 attempt1。尾部九任务没有上传失败，取消后均确认停止、释放配额。不存在这九个同 attempt 挂了 80 分钟的证据。

| 生产目标 | 开放端口 / 已选服务端口 | service 任务 | 完成批次耗时 | 解释 |
|---|---:|---:|---|---|
| `.85` | 2,744 / 989 | 220 | 4 端口中位 26.975s；5 端口中位 53.364s | 第 19 个正端口批次使累计 989→1,058；此时 989 已派发，之后的 64 上限无法撤回旧工作 |
| `.3` | 868 / 868 | 261 | 2/3/4 端口中位 27.519/26.865/27.155s | 始终低于 1,024 阈值；必须保持真实覆盖，同时减少小批次浪费 |

旧运行 `.3` 的 27 个 32 端口批次确实超时，864 个端口未完成；恢复大批量会损失覆盖。新运行两目标的 service 没有超时重试循环。早中期也不能全部用单目标四槽解释：11:20 全局 772 个 service 从未领取、仅持有 2 个；11:40 为 517/3；12:00 为 289/6。跨阶段竞争、资源准入及早期长 HTTP 占位共同影响等待，但缺少每次领取被拒及资源时序，不能精确分摊全部 80 分钟。

单独成立的上传问题：此前六个基础 HTTP 对永久 422 `HTTP observation URL is outside assigned entry` 共重试 3,265 次，每任务失败窗口约 1,210–1,239 秒，直到 21 分钟上限，六 attempt 合计占位 7,562.384 task-seconds；11 个 browser 共 271 次 `browser result identity or request count mismatch`，直到 35 秒上限。它们不是取消时的九个租约。拒绝的原始 body 未持久化，不能宣称恢复了六个 URL 或确定了 11 个 browser 的具体错误字段；下面的本地契约反例证明可发生的实现缺陷，不将其冒充历史逐任务归因。

## 修改行为

### 发现流、服务预算与任务收尾

`target_policy.go` 在目标的任何端口分片仍 queued/leased 时，仅允许固定优先集合进入早期服务派发：22 个常见 Web 端口及 26 个服务端口，且受配置的洪泛上限约束。任意早到噪声端口不能消耗晚到常见端口的预算。最后一个分片终结后，再从全部已接受凭证统一选择：普通目标仍全选（最多历史上限 1,024），洪泛目标默认最多 64。

`derivePortTasks` 按每条凭证的原来源 payload 校验范围，并跨分片汇总、通过稳定 `run/target/port/profile` 绑定去重。`finalizeRun` 在完成、失败释放、恢复耗尽路径补派终结目标的剩余工作；有其它分片待执行时继续等待，已取消 run 不补派。已经领取/执行/重试的批次不改范围，重复上传不重复占预算。

全部开放端口和来源凭证保留。端口 API/UI 增加等待发现、排队/执行、取消/失败、预算未执行的明确状态和原因；不为未运行端口制造成功、关闭或服务观察。服务执行后的 `unknown/complete` 仍只代表执行完整而未识别协议。

### 低于阈值的密集目标

`adaptive.go` 原来用每批耗时除端口数估计服务成本，并平滑后向下取整。实际静默 3 与 4 端口共享约一轮等待，5 端口需要约两轮；原算法既可能长期只装 3 个端口，也可能在恢复时装入 5 个，使下一批进入第二轮。

现在只对健康 `nmap-light-v1` 样本按四槽波次估计，使用整数整轮预算；一轮本身超目标仍保守缩小。失败/不完整样本不提供健康成本，保留原有逐步缩批，反复失败仍降到 1。冷启动 12、硬上限 16、目标 30s、Nmap 60s、任务 90s、单目标 service_jobs=4、web_jobs=4、重试和速率边界均不变。状态 API 与实际派发共用同一估计。

这只是实测支持的成本模型，不是 TCP 连接或 Nmap 内部并发的硬保证，也没有增加作业并发。跨目标的历史混合、探针差异、网络和资源争用仍可能使估计偏差，失败回退及明确覆盖结果继续必要。

### HTTP 与 browser 契约

1. httpx `Probe=true` 让失败结果也进入 OnResult。核对固定版本依赖中的 runner，该开关改变失败结果输出，不改变请求生成、协议顺序、重试或预算。拒绝连接/超时现在保留底层原因；本地失败夹具各只有一次请求尝试，不生成状态码、技术命中或派生 PoC。
2. full-profile 结果接收与 Agent 已有采集授权对齐：仅同主机同端口或 HTTP:80→HTTPS:443；固定 IP、原始 InputURL、响应和跳转链都保留。显式 URL 升级需要原始尝试、正确 Location、相邻 attempt 和 redirect 索引/状态，拒绝缺失或伪造链、跨主机、任意端口和 HTTPS 降级。隐式 IP:port 本就没有指定协议，实际 SDK 可能直接先确认同端口 TLS，或在连接失败/明文 400 后确认 TLS；该已有合约单独测试，不能强加不存在的 HTTP 重定向。中央许可继续按原任务端口收费，固定 IP 共享预算不变。
3. 浏览器逻辑请求和中央许可授予分开计数。一个逻辑请求许可过期可再次领取，因此 `requests=1`、grants=2 合法。Agent 统计收到确认的许可，加上前 attempt 已用额度，写入可选 `permit_grants`；helper 提供的该字段被覆盖。Control 要求新字段精确等于数据库累计许可且不超过 96，身份、父观察、SHA、固定来源及逻辑请求上限保持校验。旧结果不带字段时保留兼容校验；新结果不通过抬高 requests 伪造预算一致。
4. 接收基础 HTTP 完成时，先执行 browser 适用性收尾，再汇总最终观察的 outcome/coverage。跨源跳转所致 not_applicable 可以让原本完整的父观察和任务一致，但已有真实基础错误仍保持 partial/incomplete。
5. 固定报告的 400/413/422 终止相同无效内容的重试；408/409/429、5xx、网络暂态仍按原上下文和租约边界重试。永久拒绝保留状态、服务端原因、batch_seq、条数和 items SHA256（完成拒绝保留 last_batch_seq），取消并等待执行器退出后以不可重试失败释放。未通过校验的原始内容仍不作为合法资产入库；任务不会标成成功，既有历史记录不删除。

浏览器中央许可已提交但响应丢失时，Agent 无法证明收到的许可数；精确匹配会安全拒绝并留下可审计失败，不补造计数。当前补丁不实现新的中央计数恢复协议。

### CDP 空体

`browser.go:browserFulfill` 传 nil `[]byte` 给 Rod 时，真实 JSON 序列化为 `body:null`，CDP binary 字段要求 base64 字符串。只将 nil 转为空切片，生成 `body:""`。空 seed、HEAD、204、显式空体、UTF-8、非 UTF-8 二进制均验证了实际 Rod 调用的线协议和原始字节，不吞异常、不改 complete 判定。没有改浏览器隔离或跨源策略。

## 离线反例和改善量

基线通过 Go `-overlay` 使用 main 的生产源码运行新回归测试，不 reset 工作区。测试与新可选协议字段保留以便编译；因此浏览器兼容比较并非逐字节重建旧发布包。旧失败输出见 evidence 中的 baseline 文件。

| 夹具 | 旧代码 | 修复后 | 覆盖含义 |
|---|---|---|---|
| 32 条一批，先 2,048 噪声端口、后 443/8443 | 2,050 凭证，选 1,024，86 service，晚到优先端口 0 | 2,050 凭证，选 64，冷启动 6 service，晚到优先端口 2 | 剩余 1,986 明确未执行，不删端口 |
| 热历史：32 份 3 端口/27s，发现 868 | 868 端口、290 service | 868 端口、217 service，实际 API 领取/上传/完成全部结束 | 保留 100% 端口执行范围，减少 73 个进程/任务，约 25.2% |
| 相同热历史，洪泛 2,050 | 上限跨越过晚 | 64 端点、16 service | 没有借冷启动大批估计效果 |
| 普通 42 / 密集 868，冷启动 | 本次反例不要求两者旧失败 | 全覆盖，分别 4 / 73 service | 冷启动计数不能替代热历史结论 |
| 两分片并发、批序 1/0/2/2、配置 cap=8 | 旧算法会早花预算 | 1,204 唯一正端口、选 8，晚到 80/443/8080/8443 保留 | 跨阈值、乱序、重放和最后分片收尾 |
| 422 batch / complete | 每例 2.5s 观察窗口重试 3 次直至 context deadline | 只拒绝 1 次，带原因与停止证据释放 | 不是提高 21m/35s 上限 |
| 正确 full HTTP 升级报告 | PG 返回 outside assigned entry 422 | 正确链 200，缺失链 422；checkpoint/重放/暂停/旧 attempt 栅栏仍有效 | 保留原分配输入与升级结果 |
| 跨源 browser 不适用 | observation complete，task partial | PG 最终一致；真实 base error 不变 | 修复汇总时序，不补假内容 |
| browser 许可真实过期重取 | 旧契约混淆逻辑数与累计数 | 逻辑 1，累计 2；已有 5 时累计 7；取消待授予时无终态观察 | 身份/错误/旧结果兼容不丢失 |
| 空体 CDP / HTTP 底层失败 | null binary 失败 / OnResult 缺失 | 空 base64 / 原始连接拒绝或超时原因 | 仅修契约和可观测性 |

真实 PostgreSQL 并发领取另验证：同目标最多 4 个 service lease，另一正常目标在其之后立即轮转获得服务，额外节点不能领取第五个；取消后全部额度释放。失败/恢复耗尽的源分片保留已接受正端口并完成补派；取消 run 不补派。没有用删除工作或降低内存门槛换取完成。

### 真实本机 Nmap

使用临时解包的 Ubuntu Nmap 7.80 及原 probes 数据，未安装系统包。可复现脚本为 [nmap_fixture.py](nmap_fixture.py)，只监听/扫描 127.0.0.1；真实输出见 [nmap-real.json](evidence/nmap-real.json)。

| 受控服务 | 实测秒 | TCP 接受次数 | 整体峰值 live 连接 | XML 端口数 |
|---|---:|---:|---:|---:|
| 4 个立即 SSH banner | 0.429 | 8 | 4 | 4/4 |
| 3 个接收但静默 | 26.456 | 15 | 3 | 3/3 |
| 4 个接收但静默 | 26.474 | 20 | 4 | 4/4 |
| 5 个接收但静默 | 52.521 | 25 | 5 | 5/5 |
| 2 快 SSH + 2 静默 | 26.480 | 14 | 4 | 4/4 |
| 4 静默，仅 Nmap host-timeout=2s | 6.468 | 8 | 4 | 0/4 |

5 端口整体峰值为 5，包含 TCP 扫描/识别阶段，所以不把 `--max-parallelism 4` 宣称为所有网络连接的硬上限。前五例证明这一受控条件下的耗时波次和完整端口返回；静默端口未识别协议，不能算 identified。

最后一例证明 Nmap 自身 host-timeout 不等价于精确墙钟截止。独立 Agent 实际执行同类四静默端口，在自己的 2s deadline 于 **2.003s** 结束并产生四条明确 timeout/incomplete。另有真实受控 shell 子进程夹具，200ms 截止和100ms取消约201/101ms结束，保留已解析阳性，子进程无法在1.2s后写标记；该 shell 夹具不是 Nmap 性能基准。

868 热历史从290批降217批后，若四作业槽持续可用且每批为上述静默成本，整批排波的算术估计从约 `ceil(290/4)×26.456=1931s` 到 `ceil(217/4)×26.474=1456s`。这是排除其它阶段、资源等待、重试的模型，不是生产实扫耗时。每个静默端口本机仍约5次TCP接受，总端口工作量未削减；主要减少进程/任务及空闲的第四识别槽。与生产实际261批比较，217批为约16.9%的任务数下降，不能将离线290→217冒充线上测量。

## HTTP incomplete 和内存的解释

复扫基础 HTTP 完成 1,805：1,605 无响应且只存 OnResult 缺失、187 有响应但 partial、13 observation complete，其中5的 task仍incomplete。原始错误不足以把1,605全部认定为正常非Web或连接拒绝；其中还包含已识别HTTP端点。新诊断只保证今后的底层原因可见，不追溯篡改旧结果。

194 个 browser 中63 complete=true，但仅47 task processed；另外16继承基础阶段缺口，131 browser确有不完整。unsupported DOM operation、invalid selector已是not_applicable，不当执行失败。outside_fixed_origin是固定来源策略阻止；本地 admission 503不是目标HTTP503，更不能仅凭短语判断为RAM拒绝。上述错误不会因本补丁统一变为processed。

节点快照 admission_paused=0 不代表扫描全程没有资源压力，也不代表 browser 的768MiB门槛已满足。独立 worker 读到十云节点历史最低可用71–152MiB，但没有带时标曲线，无法回推各分钟等待。17次执行前资源退回中13次在主控。当前63–82MiB常驻是web-probe辅助进程，采样时Chrome实际为0，不作为Chrome RSS。普通256MiB/browser768MiB、CPU阈值、隔离、SSRF、身份/TLS/SHA、HTTP许可速率和总预算均保持。

## 实际验证与复现

统一重型命令前缀：`flock /tmp/shen-scan-heavy-build.lock env GOTOOLCHAIN=local GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB`。根模块 Go 1.25.0，helper Go 1.26.0；数据库为独立本机 PostgreSQL 16.2，127.0.0.1:15448，测试各用独立 schema。验证结束后仅停止本任务 `/tmp/service-tail-validation/pg` 集群，保留数据供审核；复现前需启动该本机测试库。前端 Node 22.23.5。未运行全仓所有模块构建、真实 Nuclei 或公网扫描。

| 真正执行的检查 | 结果 |
|---|---|
| `go test ./internal/control -count=1 -timeout=3m`，设置 `CONTROL_TEST_DATABASE_URL` | PASS，52.905s；数据库用例实际执行 |
| `go test ./internal/agent`，设置 `TEST_WEB_PROBE_BINARY`，同轮共享包 `webevidence/httpadmission` | 各包 PASS，Agent 71.540s；该轮 control 曾因新夹具字段名编译失败，已由上行完整重跑修复，未将组合命令写作通过 |
| 后续报告摘要改动后的 Agent 上传/续许可/取消定向测试 | PASS，5.072s |
| helper `TestFull* / TestBrowserFulfillEmptyAndBinaryBodies / TestBrowserIsolationUnavailable` | PASS，4.317s |
| 真 Nmap Agent HTTP/静默截止两例 | PASS，8.453s；HTTP识别nginx，四静默端口明确超时 |
| `go build ./cmd/server ./cmd/agent`；helper `go build` | exit 0 |
| `go vet ./internal/control ./internal/agent ./internal/webevidence ./internal/httpadmission` | exit 0 |
| `npm ci --no-audit --no-fund`、`npm run build` | exit 0；有现存大chunk提示 |
| `git diff --check` | exit 0 |

主要失败反例与通过输出已收入 evidence；manifest记录截取来源及完整源日志hash。开发过程中修正了夹具的数据库变量名、必填derived_key、Worker启用顺序、PG多语句参数、观察/任务coverage区分和取消fixture未读请求体的阻塞，并更新了受批次模型改变影响的旧预期；没有将跳过、编译失败或中断的测试计作通过。

复现示例（工具路径、环境及各验证范围的复现命令见 manifest；历史 shell 调用未逐字记录的，不当作原始命令转录）：

```sh
CONTROL_TEST_DATABASE_URL=postgres://orca@127.0.0.1:15448/postgres?sslmode=disable \
  go test ./internal/control -run 'TestServiceTail|TestAdaptiveService|TestPostgresHTTPFull|TestPostgresHTTPFailure|TestPostgresBrowser' -count=1 -v
go test ./internal/agent -run 'TestReportingPermanentRejection|TestBatchRetry|TestBrowserRenewedPermits|TestNmapTailDeadline' -count=1 -v
SCAN_NMAP_INTEGRATION=1 go test ./internal/agent -run 'TestNmapLoopbackHTTP|TestNmapRealSilentDeadline' -count=1 -v
python3 docs/validation/service-tail/nmap_fixture.py --nmap /path/to/nmap --output /tmp/nmap-real.json
```

本机没有项目要求的 root-owned 隔离浏览器 launcher 权限，因此 CDP 验证是实际 Rod 序列化边界测试，没有宣称完整隔离 Chrome 渲染集成通过。没有绕过隔离启动浏览器。该项留给审核后受控部署环境小范围验证。

## 发布与小范围复测方案（尚未执行）

1. 独立审核上述实现快照、失败反例与兼容路径，协调者整合认证分支的两可选字段后再发布。先更新 Control 接收新可选字段，再按原签名/哈希/TLS流程滚动 Agent+helper；旧Agent可继续上报旧结构，新Agent不要先于旧Control依赖分离计数。
2. 保持池大小、内存/CPU底线、服务并发、Web许可、Nmap/任务超时和全部安全配置。只新建受控目标的小运行，不恢复本次两个已取消运行，不迁移或裁撤已有派发任务。此补丁也不会撤销旧运行已经派出的989个端点。
3. 使用普通HTTP/SSH、868个已知端口的受控密集目标、跨阈值洪泛流以及少数慢/不可达目标。先核对节点Nmap版本，再记录每批大小、分片结束时间、派发/领取/完成、许可和重试、未知原因与覆盖。普通目标所有接受正端口应被选择；洪泛已选≤配置上限，晚到常见端口保留；其它目标持续有进展。
4. 记录带时标的 ordinary/browser准入、CPU/RAM、工具进程树RSS、service_jobs/web_jobs持有、HTTP执行/上传阶段。确认不存在同一永久422重复上传至21m/35s；正确升级与许可续取结果被接受，正确安全拒绝以失败结束且保留摘要。不要以提高完成百分比替代逐阶段覆盖检查。
5. 在原隔离Chrome环境验证空seed、HEAD/204、非空二进制资源与UTF-8页面，保留请求/响应和截图证据，确认CDP空体错误消失且策略拒绝仍明确。取消一次受控慢任务，确认进程退出后额度释放。
6. 回退时恢复原完整bundle，停止新增验证工作并按现有确认停止流程处理在途任务；不删阳性凭证、不改旧任务范围。普通目标任意端口的识别会延期到最后分片结束，这是明确的延迟取舍；跨阈值前只能判定优先端口。并行波次模型、全局阶段竞争、未确认授予计数和其余浏览器资源/主动规则缺口仍需受控实测，不能承诺复扫在某一固定分钟内结束。
