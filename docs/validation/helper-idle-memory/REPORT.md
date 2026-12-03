# 工作项 47：闲置 helper 占用导致多分钟内存准入停滞

> 本文记录首轮 `4582ed9` 的实现与证据，原证据文件保持不变。独立审核发现 R1 采样屏障缺失及 R2 工具链说明错误；追加修正、准确新产物与命令见 [revision-2/REPORT.md](revision-2/REPORT.md)。下方复现段已修正工具链选择，首轮运行结果不冒充修订 2 验证。

## 候选与范围

- 起点（修改前工作区干净）：`df098a8af8f23f93a8c8d40a7d08a9efb4d2df87`，tree `aed09007fc6bbfe30584b8560cd376bdc5a74cde`。
- 独立本地分支：`yimingy72/helper-idle-memory-fix`。最终不可变提交 HEAD/tree 与干净状态随 worker_done 交付；可在该提交运行 `git rev-parse HEAD HEAD^{tree}` 核对，避免报告自嵌其自身提交哈希。
- 修改限于 Agent 的领取入口、helper 生命周期、取消检查与诊断，以及测试/本报告。完整文件清单见 `CHANGED_FILES.txt`。
- 未访问生产、未扫描公网、未 push/PR/merge/deploy、未改实例或 swap/drop_caches。生产资料仅读取协调者提供的已完成本地文件。未使用 PG 或改变任何他人服务。
- 结论是本地候选修复通过受控验证，**没有生产通过结论**。生产证明的是观测窗口内多分钟未领取，并非永久死锁。

## 根因和采样口径

Agent `claimAvailable` 先检查 browser，再检查普通任务。`canAdmitWork` 在已知 MemAvailable <256 MiB 时拒绝，browser 额外要求 >=768 MiB、CPU <75% 等。任务结束不会释放成功使用过的 `webProbes`（默认两槽）和单个 `fingerprints`。两个 web 进程各自保留 `cachedMatcher` 的 Wappalyzer CFF 引擎；fingerprint 主循环保留初始化后的 Fingers 等引擎。原来只有失败、取消、bundle/binary 切换或 Agent 退出才停止这些进程。

因此完成 HTTP → helper 空闲但继续驻留 → MemAvailable 低 → browser 不领取 → 无新动作释放闲置 helper。池容量虽有界，**缓存生命周期没有内存压力出口**。这解释了受控生产窗口和本地稳定低采样下的停滞；不能推断操作系统、Go runtime 或其他进程永远不会使内存恢复。

Linux Agent 的 `resourceSampler.run` 每秒读取 `/proc/meminfo` 的 **MemAvailable** 与 MemTotal，CPU 来自 `/proc/stat` 的差分；Agent RSS 是 `/proc/self/status` 的 VmRSS。tool tracker 从 `/proc/<pid>/stat` 的 starttime/RSS页数读取 helper RSS（以身份防 PID 重用），browser 指标递归计入其后代。它们不是 Go heap 采样，也不等同于系统可用内存。RSS 包括运行时、代码/共享页等，不能把所有 RSS 精确分配给某一个缓存。这里没有 Go heap profile 或全生命周期高频峰值数据。

### 已完成生产证据（只读）

`evidence/production-sources.json` 记录来源、文件 mtime、读取时间及 SHA256；读取前后大小/mtime 一致。两份 memory JSON 是无凭据的原始数值资料，其余快照只保留自有 fixture 的任务状态及所需数值指标，去除其他目标、实例及认证数据。

MemTotal 两段均 1736.906 MiB；单位下表均为 MiB，时间为 2026-12-03 UTC。

| 阶段 / 文件 | 35 个样本窗口 | MemAvailable | fingerprint RSS | web 两进程 RSS 合计 | Agent RSS | Chrome RSS |
|---|---|---:|---:|---:|---:|---:|
| 取消前 `canary-memory.json` | 18:05:51.723–18:06:25.912 | 173.074–198.125 | 499.430–536.070 | 446.398 | 96.480 | 0 |
| 取消后 `canary-memory-perpid.json` | 18:11:45.099–18:12:19.316 | 553.645–553.703 | 290.188 | 337.035 | 70.699 | 0 |

两段均为同一 Agent PID 43614、web PIDs 44124/44130、fingerprint PID 44140。取消后 RSS 下降，但依旧未达到 browser 768 MiB 门槛；**不能从这些样本判断下降是 GC、取消或其他原因造成**。536 MiB 只是取消前窗口的观测最大 fingerprint RSS，不是恒定值、Go 堆大小或生命周期峰值。更早 152–173 MiB 的快照也不能混入此 35 秒曲线。

自有 run `74775cc3-4fea-4916-afc1-b90f61f268ce` 的两个基础 HTTP attempt 1 在约 11.24/11.71 秒被接受为 completed（其 outcome 为 incomplete/coverage partial，browser 尚待执行，不能误称完整扫描成功）。18:05:52 快照两个 browser 都为 queued/attempt 0，距 18:03:12 创建约 160 秒；canary active_tasks=0、admission_paused=1、upload_queued_bytes=0、CPU≈2%。取消后的快照两个 browser 是 cancelled/attempt 0，基础 HTTP 保留 completed。取消后普通 admission_paused=0 与 MemAvailable≈545 MiB 一致，**不代表 browser 可领取**；这也说明新增 browser 专用内存原因指标的必要性。

## 最小修复与所有权

`helper_lifecycle.go` 在每轮 claim 前，仅当已知 MemAvailable < 原有 768 MiB 时运行一个有界回收遍历：

1. 非阻塞借出 web 池当前可用的槽，先收集、后停止、最后归还，避免反复取到同一已空槽。busy 借用者拥有的槽不在队列，绝不等待或碰它。槽对象和容量不变，下次请求沿原 `start` 惰性重建。
2. 非阻塞获取 fingerprint 请求使用的同一独占 token；请求、bundle 解析/初始化、读写 IPC 全程都持有它。获得 token 才能停止闲置 matcher，不清磁盘 bundle 缓存，不改变下载授权、0600 文件/私有目录与 digest 检查。
3. 停止复用原来的进程组 kill + Wait + tracker 释放及 web 私有目录清理。没有重试请求、转移任务或创造结果。只处理 Agent 自有 web/fingerprint；browser runtime 原有一分钟空闲清理仍保持不变。
4. 首轮有回收时仅让出一次领取轮；独立 R1 证明这不能阻止 `taskFinished` 在旧样本上立即重填。修订 2 已改为等待采样开始时间严格晚于回收完成，再返回当前领取轮；见修订报告。**不把回收 RSS 加到 MemAvailable、不手工打开准入**；领取仍使用全部原准入条件，调度/系统繁忙或资源仍不足时不承诺硬实时领取。

`idle_helpers_reclaimed_total` 心跳累计已回收进程数；`browser_memory_paused` 指示已知采样低于 browser 门槛；原 `mem_available_mib`、`admission_paused` 和进程计数继续提供原因。回收日志带数量、触发采样与门槛，仅实际回收时记录。

另在 fingerprint 获取 token 后补充已取消 ctx 检查，与 web 路径一致，防止取消与空槽同时 ready 时随机选中槽后仍启动/提交 IPC。这尤其保护回收后重新空闲的槽。

安全边界未动：256/768 MiB 和 CPU/连接/upload 门槛；HTTP 中央许可、固定目标 IP、SHA/CA；进程隔离与凭据环境白名单；Chrome 默认及 Obscura 显式选择；Nuclei 选择与执行；已执行响应的证据/上传事务合同。没有新调度层、后台 janitor 或每 helper timer。

代价：压力持续时会增加后续 SDK 冷初始化延迟，busy 流结束后也可能很快回收；这是释放可重建缓存的取舍。不是总 RSS 限制，也不能解决真实可用 RAM 不足、活跃任务峰值、CPU 忙或其他准入条件失败。browser helper 和 renderer 的额外生命周期峰值须部署验收覆盖。

## 失败 → 通过与测试边界

`validate.py before` 用 Go overlay 将三个修改过的原文件恢复到精确起点、隐藏新增生命周期文件，运行同一份新测试；无需移动分支或改他人工作区。`before.txt`：全 7607 条 Wappalyzer 语料热过后，web RSS 414.023 MiB + fingerprint 620.336 MiB = 1034.359 MiB；设置稳定 170 MiB 可用内存后连续 3 次 claim，仍有 3 个 helper，browser 领取 0，测试以预期断言失败（退出 1）。这证明代码缺少主动回收路径，不等于生产永久不恢复。

全语料来自锁定模块 `github.com/projectdiscovery/wappalyzergo@v0.2.96/fingerprints_data.json`（7607 apps、3,769,604 bytes、SHA256 `349c5bd2daf5cb3cbdf96c814bfc8caa14af1ffd81aaaee4f4c6e9361409fdcc`），另加一个确定命中的 fixture 规则；fingerprint 是真实构建 helper 的内嵌完整引擎语料。没有使用一条 mock 布尔值代替 helper 运行。

`focused.txt` 的连续三轮都真正执行双 HTTP helper、加载并运行 fingerprint、回收并 Wait、领取 browser、走 Agent browser IPC 与中央许可，再回到下一轮 HTTP。每轮新 PID、池仍 2/2，3 轮均有对应 browser attempt 1。结果为 **6 HTTP observations、3 browser observations/claims、15 个目标请求 = 15 次中央许可**，每个页面路径恰好一次；favicon 共 6 次；另 3 次是 browser 的本地请求。

最终全语料运行的实时 PID、RSS、真实 host MemAvailable 与回收时间线见 `evidence/focused.txt`。真实 Linux host 总内存为 3905.703 MiB。三轮热 helper 约 1 GiB，每轮回收 <0.1 秒（这是进程退出/后续受控采样领取的测试耗时，不是生产 SLA）。Agent 测试进程的 RSS 单独记录。host 可用内存实测在回收后上升，但共享机器有其他工作，不能把差值严格等同于释放 RSS。

重要合成边界：

- 没有将共享主机压到 1.7 GiB，未改变 cgroup/swap；Agent 本身读取 host `/proc/meminfo`，简单设置 cgroup 限额也不能忠实替代该采样。测试用锁保护的 sampler 输入 1736.906 MiB total、170/700/1100/1400 MiB available；真实 RSS/进程退出另行读取，不冒充系统实测可用内存。
- 本机 `local-capabilities.json` 返回 browser 不可用（需要 root helper + 非 root renderer 隔离 wrapper）。**没有放宽隔离以启动 Chrome**。多轮 browser 阶段使用真实独立 Python IPC 进程，经过实际 Agent runBrowserTask/身份检查/loopback admission/中央许可和一次 loopback HTTP；它不证明 Chrome 截图、DOM 或 1.7 GiB renderer 内存峰值。现有浏览器能力/选项/取消合同另做回归。
- Control 的领取/许可接口是本地 httptest，无真实租约数据库；任务 ID、attempt、每请求/观测计数均验证，不能替代部署端真实 Control 的持续领取验收。

`TestHelperMemoryPressureBusyCancelExitAndRaces` 使用独立 IPC 进程、实际触页的 8 MiB 分配、后代进程与文件门控。busy web 与 matcher 同时挂起时只回收另一个 idle web；取消 web 不影响 busy matcher；取消等待者不执行。4 个并发调用者与压力回收争用共 40 次，之后分别模拟 web/matcher 异常退出与重建。总计 49 个唯一 IPC 请求：46 成功、1 主动取消、2 退出，等待取消与空闲预取消请求均未发出；清理后无活的自有进程/后代、web 目录删除、tracker 为 0、池 2/2。该测试还以 `-race` 运行。

`TestHelperMemoryPressureThresholdsAndHeartbeat` 验证未知/768/1400 MiB 保持相同 PID，700 MiB 回收但仍拒绝 browser（普通任务仍可准入），170 MiB 即使所有 helper 已退出也持续拒绝，心跳确实报告该原因及累计回收 2；不虚构可用内存。

### 命令与退出码

全部构建/Go 测试均使用共享锁 `/tmp/shen-scan-heavy-build.lock`，`GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB`，按单命令释放锁。没有 PG。命令、开始/结束 UTC（包括等锁时间）与退出码保存在 `*.command.json`，完整测试输出 `*.txt`，退出码另有 `*.exit`。

| 命令（本地） | 退出码 | 结果 |
|---|---:|---|
| `sh deploy/build-web-helpers.sh`，输出至本工作区 `.cache/helper-idle-memory/bin` | 0 | 精确 main 的真实两个 helper；SHA256 见 helpers.sha256 |
| `python3 .../validate.py before`（full CFF） | 1（预期） | 原 main 缺失回收断言失败 |
| `python3 .../validate.py focused`（full CFF） | 0 | 三轮热语料/IPC、争用/退出、阈值/诊断 |
| `python3 .../validate.py race` | 0 | 新并发测试、真实 helper pool、进程组及采样回归，无 race 报告 |
| `python3 .../validate.py regression` | 0 | 62 个顶层用例通过、无 skip；含 9 个池/128 个请求共享 IP 许可、fingerprint 缓存权限、HTTP 边界与 browser 合同 |
| `python3 .../validate.py transactions` | 0 | 15 个顶层用例通过、无 skip；HTTP 许可、响应/批次提交、目标与 CA 合同 |
| `python3 .../validate.py switches` | 0 | 5 个顶层用例通过、无 skip；真实 helper 冻结 Nuclei 规则的 active/passive/both-disabled/rule-disabled 及 full HTTP 合同 |
| `python3 .../validate.py build-agent` | 0 | 构建候选 Agent，二进制 SHA256 见 binary-sha256.txt |
| `web-probe-worker --capabilities`（严格本地环境） | 0 | 正确报告本机浏览器隔离不可用，未伪装 ready |

### 本地复现

在候选根目录、已安装 Python3、Linux /proc、两套工具链及依赖缓存的环境运行。根模块测试/Agent 可用 Go 1.25.3，web 模块明确要求 Go >=1.26.0；`GOTOOLCHAIN=local` 不自动下载或切换。首轮实际 web 由 Go 1.26.0、fingerprint 由 Go 1.25.3 构建，先前“本次 Go 1.25.3”的笼统描述有误；修订 2 两个 helper 都明确使用缓存 Go 1.26.0，产物 SHA/buildinfo 分开记录。

```sh
export VALIDATION_GO=/var/lib/orca/.local/go/bin/go
export VALIDATION_HELPER_GO=/var/lib/orca/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/bin/go
export TEST_WEB_CFF_FILE=/var/lib/orca/go/pkg/mod/github.com/projectdiscovery/wappalyzergo@v0.2.96/fingerprints_data.json
python3 docs/validation/helper-idle-memory/validate.py build
python3 docs/validation/helper-idle-memory/validate.py build-agent
python3 docs/validation/helper-idle-memory/validate.py before
# before 的退出 1 是回归用例证明旧失败；继续执行候选验证。
python3 docs/validation/helper-idle-memory/validate.py focused
python3 docs/validation/helper-idle-memory/validate.py race
python3 docs/validation/helper-idle-memory/validate.py regression
python3 docs/validation/helper-idle-memory/validate.py transactions
python3 docs/validation/helper-idle-memory/validate.py switches
python3 docs/validation/helper-idle-memory/validate.py fence
python3 docs/validation/helper-idle-memory/validate.py review-fence
git diff --check
```

runner 禁止依赖下载（GOPROXY/GOSUMDB=off），修订 2 输出默认落本工作区 `.cache/helper-idle-memory-r2`（可用 HELPER_VALIDATION_OUTPUT 指定），不覆盖首轮 `.cache/helper-idle-memory`；TEST_WEB_CFF_FILE 不设则仅小 CFF fixture，不能冒称全语料验证。工具链路径须替换为验收机器已有的对应版本，runner 记录实际版本、路径、命令与各产物 SHA/buildinfo。helper 二进制路径由 runner 设置，测试临时 HTTP 服务和子进程均自行清理。首轮证据目录中的日志保留原结果；regression.txt 的 HTTP dump 中 CR 转为可见的字面 `\r` 便于文本审核，原始输出仍在 .cache/helper-idle-memory/regression.txt（原始 SHA256 `81da26a3a30c0c333b68ecf9a565c65c609f007607b5302e754df4efe3245f5a`），没有改变请求或响应测试的断言。

## 部署复验与回退边界（仅部署 worker 获准后执行）

1. 独立审核确认本候选精确 HEAD/tree 后，由生产 worker `ctx_def74cb32132` 按协调者授权构建/投放单 canary。记录 agent/helper/bundle SHA、版本、配置与总内存；本地 worker 不进行任何服务器操作。并行 Control TEST-NET 变更单独审查，不与本修复互作通过依据。
2. 仅自有 fixture、生产等价完整冻结语料，连续至少 3 轮 HTTP → browser → HTTP；**热态中途不重启、不清缓存、不取消 run 制造通过**。同时采每秒 MemAvailable、CPU、进程 PID/starttime/RSS、active_tasks、进程计数、upload backlog、两类 admission 指标、回收累计/日志，按 HTTP/browser 任务和请求 ID 对齐完整时间线。
3. 各轮须看到闲置 web/fingerprint 在低于 768 MiB 后退出、busy 请求继续完成、后续 HTTP 能重新初始化。只有实测 MemAvailable >=768、CPU<75%、连接/slot/upload 等均满足，才要求 browser 正常 attempt 1 领取并执行。建议验收：这些条件持续满足且有 queued browser 时 10 秒内推进；超过即失败调查，不归咎于 UI 或以一次冷启动通过替代。记录真实 Chrome 树 RSS/截图/DOM、完整响应与 favicon/重定向合同、Control 接受结果，验证任务/请求无重复或丢失。
4. 独立设置一个受控 busy 请求与闲置 peer 的压力场景，只取消自有指定任务；确认 peer 与后代清理、pool 计数、重新初始化。另验证内存仍不够时 browser 继续排队且原因可见，不能降低阈值或“强制试领”。不对不明归属的任务做取消。
5. 若 busy 被杀、中央许可或响应合同改变、重复/丢失、进程泄漏，或满足全部准入条件后仍无有界推进，停止扩散，由协调者决定回退 canary 的 Agent 到已知版本。此变更无 schema/缓存格式迁移，回退不要求删磁盘缓存；旧版本会恢复缺少压力回收的已知风险，不能被称为修复。资源始终不足或真实 renderer 峰值不适配时，保留安全拒绝并报告，不扩容、不改 swap、不绕过隔离或最低内存线。
