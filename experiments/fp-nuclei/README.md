# 指纹与 Nuclei 重构实验战报

保留 **1B：按产品绑定分桶的隔离 CLI 聚类批处理**，已删除 1A SDK worker、独立 module、依赖清单及驱动器中的 SDK 执行路径。下文分别保留 Stage A 微基准与合入 Phase 0 后的官方验证，微基准收益不等于官方端到端收益；10× Keep 结论须经独立 Kill Gate。

**最新退修：** Prompt 4 Round-3 确认 B1/B2 均已修复，并对固定提交 `433694d` 提出 B3：私有工作目录能力探测未先解析相对 Nuclei 路径。本次与两条执行路径统一调用 `filepath.Abs`，补充相对路径、凭据及私有目录回归；详见 [B3 修复与验证](b3-fix.md)。此前的来源证据只读缓存与逐模板 Soft-404 证明分别见 [B2](b2-fix.md)、[B1](b1-fix.md)。下文官方性能及 Stage B 全模块记录属于 R1 固定提交，本轮仅运行 Agent race，官方基准与全模块验收留给 Round-4 独立复验。

## Stage B：官方瓶颈定位

合入 Phase 0 后的首次原样官方运行及独立 diff 均返回 PASS：总耗时 **48.163 s**，HTTP 墙钟跨度 **46.897 s**，HTTP 累计任务 work **65.735 s**；相对黄金分别为 **1.106× / 1.024×**，指纹请求仍是 **210**。核心 HTTP、漏洞正例、端口与 DOM+指纹一致率均为 **100%**，安全版本 **1 次实际探测 / 0 误报**，三张截图摘要一致，安全违规与未准入请求均为零。该结果没有达到性能目标。

83 个 HTTP 任务中，82 个显式关闭主动识别，只有一个入口执行主动规则；因而 Stage A 的主动路径合并与聚类微基准没有对应的大规模重复工作可消除。请求可分解为 **165 次基础导航/favicon + 45 次主动探测**，另有 2 次 Nuclei、6 次浏览器资源和 16 次服务探测 HTTP。没有将不同 URL 的 favicon 请求伪称相同 GET，也没有把不同 IP 上相似页面当成相同目标。

所有 **83 个独立入口**至少各需一次可信响应验证；无同请求身份的既有响应时，请求下界 **83** 已高于 210 次下降 70% 所需的 **63** 次。仅删除所有额外请求的理论上限为 **60.48%**，不能通过跳过未知入口、减少采样、放宽缓存身份或绕过 permit 达成 70%。这与真实响应微缓存可消除的同身份重复请求是两个不同边界。

首次报告的 port/service 末次完成分别为 **33.402 / 37.063 s**，HTTP 末次完成为 **48.146 s**，service 完成后的 HTTP 尾段为 **11.084 s**。阶段重叠，work 包含租约、IPC 排队与准入等待；报告没有单任务时间线，不能将跨度相减宣称为精确 CPU 或上游等待归因。慢目标的 3 s / 5 s 响应、导航/favicon 顺序与仅两个 probe 槽共同影响尾段；没有缩短既有超时来掩盖慢目标。官方的两项 PoC 也不具备 32 模板微基准的聚类摊销规模。

据此只优化真实的 helper 成本：HTTP worker 使用同一 HTTP 资源与身份，停止编译从未调用的服务规则；FPHub 在保留逐源 matcher 的前提下使用已有必要条件索引；Goby 使用有界前缀候选过滤，原始布尔表达式仍作最终判断，负匹配、取反和空特征均保守保留。索引不会根据产品缺失推断其余路径不存在。

受控完整嵌入规则剖析（Go 1.25.3、GOMAXPROCS=1、相同 80 页与内存策略、无网络）如下，计时包含规则装载但不包含编译器：

| 实现 | 初始化 | 80 页匹配 | 合计 | 采样时堆占用 | 结果数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 原 HTTP helper，含未使用服务规则 | 6.058 s | 3.865 s | 9.922 s | 390 MiB | 240 |
| HTTP-only | 1.624 s | 2.168 s | 3.791 s | 217 MiB | 240 |
| HTTP-only + FPHub 索引 | 1.538 s | 1.531 s | 3.069 s | 215 MiB | 240 |
| 再加有界 Goby 前缀过滤 | 1.607 s | 1.007 s | 2.615 s | 216 MiB | 240 |

合计为 **3.79×**，匹配循环为 **3.84×**；这里的堆采样不是进程峰值 RSS。逐源差分另行核对匹配次序、详情、favicon、URL/query 作用域、重叠关键词、布尔负条件与并发只读访问。尝试过的 Goby 全特征稠密自动机将堆占用推至 **448 MiB**，冷作用域总收益仅 **12.7%**，已删除该方案，未保留可选分支或依赖。

可移植剖析命令（独立模块内执行，输出目录自行选择）：

```sh
FP_PROFILE=1 FP_HTTP_ONLY=1 GOMAXPROCS=1 go test -p 1 -run '^TestPassivePipelineProfile$' -v .
GOMAXPROCS=1 go test -race -p 1 ./... github.com/chainreactors/fingers/fingerprinthub
```

## Stage B：最终官方验收

在协调者明确确认其他轨道暂停重负载后，连续执行 fresh 根模块 race、原样官方 runner 与独立 diff；结束后立即交还窗口。官方报告 `complete=true`，137 个任务全部 completed，runner 与独立 diff 均退出 0，**Slop Meter PASS；10× Keep 阈值未达到**。

| 官方指标 | 黄金 | 本分支最终 | 官方 diff |
| --- | ---: | ---: | ---: |
| 端到端 | 53.289 s | 34.642 s | 1.538× |
| port 跨度 | 29.367 s | 26.124 s | 1.124× |
| service 跨度 | 20.167 s | 19.818 s | 1.018× |
| HTTP 跨度 | 48.016 s | 33.236 s | 1.445× |
| browser/screenshot 跨度 | 11.951 s | 14.714 s | 0.812× |
| Nuclei 跨度 | 1.411 s | 0.969 s | 1.457× |
| PG 写事务 | 1,268 | 1,125 | 减少 11.28% |
| 全部 HTTP 请求 | 234 | 234 | 减少 0% |
| 指纹请求 | 210 | 210 | 减少 0% |
| Nuclei 请求 | 2 | 2 | 减少 0% |
| renderer 峰值采样 RSS | 906,648 KiB | 923,584 KiB | 增加 1.87% |
| 截图字节 | 255,805 | 255,805 | 变化 0% |

所有结果身份集合与黄金一致：1,133 个端口、172 个服务记录、75 个产品/版本身份、22 个核心 HTTP 入口、1 个真实 PoC 正例、3 个 DOM 文本与 3 张截图摘要。端口、核心 HTTP、PoC、DOM 与 DOM+指纹一致率均为 **100%**；安全版本仍实际探测一次，**零误报**。八次目标守卫负例和一次 HTTPS 防降级检查通过，全部安全违规与未准入请求为 **0**。最大实际 IP grant 仍为 **10/s**，收到报文窗口峰值为 **11/s**，遵循原有 500 ms 有效期合同，没有将它误报为严格 wire ≤10/s。

最终 HTTP 累计 work 为 **49.660 s**，相对同工具链首次运行的 65.735 s 减少 **24.45%**；HTTP 跨度相对首次减少 **29.13%**，总耗时减少 **28.07%**。这是本分支本次安静窗口的整体结果，未将微基准加速倍数相加，也没有将所有调度差异归因于单一 matcher。HTTP 末次完成为 34.587 s，service 为 30.084 s，尾段为 **4.504 s**。主优化前后均未修改 port/service 实现，它们最终仍占据 **26.124 / 19.818 s** 的跨度；要进入总耗时 ≤**5.329 s** 的 10× 预算，必须继续联合优化上游、调度和浏览器并重验。阶段重叠，不能把这些跨度视为已经识别出的不可变串行份额。

指纹请求下降 70%、HTTP 5–10×、官方 PoC 10×、联合 8× 与总 10× 均未达标；浏览器跨度与 RSS 本次还高于黄金，不能隐藏。保留达到受控与首次官方对照收益的组件供独立 Kill Gate 审核，不宣告整体 Keep。首次与最终运行使用任务指定的 Go **1.25.3**，黄金记录为 Go **1.27.4**；两次本分支对照的工具链相同，官方跨版本比值包含该边界。web helper 同为 Go 1.26.0、Nuclei 3.11.1、Chrome 158，规则 bundle、font 与 fixture 摘要保持相同。

完整数值、原始报告摘要、工具边界与集合一致性在 [official-results.json](official-results.json)，完整裁判文本在 [official-diff.txt](official-diff.txt)。官方标志仍为 `version_pruning_supported=false`、`os_firewall_isolation_verified=false`、`masscan_pcap_benchmarked=false`：安全版本确实发包，受控 Chrome 测试 IPC 不证明生产 UID/firewall 隔离，connect/native service 适配器不证明 Masscan/Nmap 生产吞吐。

可移植官方复现命令；通过 PATH 或 runner 文档中的 `SHEN_*` 环境变量提供要求的 Go、Chrome、Nuclei 与 PostgreSQL：

```sh
GOMAXPROCS=1 GOTOOLCHAIN=local GOFLAGS=-p=1 WEB_SCREENSHOT_ENGINE=chrome bench/run_benchmark.sh
GOMAXPROCS=1 go run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json
```

## Stage B：全模块 race 与宿主边界

```sh
# 根模块；独立临时 PG，启用真实双 helper、checker 与 Nuclei 两种测试变量
GOMAXPROCS=1 go test -race -p 1 -json -count=1 ./...

# 指纹模块及其新增差分测试所在的既有 SDK 包
(cd cmd/fingerprint-worker && GOMAXPROCS=1 go test -race -p 1 -json ./... github.com/chainreactors/fingers/fingerprinthub)

# 未修改的浏览器模块，使用其要求的独立 Go 工具链
(cd cmd/web-probe-worker && GOMAXPROCS=1 go test -race -p 1 -json ./...)
```

| 验证 | 通过测试/子测试事件 | 失败事件 | skip | 结果 |
| --- | ---: | ---: | ---: | --- |
| 根模块 fresh 全量 | 913 | 0 | 16 | PASS，全部有测试的包通过 |
| 指纹全量与 SDK 差分包 | 135 | 0 | 4 | PASS |
| web 全量 | 134 | 17 | 10 | FAIL，既有非特权宿主隔离运行环境缺失 |

根模块用 **Go 1.25.3**，Agent/Control 包分别 **134.414 / 132.059 s**。指纹主包 **208.655 s**，额外 FPHub 差分包 **6.685 s**。全部使用 GOTOOLCHAIN=local、GOMEMLIMIT=512MiB、单编译并发；原始日志中没有 race 报告。root 的 16 项 skip 为未提供外部档案、真实 Nmap、额外 UI/浏览器证据与跨版本冻结素材等；FP 四项为显式 opt-in 的语料/性能场景，其中 passive profile 已单独实际执行。逐包与逐项清单在 [stage-b-validation.json](stage-b-validation.json)，skip 不代表通过。

web 的 17 个失败事件归属于七个既有集成组：`TestBrowserScreenshotOtherFavicon`、`TestBrowserScreenshotModes`、`TestBrowserControlledExecution`、`TestBrowserDenyProxyWithoutFetch`、`TestBrowserProtocolRecollection`、`TestBrowserWholeSelectedCFF`、`TestBrowserCanonicalNavigationURL`。本宿主没有生产 UID/firewall 隔离 launcher，与 [Phase 0 宿主边界](../../bench/VALIDATION.md) 一致；未修改这些测试或浏览器代码，未放宽 preflight，未用 owned-local overlay 将该完整失败 suite 写为全绿。协调者明确要求保留真实失败并允许交付独立审查，生产隔离验收仍需有相应运行环境的特权宿主。

如实保留先前失败：第一轮漏配独立 checker 环境变量导致三项真实闭环子测试失败；修正后全部闭环通过。后续并发轮分别出现既有导航连接关闭和 Phase 0 已记录的 100 ms shared-IP 准入断言，最终安静窗口 fresh **完整**根模块运行中均通过，没有改断言或限速实现，也没有拼接不同失败轮次冒充完整通过。

## 双原型真实 PK

两者均为 Nuclei **3.11.1**，均用 **Go 1.27.4** 构建，GOMAXPROCS=1、GOMEMLIMIT=256MiB。同一组 32 个原始单请求模板，两个本地受控端点（漏洞/安全各一个），共享代理按实际连接 IP 限制 **10 RPS**。每轮应得到 32 个正例和 32 个负例；检查模板、请求路径、响应和 matcher-status，而非只数输出行。

| 形态 | 三轮总耗时 | 首轮冷耗时 | 后续轮次 | 峰值 RSS | 三轮实际请求 | 结果 |
|---|---:|---:|---:|---:|---:|---|
| 1A 常驻 SDK，同一代理/目标复用 | 787.17 ms | 387.04 ms | 201.72 / 198.41 ms | 121.08 MiB | 6 | 192/192 正确 |
| 1B CLI 产品桶聚类 | 1,117.28 ms | 378.86 ms | 374.96 / 363.46 ms | 103.70 MiB | 6 | 192/192 正确 |
| 1B 顺序反转后的复测 | 1,085.21 ms | 373.29 ms | 357.07 / 354.84 ms | 103.22 MiB | 6 | 192/192 正确 |

SDK 同作用域暖态总耗时比复测 CLI 低 **27.5%**，该优势保留在原始数据中。当前生产调度为每个 attempt 建立独立代理；SDK 冷执行比 CLI 首轮慢约 **2.2%**，未达到 20% 收益。将暖态优势带入跨任务执行还需要重新验证代理切换、已编译模板中的执行配置和进程生命周期隔离。选择 CLI 的依据是当前受版本围栏保护的执行单位、较低 RSS，以及复用现有进程/回执机制；本轮未观察到 OOM，未证明大规模长期 SDK 常驻的内存上界。

SDK 原型额外引入的 398 行 module 依赖声明、1,634 行校验清单及 worker 均已删除。首次试跑中 SDK 更新回调仍触发模板初次安装，该次冷启动和内存数据已作废；有效试跑显式关闭更新并拒绝独立更新客户端的网络请求，双方只加载相同冻结模板。两者在该工具链下均使用相同的 JSON fallback。完整数值、二进制/SDK 源码摘要在 [pk-results.json](pk-results.json)。

## 优化前后微基准

| 阶段 | 原始基线 | 保留实现 | 召回/正确性 |
|---|---|---|---|
| PoC，32 模板 × 2 端点 | 四模板非聚类批次；64 请求；8,174.25 ms；105.35 MiB RSS | 32 模板聚类；2 请求；六次冷执行中位数 368.38 ms；峰值 103.70 MiB | 每轮 64/64 outcome 正确，漏洞正例 100%，安全负例零误报 |
| FPHub 非根路径，512 规则共享 4 路径 | 每轮 4 请求；中位数 79.005 ms；44.09 MiB RSS；编译/装载 146.246 ms | 每轮 5 请求；中位数 25.464 ms；31.64 MiB RSS；编译/装载 114.454 ms | 五轮均 512/512 命中，100% |

PoC 阶段 **22.19×**，请求下降 **96.875%**。指纹 matcher 阶段 **3.10×**，峰值 RSS 下降约 **28.2%**；反转顺序复测的基线中位数为 78.961 ms。使用相同测试源码、单独编译的测试二进制及独立 RSS 计量，编译器未计入运行峰值。

**指纹请求下降 70% 的单项门槛在该用例中未达到。** 原基线已经在传输层合并重复非根请求；新策略额外发送一个返回 404 的缺失路径控制，故为 4→5。指纹微基准准入即时放行，测量 matcher CPU/分配成本；PoC 实验应用 10 RPS。两组耗时没有冒充真实联合流水线耗时，官方端到端加速及全部核心产品召回仍须由 Phase 0 数据集裁决。数据在 [fingerprint-results.json](fingerprint-results.json)。

## 保留实现与契约

- FPHub 编译期将符合条件的非根 BaseURL/RootURL GET 纳入共享响应索引，保留逐原始规则身份；四个有界组 worker 保持原有并发。Fingers 使用同一请求身份缓存/singleflight，EHole 和 Goby 为被动响应订阅方。模板变量、请求链、自定义执行条件和不受支持的 matcher 仍走原路径。
- helper 初始化后保留活动单元计划。模式通过冻结的 `web_scan_options.fingerprint_mode` 传递，支持 `fast-v1`/`exhaustive-v1`；默认选项为 fast，历史缺省字段保持旧策略。已有被动产品线索用于排序，未凭被动缺失删除规则。
- Soft-404 保留两个独立随机控制的完整响应，body 签名只做预筛；共享单响应模板只有全部相关字段在两个控制中等价时才降为 candidate。未归因的非共享/多请求链、extractor 或未知上下文保守保留命中；真正的非根入口也受保护。受控通配符用例的 64 个弱碰撞仍为 candidate，独有响应头与独立真实命中保留并可派生产品 PoC，详见 B1 回归。
- 标准产品目录采用 CPE 风格 ID、显式别名及规范数字版本。冻结规则倒排索引支持显式 `info.metadata.affected-versions` OR 区间；未知、后缀版本、矛盾证据和非法范围保留模板。既有用途/执行能力策略继续默认排除 headless/code/fuzz 等高成本能力。
- Agent 只读微缓存为 15 秒、64 条、4 MiB 载荷与响应头、64 KiB 单体。仅经验证的源 HTTP 观察可写入；PoC miss 的网络响应不入缓存，也不刷新来源 TTL。源任务/attempt、run、worker/session、连接 IP、URL、Host 和请求头身份必须匹配；排除 Cookie、认证、未知状态头、条件请求、请求体、私有/no-store 响应、截断和无法重放的压缩证据。命中前重验目标守卫，命中不发包、不消费 HTTP permit。不同请求头会 miss，未声称所有相同 URL 均可零重复。
- 新 CLI profile 最多 32 个原始单响应模板，按产品绑定与相同 endpoint 分桶，复用 Nuclei 原生聚类。每个模板继续核对 ID/SHA/path、完整响应及代理真实交换回执；代理错误页和省略事件保持 unknown。新的请求上限仅施加于新 profile，旧四模板批次和旧代理语义保留。
- 新能力门槛阻止旧 Agent 领取聚类任务；PG 实验验证过期 attempt 不能写回执。全局 HTTP permit、实际连接 IP 校验、目标守卫、HTTPS 防降级、配额表和停止确认协议未改。Nuclei 能力探测也改用私有目录和净化环境，测试确认不会继承控制面凭据。

## Stage A：race 与边界验证

Go **1.25.3**，GOTOOLCHAIN=local、GOMAXPROCS=1、GOMEMLIMIT=512MiB：

```sh
# 根模块；执行时配置独立本机 PG 和真实 Nuclei 二进制环境变量
go test -race -p 1 -json ./...

# 指纹独立模块
(cd cmd/fingerprint-worker && go test -race -p 1 -json ./...)

# 额外启用另一环境变量约定下的真实旧 PoC/根路径用例
go test -race -p 1 -json ./internal/agent -run '^TestRealNuclei(PoC|RootPoC)$'
```

根模块 **833**、指纹模块 **129** 个测试/子测试通过事件，零失败、零 race 报告。补充真实 PoC 测试覆盖 HTTP/HTTPS 正负例及根路径正负例，也全部通过。根模块默认调用有 38 项环境依赖 skip，其中两项已由补测执行；其余包含浏览器/完整双 helper、Nmap 和外部规则源场景。指纹模块四项 opt-in skip，其中本次已单独执行微基准。完整包级摘要、跳过项与关键检查在 [validation-summary.json](validation-summary.json)。

验证期间发现并修复了旧代理请求上限回归，以及主动扫描关闭时计划构建过早的空指针回归；最终全量命令均返回 0。

## 复现、卫生与下一阶段

保留的 `compare.py` 仅重跑四模板基线与 32 模板聚类 CLI；历史 SDK 实测数据保留，输家执行代码已移除。工具通过 PATH/环境变量定位，不提交机器路径或凭据；全部服务为受控本地 fixture。自建二进制、SDK 首次安装内容、PG 数据及源码副本在完成后清理，共享工具未删改。

相对合入的 `origin/main`，本分支没有修改 `AGENTS.md`、`bench/`、web-probe-worker、web/browser 管线或 HTTP permit 租约表。`IMPOSSIBLE.md` 只追加脱敏失败边界，包含 SDK 淘汰、稠密索引淘汰及请求下界。没有 push 或 PR。

Phase 0 已合入并接通官方 `bench/run_benchmark.sh` 与 `bench/diff_baseline.go`；实际结果如上，准备进入 Prompt 4 独立 Kill Gate。性能 Keep 阈值与特权宿主的生产浏览器隔离验收仍未完成。
