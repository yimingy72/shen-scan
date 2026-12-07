# Phase 6：真实剖析、定点优化与验证

最终生产代码的串行双配置官方 benchmark 及另行执行的独立 diff 均 PASS：默认 **13.379251479s**，固定 `GOMAXPROCS=1` 为 **15.065331373s**；A+B+C+D 分别在 **13.076499s / 14.775451s** 完成。完整根页与未链接 favicon fallback 均保留，实际 HTTP 总数仍为 234，五类安全违规全 0，实测 HTTP 峰值 1/IP、最大 wire RPS 9/IP，端口/核心 HTTP/Nuclei 100%，DOM/截图 3/3，`errors=[]`。

这不是 10x 或约 10.5s 达标报告。`A+B+C+D <=5.0s` 已经决策门控批准，在完整规则和既有 110ms/90ms 信用协议条件下记为 KILL；当前约 10.5s、端口 <=2.5s、browser <=2.5s、PG <200、permit P95 <20ms、排队中位 <1s 均未达到。协调者要求仅再评估一次低风险减 CPU 方案后稳定收敛；该评估未找到可证明安全的额外 3–4 CPU-s 收益，未扩建所有权或 ACK/释放协议。

## 源码、环境与测量边界

生产起点是 `f90eb11b0031f5c22e8baedeb00ec1c8d0a66356`，Tree `c862a46c8e629ac77d6d0cd435244ba9c2057754`；保留父归档提交 `775066b49d950d02c951a11a1125016972616c3e`、`phase6-arch-10x.*`、封存原型及 IMPOSSIBLE 全部历史。正式验证源码清单覆盖 652 个 Go/module 文件，SHA256 为 `b3e6f949e11da1a1580b9a0460abde7c78e2a33bdb90d457bd302ace0e23e1a3`（按相对路径排序，路径、内容分别以 NUL 分隔）。诊断 overlay 和脚本均在仓外，不进入生产 diff。

宿主可用 CPU ID 为 0–1，所属 cgroup 和父级 CPU quota 均为 `max 100000`。根/Fingerprint Go 1.25.3，Web Go 1.26.0，Chrome 158.0.8127.107，Nuclei 3.11.1；工具仅由 PATH 或 SHEN 环境变量发现。固定 `GOMAXPROCS=1` 约束 Go P，宿主仍有两个 CPU；没有冒充 taskset 限制所有进程到一颗物理核。

保持原样官方边界：真实 Control、PG、Agent、HTTP/指纹 helper、Nuclei、Chrome；端口为完整区间 TCP connect TEST executor，服务含 owned-loopback native adapter，浏览器为既有 owned-local TEST IPC。不是 Masscan/pcap/raw SYN 或 Nmap `-sV` 性能证明；不把本地 Chrome TEST overlay 当生产 UID/firewall launcher 的隔离证明。所有 fixture、响应延迟、judge、golden、AGENTS 零 diff。

`total_seconds` 沿用官方 scan 窗口，不含另报的 setup；stage spans 相互重叠，work 是 leased task 时长加总，不能相加当串行 CPU。ABCD 取所有 A/B/C/D task 的最后实际完成时间；另把 E 的 flood 任务与两个 tarpit 分开，未用 total 减 E 猜测。

## Stage A：进程 CPU 与 pprof

生命周期 observer 在子进程退出前读取 process CPU clocks，每个 TGID 只记一次，避免线程或 waited child 重复求和。CPU PROF 是 user+system，CPU VIRT 是 user，差值为 system；SCHED 为调度 CPU 纳秒计数。第一份洁净 traced 样本尚无 procfs tick 记录，未填成 0；后续增加 100Hz 的 utime/stime 交叉检查。短命 subprocess 的 tick 可舍入为零，不能据此声称它没有 CPU 成本。原始 profile 的 SHA256 和逐进程计数见 metrics。

下表都是实际单次扫描的诊断窗口。Control、Agent、harness 在同一进程，无法测得三个独立进程 CPU；函数栈归因另列，不伪造拆分。

| 进程族 | 洁净 user s | 洁净 system s | 洁净 SCHED s | 最终 user s | 最终 system s | 最终 SCHED s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Control + Agent + harness | 5.827203 | 7.454855 | 12.842303 | 4.475331 | 4.167519 | 8.616395 |
| PostgreSQL | 4.027399 | 0.935844 | 4.994499 | 3.587621 | 0.679968 | 4.400321 |
| fingerprint-worker | 5.191239 | 0.692000 | 5.535026 | 4.063547 | 0.532000 | 4.418889 |
| web-probe-worker | 1.071933 | 0.275962 | 1.548401 | 1.003917 | 0.352000 | 1.424277 |
| Chrome（含 version 子进程） | 2.039730 | 0.715927 | 2.688218 | 1.979774 | 0.799790 | 2.690527 |
| browser TEST IPC | 1.243980 | 0.216000 | 1.520878 | 1.235907 | 0.187915 | 1.372555 |
| Nuclei | 0.795880 | 0.204000 | 0.965845 | 0.851911 | 0.176000 | 1.001087 |
| native service adapter | 0.080000 | 0.131998 | 0.208500 | 0.056000 | 0.096000 | 0.192742 |
| 其他 shell/launcher | 0.008000 | 0.027973 | 0.030872 | 0.000000 | 0.016000 | 0.025910 |
| 合计 | 20.285364 | 10.654560 | 30.334541 | 17.254007 | 7.007191 | 24.142702 |


洁净 traced：20.780471452s、SCHED 30.334540507 CPU-s、user+system 30.939923342s；其间短暂重叠一次外部 pprof 摘要命令，**不能当空闲宿主时延对照**。洁净未 traced、无外部重负载的独立 profile 样本为 17.214103277s、ABCD 15.656641s。最终修正代码 traced 为 14.123605367s、SCHED 24.142702288 CPU-s、user+system 24.261197886s。最终根进程 Getrusage delta 为 8.615721s，对照 process SCHED 8.616395223s；全树 procfs tick 总和为 23.56s，短命进程舍入及读窗口差异如实保留。

诊断窗口中的 SCHED 工作量约占两核时间预算的 73.0% / 85.5%。因此 CPU 是高杠杆成本，同时存在串行与准入等待；没有证据称全程两核完全饱和。更不能将另一轮 12.743563158s 与本轮 CPU 相除伪造精确利用率。前一候选 24.781358240/2 约 12.39s、最终 24.142702288/2 约 12.07s，都只是对应实现当前工作量的理想执行时间，**不是算法物理极限**。

| pprof 累计栈（CPU samples s） | 洁净未 traced | 最终 traced |
| --- | ---: | ---: |
| 根进程全部 CPU samples | 11.28 | 8.14 |
| `Agent.scanConnect` | 5.83 | 3.00 |
| Control HTTP handler 包络 | 1.84 | 1.56 |
| 未修改的 harness RSS observer | 0.86 | 0.80 |
| 两条 Fingerprint lane 全部 samples | 5.10 | 4.13 |
| `fingers.newEngine` | 2.50 | 1.76 |
| `NewFingerPrintHubEngine` | 1.30 | 0.60 |
| `SourceRecordHash`（各引擎合计） | 0.60 | 0.40 |
| Fingerprint `gcDrain` | 0.95 | 0.72 |

累计栈彼此可重叠，表格不能相加。完整 CPU/block/mutex/goroutine 函数表及代表性阻塞栈见 [profiles](phase6-pprof-sprint-profiles.txt)。根 block 总量 732.716/524.753 goroutine-s，其中 matcher IPC `matchBundle` 54.341/40.893、permit admission 43.717/22.058；根 mutex 总量 1.4467/1.4169s，主要是一次性 concurrent-probe capability discovery（1.028/1.071s）。这些是并发累计等待，不是可相加的 critical-path 秒数。独立 Web probe 诊断中 CFF 冷加载约 0.11s，不支持“CFF 编译造成数秒停滞”的假设。

## 四条关键链与慢目标

实际 fixture 是 55 个 C endpoint，A 有 4 个 port/28 个 service/20 个后置 HTTP task；E flood 另有 1 port/16 service。HTTP 普通 task 为 83，不能把调度中的 service 分批数量当固定端口数。

| 链 | 洁净 profile 最后完成 s | 最终默认最后完成 s | 固定 GOMAXPROCS=1 最后完成 s |
| --- | ---: | ---: | ---: |
| A：4 port → 28 service → 20 HTTP | 15.656641 | 13.076499 | 14.499094 |
| B：2 HTTP + 2 PoC | 14.689060 | 11.470876 | 14.775451 |
| C：55 HTTP | 15.462688 | 12.617391 | 13.664901 |
| D：4 HTTP + 3 browser | 14.629059 | 9.213410 | 8.984502 |
| E flood | 13.690708 | 11.347326 | 12.255555 |
| E tarpit（两项的最后完成） | 16.949284 | 12.932066 | 12.735016 |

A：洁净样本 A 的首个 port 在 1.282696s 开始，四项至 8.078501s；首个 service 在 2.183940s 已排队，但 7.283823s 才开始，28 项至 12.599754s；首个后置 HTTP 在 7.548216s 排队，10.755443s 开始。最终默认 port 0.302541→5.344819s，service 在 0.558653s 已流式排队、3.288100s 开始、10.550039s 完成，HTTP 5.313263s 已排队、11.383259s 开始、13.076499s 完成。存在真实流式重叠，也仍有 service/HTTP 准入与 CPU 竞争；不声称消除了所有空白。

B：洁净 B-vulnerable probe 3.514364s、active matcher 8.367224s；最终默认为 0.792171s / 8.614976s，固定 Go 单 P 为 0.843391s / 11.893483s。主动 matcher 没有达到预定压缩目标。洁净两条 FP lane 在 1.347/1.399s 启动、6.784/7.474s 才 ready；最终 traced 在 1.899/1.915s 启动、5.158/5.321s ready，存在真实引擎启动和 IPC 等待。

B-vulnerable 实际收到 **48** 次 HTTP：collector 2、active 45、PoC 1；38 个 method/path、42 个 method/path/header identity。重复 method/path 的六个额外出现包括五个 GET 和一个 POST，但不能据此删六次。额外只读 SDK 观测为 48 次 active transport 调用、45 次实际 active wire，已有缓存复用三次；剩余重复 GET 所属冻结单元明确 `cache_enabled=false`，POST 不复用。请求 body 为 nil，排除了“空 body 导致缓存键误判”的假设；没有建立额外安全合并条件。

保留信用协议时，48 次必发请求首尾发送跨度下界为 `(48-1)*110ms-90ms=5.080s`；**单独 10 RPS 只给 4.70s**。45 次 active 自身按同样最有利窗口计算也至少 4.750s。CPU、helper ready、RPC 和实际配速的等待会重叠，现有观察不能把 8–12 秒强行拆成完全可加的四类精确秒数；请求清单、启动事件和阻塞栈保留供复核。协调者已同意在这些前提下将 ABCD<=5.0s 严格条件 KILL，未放宽窗口、速率或请求图。

C：洁净普通 83 task 的排队中位数 9.504297s，C 子集 11.614069s；最终默认为 8.309677s / 9.979401s，固定 Go 单 P 为 9.283213s / 10.448030s。最初八个 probe 槽确实限制独立 IP；扩至明确协商的 16 后，仍受 MaxTasks=17、连接槽预算、service/browser/PoC 加权准入以及单条 passive matcher 引擎/IPC 处理与两核 CPU 竞争约束。不是跨 IP 所有权互锁被证明消失后就能无限增大并发，也未达到 <1s 排队。

D SPA：洁净数据库领取时间 1.545565s、Agent 实际 task-start log 1.583322s；endpoint gate 1.583664s 已过，但 probe/network 槽到 3.891658s 才取得，确切等待 2.307994s。probe 到 4.452077s 用 0.560322s，passive matcher 到 8.061947s 再用 3.609570s。这解释了领取后约 6.5s 的包络，不能归为单纯网络或一个 PG 锁。最终默认 SPA 领取 2.521496s、完成 4.425142s，probe 0.221277s、passive matcher 1.536767s。

洁净 browser 三项领取 8.765125/11.134684/12.594217s，完成 10.887717/12.540807/14.629059s；Control SQL 与 Agent 原来均硬限 1。最终默认三项领取 5.132232/5.175615/5.242679s，完成 8.381224/9.094772/9.213410s；capture 各为 0.328472/0.367331/0.377754s，task 其余包络约 2.921/3.552/3.593s，包含 helper 首启、context/page、导航、Fetch/permit、settle、证据返回与上传，不把这些统称截图耗时。现有观测未再把这些重叠阶段强行拆成独立精确值。

另一次仅仓外 CDP 生命周期观测的官方 PASS 样本，实际同时存在 **3** 个不同 incognito context，创建间隔 0/9.380/17.683ms，存活 1.795/2.152/2.541s，最终全部显式关闭，0 关闭错误。该诊断 total 13.092274636s 仅证明生命周期，**不替换正式默认验收**。没有实施异步常驻 Chrome 预热；动态内存/PSI 和既有 heap/idle RSS 限制保留。并行 renderer RSS 代价见下表。

E：洁净未 traced 的首次真实请求为 E0 6.434931s、E1 6.874357s，fallback 为 9.457860/11.927338s；领取早不等于起飞早。最终 traced 的首次真实请求为 2.551545/2.935067s，fallback 为 6.244760/7.955451s，根和 fallback 各一次，没有省略。E1 最早两次串行 5s 响应本身就需要 10s；最终诊断 E1 约 2.94s 才起飞，尾部再到总计 14.123605s。正式默认 E1 2.177734s 领取、12.932066s 完成，ABCD 13.076499s 结束、最后收口再用 0.302752479s；固定 Go 单 P 的主要尾部已是 B 主动链，而非 tarpit。<0.8s 起飞仍未达到。原 15.537s 对照没有同一轮 wire profiler，不能伪造那轮额外 5.537s 的精确拆账。

## 生产改动及停止扩建的决定

- Linux connect scanner 只复用失败且已断开的 TCP descriptor，先 AF_UNSPEC reset；成功和超时连接仍 Close，executor 退出关闭全部 descriptor，epoll epoch fence 和完整端口区间不变。amd64/arm64 的非阻塞 syscall 路径每 32 次让出 P，其他架构标准 syscall。跨目标拒绝/开放端口召回回归保留；单核 65,535 端口微测宽度 1/16 为 0.588951218/0.563350608s。旧 raw-syscall-only KILL 不删除，新结果不外推为 Masscan 证明。
- Probe helper 明确协商 16，旧八项协议仍接纳；Agent 的 endpoint、全局任务、实际 IP、内存与 PSI 限制保留。Port-only claim 不先探测无关 Web/FP/Nmap/Nuclei；同次 capability discovery 的相同 binary+argument 结果只复用一次。先启动一个经原准入的 native port task，再发有限 HTTP 启动波，之后保留公平调度。
- Browser capability 显式声明最多 3，旧 helper 缺省 1，Obscura 1；Agent 动态准入取协商上限与内存预算的较小值。Control 两处候选 SQL 在原 worker advisory fence 内 enforce count。真实新建 PG、两个 Control handler 的并发领取回归证明现代 3、legacy 1，停止后才可复用槽。
- Pool busy context 的暂态 RSS 不再永久标记 retire；无活动 context 时仍执行原 768MiB idle recycle，并保留动态可用内存/context heap/PSI 准入。新增 busy lease 回归。最终默认/单 P renderer+Chrome RSS 和为 1,430,992/1,426,008 KiB，高于 golden 906,648 KiB；这是并行代价，不隐藏，且 VmRSS 和可重复计 shared page。
- FingerprintHub 对规范已解码 JSON 使用直接 decoder 和 value hash，避免重复 JSON decode 与 YAML roundtrip；非规范字段或 scalar coercion 回到历史 YAML。numeric-word、uppercase `Condition`、Unicode status 三项均与真实 neutron matcher 做 parity。没有修改冻结规则、source identity、默认 PoC 开关或版本剪枝。

实际 HTTP ownership、credit 分配/结算、110ms/90ms 时隙、attempt/session/nonce/tombstone/FIFO、ConfirmWorkerStopped、DialTLSContext、物理 Conn.Close 与 SocketsClosed 证明源码未变。旧 `TestInitialGrantDuringReleaseAcknowledgementRemainsTracked` 所属 initial-grant/batch 原型仍封存未启用；不能称当前代码修复或跑过那个失败原型。避免重新引入 ACK 间隙是本轮收敛条件。

协调者最后允许的一次低风险额外减 CPU 评估是 permit precheck endpoint 字段投影。现有 profile 不能证明它可净省 3–4 CPU-s，未实施，也没有加速数据。共享两条 matcher engine 需要更大生命周期和取消边界变动，批量释放会触及已否定 ACK 原型，均未作为“低风险”继续扩建。

## 正式双配置结果与保留的不利数据

| 指标 | 默认 `GOFLAGS=-p=1` | `GOMAXPROCS=1 GOFLAGS=-p=1` |
| --- | ---: | ---: |
| total s | 13.379251479 | 15.065331373 |
| ABCD 最后完成 s | 13.076499 | 14.775451 |
| ABCD 后收口 s | 0.302752479 | 0.289880373 |
| setup s（另报） | 1.757845171 | 1.620000420 |
| port span s | 5.335419 | 5.532988 |
| service span s | 8.059226 | 9.383205 |
| HTTP span s | 12.396404 | 13.600487 |
| browser span s | 4.081178 | 3.347400 |
| Nuclei span s | 6.070237 | 8.736506 |
| PG 写事务 | 754 | 784 |
| permit 回调 / P95 ms | 197 / 73.940609 | 221 / 63.214911 |
| HTTP 普通任务排队中位 s | 8.309677 | 9.283213 |
| 实际 HTTP / fingerprint / Nuclei | 234 / 210 / 2 | 234 / 210 / 2 |
| 五类违规 / errors | 0 / [] | 0 / [] |
| HTTP peak / 最大 wire RPS | 1 / 9 | 1 / 9 |
| 端口 / service / 核心 HTTP / Nuclei 阳性 | 1133 / 172 / 22 / 1 | 1133 / 172 / 22 / 1 |
| DOM / 截图 | 3 / 3 | 3 / 3 |
| 官方 / 独立 diff | PASS / PASS | PASS / PASS |

相对上一轮洁净对照默认 15.537461455s / 单 P 20.520797886s，最终为约 1.161x / 1.362x；相对 golden 53.289s 为 3.983x / 3.537x，未宣称 10x。对照样本不是新代码同轮 A/B 随机实验，不把全部差额归因于某一条改动。

首个并行候选 15.855438445s 虽 errors=[]，DOM/截图仅 2/3，明确 FAIL，已淘汰；busy RSS 原因来自时序与源码推断，旧日志未记录 partial reason。后续探索样本 13.504596153/14.051766023/12.743563158s 虽 fixture PASS，仍属于未加 case-fold guard 的版本，不能当最终交付验收。负对照移除 guard 后两个 parity 子项确定性 false negative；最终保留 guard，重跑整轮双配置与三模块 fresh race。

另保留一次受宿主 memory-pressure 暂停影响的有效慢样本默认 20.021018960s、单 P 23.780384757s，均完整 PASS；注册后约 7/9s 无任务，端口约 8.25/9.99s 才开始。既有逻辑在 memory full avg10 >=2.0 时暂停；当时相邻观察约 2.72，但没有该慢轮全程连续 PSI，故不能伪造精确逐毫秒因果。压力回落后的正式两轮每 200ms 采样，full avg10 最大分别 0.36/0.24（整个命令，含 prepare/setup），未降低暂停阈值。慢结果和先前 13.509680091/15.271378414s 的兼容修正前重跑均在 metrics 保留。

## Fresh 三模块 race

真实新建私有 PG，独立 data 目录、仅回环地址随机端口，未复用已有数据库。先在仓外构建 `-race` FP test helper 设置 `TEST_FINGERPRINT_LIFETIME_BINARY`；正确设置真实 release FP/Web 和 Nuclei CLI 变量，再串行运行全三模块。每个模块均 `GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=1 -json ./...`，不是 test cache。

| 模块 | Go 退出码 | 通过事件（顶层/子项） | 失败事件 | skip | data race | wall s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 根 | 0 | 1113（492/621） | 0 | 18 | 0 | 405.952340 |
| Fingerprint | 0 | 173（66/107） | 0 | 4 | 0 | 204.952750 |
| Web | 1 | 211（59/152） | 17（7 顶层组） | 14 | 0 | 120.407051 |

根为 15 包 PASS、0 缺 PG skip，包括真实跨 Agent ownership/取消/慢 body/TLS Close barrier 及新 PG 并发 browser claim 回归。Web 不是全绿，既有缺失特权 `shen-browser-chrome` launcher 的七组为：`TestBrowserCanonicalNavigationURL`、`TestBrowserControlledExecution`、`TestBrowserDenyProxyWithoutFetch`、`TestBrowserProtocolRecollection`、`TestBrowserScreenshotModes`、`TestBrowserScreenshotOtherFavicon`、`TestBrowserWholeSelectedCFF`；顶层 7 + 子项 10 = 17 个失败事件，0 新增失败。没有改隔离检查或把测试 launcher 冒充生产 launcher。全部具名 skip、失败原因（超长 frozen-CFF 输出保留首尾摘录及完整输出哈希）、包耗时、通过用例与原始日志哈希见 [tests](phase6-pprof-sprint-tests.json)，没有把 skip 写成通过。

另对 Linux arm64 与 386 的完整 Agent 测试程序做跨架构编译，均退出 0，覆盖新增 raw-syscall 与标准 fallback 两类 build tag；仅编译，不声称跨架构执行或 race，产物已删除。

一次早期根 fresh race 也通过，但随后审计发现 JSON case folding 兼容缺口，主动中断当时刚开始的 FP 运行并修正，再从全新 PG 完整重跑以上最终三模块；中断及旧 root 结果保留为历史，未计最终。

## 可复现命令与证据

工具路径通过运行时环境提供；`SHEN_GO_BIN` 用根/Fingerprint 工具链，`SHEN_WEB_GO_BIN` 用 Web 工具链，其他 SHEN 变量同官方 runner。先顺序运行并立即在仓外保存每轮 report/diagnostics，避免下一轮覆盖：

```sh
env -u GOMAXPROCS GOFLAGS=-p=1 bench/run_benchmark.sh
"$SHEN_GO_BIN" run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json
GOMAXPROCS=1 GOFLAGS=-p=1 bench/run_benchmark.sh
GOMAXPROCS=1 GOFLAGS=-p=1 "$SHEN_GO_BIN" run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json
```

PG 使用工具变量在仓外新建 data 目录，`initdb --auth=trust --no-locale -U bench -E UTF8`，仅监听回环地址的随机空闲端口、关闭 Unix socket，`max_connections=150`；设置实际 `CONTROL_TEST_DATABASE_URL`。在此前官方 prepare 的 release helper 仍在时执行：

```sh
export GOMAXPROCS=1 GOFLAGS=-p=1
export TEST_FINGERPRINT_BINARY="$PWD/bench/.cache/bin/fingerprint-worker"
export FINGERPRINT_CHECKER_BINARY="$TEST_FINGERPRINT_BINARY"
export TEST_WEB_PROBE_BINARY="$PWD/bench/.cache/bin/web-probe-worker"
export NUCLEI_TEST_BINARY="$SHEN_NUCLEI_BIN" TEST_NUCLEI_BINARY="$SHEN_NUCLEI_BIN"
: "${PHASE6_SCRATCH:?set an outside-repository scratch directory}"
PHASE6_WORK="$(mktemp -d "$PHASE6_SCRATCH/race.XXXXXX")"
(cd cmd/fingerprint-worker && "$SHEN_GO_BIN" test -race -p 1 -c -o "$PHASE6_WORK/fingerprint-lifetime.test" .)
export TEST_FINGERPRINT_LIFETIME_BINARY="$PHASE6_WORK/fingerprint-lifetime.test"
"$SHEN_GO_BIN" test -race -p 1 -count=1 -json ./...
(cd cmd/fingerprint-worker && "$SHEN_GO_BIN" test -race -p 1 -count=1 -json ./...)
(cd cmd/web-probe-worker && "$SHEN_WEB_GO_BIN" test -race -p 1 -count=1 -json ./...)
```

剖析方法：只在仓外 overlay 的 scan-start/finish 设置 `pprof.StartCPUProfile`、block rate 100000、mutex fraction 1；在 FP main/engine-ready/match 及 Agent 原 gate 加时间戳，收集 CPU/block/mutex/goroutine，进程退出前取 CPU clocks。wire observer 在已有 fixture handler 入口只记现有请求，不改响应/时延。外部 context 观测只在已有 Incognito 返回与 close 返回时写事件，无额外网络请求。用 `go tool pprof -top -cum` / `-traces` 检查所存 profile；只提交脱敏文本及哈希，不提交重型诊断脚本、overlay 或二进制。

- [完整默认报告](phase6-pprof-sprint-default.json)、[完整单 P 报告](phase6-pprof-sprint-single.json)：保留完整安全与逐 IP 边界、结果和请求计数。
- [真实官方输出与另行 diff](phase6-pprof-sprint-output.txt)：2/2 官方 + 2/2 独立 PASS。
- [metrics](phase6-pprof-sprint-metrics.json)：各候选/慢样本、全部最终 task 时间线、关键 Agent 事件、请求计数/identity 分组、逐进程 CPU、profile 哈希、实际 context 峰值及 PSI。
- [profiles](phase6-pprof-sprint-profiles.txt)、[tests](phase6-pprof-sprint-tests.json)：统计与阻塞栈、全部 skip/失败边界及 raw SHA256。未发布 HTTP header 值或 worker 凭据；guard 测试名称中的非回环字面量以稳定别名替换；URI/test 名字中与本机根目录拼写相同的普通片段用 JSON slash escape 保留原值，并非本机路径。
- [IMPOSSIBLE](../../IMPOSSIBLE.md)：追加协议下界、未达工程目标、DOM 失败、JSON 兼容负对照，旧批量 ACK 缺陷不删除。

收口：自建私有 PG 已 Stop 并删除数据，race helper 目录已删除；诊断 hook、cache/report、仓外临时二进制及自建子进程在提交前清理，受保护文件、脱敏、源码指纹、diff-check 与干净工作区复核随本地提交完成。没有 push 或创建 PR。
