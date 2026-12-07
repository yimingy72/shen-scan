# 失败边界登记本

初始状态：**无失败实验记录**。以下是记录规范和未执行的模板占位，不代表已发生的失败或性能实验。

| 编号 | 日期 | 分支 / 目标 | 背景与假设 | 失败用例、实测数据、复现命令 | 真实硬边界与 KILL 原因 | 重跑 / 推翻前提 | 状态 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| TEMPLATE（占位，未执行） | YYYY-MM-DD | branch / measurable goal | context and hypothesis | exact case; measured values; portable command | physical / protocol / engine / model boundary; why KILL | changed prerequisite and required evidence | NOT RUN |
| FP-NUCLEI-1A | 2026-12-06 | exp/10x-fp-nuclei：SDK worker 冷作用域收益至少 20% | 同工具链、冻结模板、每个 attempt 使用独立代理 | 受控 32 模板/2 端点：SDK 冷执行 387 ms、121 MiB，CLI 379 ms、104 MiB；数据与复现说明见 experiments/fp-nuclei/README.md | SDK 冷作用域未达 20% 收益，驻留内存更高；同代理暖态收益不能直接跨 attempt 复用；已删除 SDK worker | 代理及编译配置的隔离模型改变后，重新验证跨 attempt 状态围栏、冷/暖耗时及 RSS | KILL |
| FP-GOBY-DENSE | 2026-12-06 | exp/10x-fp-nuclei：Goby 全特征索引冷作用域收益至少 20% | HTTP-only 加 FPHub 索引后，为全部 Goby 特征构建稠密自动机 | 同 80 页受控剖析：初始化加匹配 3.069→2.679 s，收益 12.7%，堆采样 215→448 MiB；方法与剖析命令见 experiments/fp-nuclei/README.md | 长特征扩大自动机与 GC 成本；冷作用域收益不足且内存翻倍，已删除稠密实现 | 改用有界前缀必要条件过滤，或在不同自动机存储结构上重验召回、冷耗时与 RSS | KILL |
| FP-HTTP-REQUEST-FLOOR | 2026-12-06 | exp/10x-fp-nuclei：官方指纹请求下降至少 70% | 83 个独立入口，无同请求身份的已有响应可复用，保持逐入口验证 | 原样 bench/run_benchmark.sh 与 diff_baseline.go：指纹 210→210、核心召回 100%；70% 降幅要求至多 63 次，但逐入口最少 83 次 | 仅消除额外请求最多下降 60.48%；相似页面不证明不同目标相同，不能以省略未知入口或放宽缓存身份达标 | 上游能提供相同请求身份的可信响应，或由独立裁判改变用例/指标；保持全部召回与安全门槛后重测 | KILL |
| FP-SOFT404-BODY-ONLY | 2026-12-06 | exp/10x-fp-nuclei：Soft-404 降误报且真实产品 PoC 零漏派 | R1 仅比较 body SHA，并以执行链中任意弱响应标记整个结果 | 独立审查 B1：同 body 的独有产品头被误降为 Candidate；本次真实 helper→PG→PoC 派生 18 场景全通过；命令与完整数据见 experiments/fp-nuclei/b1-fix.md | body 相同不能证明 header/extractor 等价；aggregate frame 不提供真实命中响应归因，原降级策略已移除 | 仅逐模板完整相关字段在两个控制中等价时降级；未知/多请求结果保守保留，后续仍需独立复验 | KILL |
| FP-POC-SOURCE-WRITEBACK | 2026-12-06 | exp/10x-fp-nuclei：来源响应复用与 PoC task/attempt 隔离 | PoC miss 后将新响应写入来源 HTTP 证据域并重算 15 s TTL | B2 真实 runPoC：三种 CLI 执行入口的跨 task/重试六场景均继承 old，累计仅 1 次上游请求；复现命令及修复验证见 experiments/fp-nuclei/b2-fix.md | 来源身份不能约束新的 PoC 执行，已删除网络回写；来源缓存仅接收经过验证的原始 HTTP 观察 | 如需执行内缓存，必须绑定当前 task/attempt 及执行生命周期，重验来源只读与跨执行隔离 | KILL |
| FP-NUCLEI-RELATIVE-PROBE | 2026-12-06 | exp/10x-fp-nuclei：相对工具路径保持领取资格且凭据隔离 | LookPath 可返回含目录相对路径，随后 Cmd.Dir 切到私有目录 | B3 旧源码 overlay：绝对路径通过，./nuclei-probe 的 original/batch 均 false；复现与验证见 experiments/fp-nuclei/b3-fix.md | exec 相对路径依赖子进程工作目录，旧探测方式已删除；先 Abs 再切换目录，保留净化环境 | 相对与绝对路径、私有目录和凭据 sentinel 同时通过；错误仍保守返回 false | KILL |

## 单条记录模板（未执行）

```text
编号：
日期：
分支 / 目标（含事前加速阈值）：
尝试背景与假设：
失败的具体验证用例：
实测数据（含单位、对照、环境与执行边界）：
复现命令（工具通过 PATH 或环境变量发现）：
真实物理 / 协议 / 引擎 / 模型硬边界：
KILL 原因：
后续重跑 / 推翻前提条件：
后续证据（只追加，不覆盖原始失败）：
```

## RENDER-CSS-001 — JS/DOM 禁用样式实验（KILL）

- 日期：2026-12-06。
- 分支：exp/10x-render-screenshot；轨道 2 Stage A 受控实验。
- 总体事前目标：渲染与截图 10x、峰值 RSS 和单图字节下降至少 70%、
  DOM/指纹一致率至少 98%；本子实验验证 JS/DOM-only 禁用 CSS 能否在保真前提下
  比保留 CSS 更快。此条不是对所有网页的数学不可能性声明。
- 背景：已省去截图、图片和字体，假设继续 Abort 样式表可减少加载和布局成本。
  两组采用相同冻结的完整 JS 规则、同一 100 响应 D+C 样本和显式 Chrome。
  样本为 30 JSON、30 空 404、36 同构静态页、两张 CSS 页和两张 SPA 页；
  60 项短路、40 项实际渲染，完整 JS 规则阻止不安全的全局值复用。
- 执行边界：Linux、2 vCPU、约 3.8 GiB RAM、非 root、GOMAXPROCS=1、
  context 上限一、已启动的受控本地进程。只测 helper 内阶段，未含启动、
  Agent/Control 上传和落库；RSS 是 50 ms 采样的原生浏览器树，未含 IPC。
  既有本地测试入口不等于生产 UID/firewall 隔离验证。

| 实测 | 保留 CSS | 禁用 CSS |
| --- | ---: | ---: |
| 总耗时 s | 16.166706 | 17.660442 |
| 新渲染项 P95 ms | 673.254 | 684.643 |
| 峰值原生浏览器树 RSS bytes | 872,816,640 | 874,217,472 |
| 实际渲染数 / 图片 bytes | 40 / 0 | 40 / 0 |
| 正向 DOM/SPA/JS 检查 | 44/44 | 44/44 |
| 准入调用数 | 6 | 2 |
| 未准入请求 | 0 | 0 |

禁用 CSS 本次反而慢 **9.24%**，也未降低峰值 RSS。44/44 仅证明这些有限的
正向检查，不能证明任意 CSSOM、布局属性、innerText 或布局依赖脚本保持等价。
浏览器建页、双采样和 JS 执行仍然存在，减少四次 CSS 请求并未获得预期收益。
这既是该受控样本的反例，也是禁止把 CSS 删除推广为无损通用优化的语义边界；
未把一次跑测解释为普遍性能定律。

### 复现方法（所有工具经 PATH 或变量发现）

样本和冻结规则在 cmd/web-probe-worker/render_matrix_test.go，显式设置既有
OBSCURA_TEST_LAUNCHER 本地靶场入口，Chrome 在 PATH。该入口名称沿用旧测试，
本实验选择的真实引擎为 Chrome 158.0.8127.107，web Go 为 1.26.0。

保留 CSS 的现行路径：

    cd cmd/web-probe-worker
    GOMAXPROCS=1 WEB_BROWSER_CONTEXTS=1 WEB_SCREENSHOT_ENGINE=chrome \
      RENDER_MATRIX_FULL_JS=1 RENDER_MATRIX_DOM_ONLY=1 \
      RENDER_MATRIX_OUTPUT="$CSS_KEEP_REPORT" \
      go test -p 1 -count=1 -run '^TestRenderEngineMatrix$' -v .

失败选项已从生产路径和 Agent 环境 allowlist 删除，不能直接设置旧变量就声称
复现。只在忽略目录生成 browser.go 的实验副本，在 Stylesheet 分支加回下列
被删除的门控，并用 Go -overlay 的 Replace 映射指向该副本；不得改生产默认、
目标/准入守卫或 UID/firewall preflight：

    case proto.NetworkResourceTypeStylesheet:
        if !input.Screenshot && os.Getenv("WEB_DOM_DISABLE_STYLES") == "1" {
            _ = (proto.FetchFailRequest{RequestID: e.RequestID,
                ErrorReason: proto.NetworkErrorReasonBlockedByClient}).Call(page)
            return
        }

再运行显式实验覆盖：

    GOMAXPROCS=1 WEB_BROWSER_CONTEXTS=1 WEB_SCREENSHOT_ENGINE=chrome \
      WEB_DOM_DISABLE_STYLES=1 RENDER_MATRIX_FULL_JS=1 RENDER_MATRIX_DOM_ONLY=1 \
      RENDER_MATRIX_OUTPUT="$CSS_DROP_REPORT" \
      go test -overlay "$CSS_EXPERIMENT_OVERLAY" -p 1 -count=1 \
      -run '^TestRenderEngineMatrix$' -v .

输出目录和 overlay 文件由操作者在忽略目录准备；执行后清理。原测试二进制
SHA256 为 edff05b7a9b3c674bf396e7fe28dc9d4759184df163062f16dbd513dd688cd71，
测量早于移除门控。实际矩阵、P95、编码和官方裁判结果见
[Stage A](deploy/browser/10x-stage-a.md) 与 [Stage B](deploy/browser/10x-stage-b.md)。

**KILL 原因与动作：**本次无收益且增加语义风险，移除 CSS-disable 生产选项；
保留已验证的图片/字体分流、CSS 默认加载、池化、WebP/dHash 和显式引擎选择。
不因本子实验失败删除其他有效优化。

**重跑/推翻前提：**规则或目标确有可证明的 CSS 无关性，或新的显式轻量引擎
在真实生产隔离下保证相应 CSSOM/布局行为。需包含布局依赖的 DOM/JS、相同
冻结规则、实际准入请求和多次低干扰跑测，再通过官方至少 98% 一致性裁判。
仅有纯文本正向匹配、较少请求或更低空载 RSS 不能推翻本记录。

状态：KILL（仅此 CSS-disable 方案）；后续证据只追加，不覆盖本次失败。

## T3-B1 — original streaming / native-prefilter candidate

编号：T3-B1
日期：2026-12-06
分支 / 目标：exp/10x-permit-fastpath；官方 >=75% 降兜底、>=5x 端口/服务联合提速，最终端到端 >=10x。
尝试背景与假设：100ms 流式上传、350ms 严格协议探测和 session/IP 信用池能把微测收益带到官方流水线。
失败用例：未修改黄金靶场的官方完整流水线；完整原始报告及裁判输出见 docs/validation/permit-fastpath-stage-b-round1.json 和同名前缀 diff 文本。
实测数据：总耗时 53.289→50.290s；port 29.367→35.267s；service 20.167→21.809s；HTTP 48.016→48.488s；全库 PG 写事务 1268→1057；permit callback 282→200、P95 20.001→29.226ms；原生识别112/172、fallback60/172；正确性裁判PASS、记录的安全违规全部零。
复现命令：通过 PATH / SHEN 工具变量发现依赖后，bench/run_benchmark.sh；go run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json。
真实边界：整个 connect 端口区间仍逐端口拨号且仅一个 port 任务执行；原生探测对截断/非完整协议帧保持未知，HTTP 探测还与实际 IP 信用竞争；HTTP helper 和 claim 调度有独立容量及等待。上述为待逐任务观测检验的源码机制，不能把单次总耗时差异全部归因于流式上传周期。
KILL 原因：该原始组合未达到官方阈值；微测的适用范围不能替代完整流水线验证，PG 全库写事务也不能冒充 permit 专属写事务。
后续重跑前提：追加逐任务时间线和真实事务来源观测，替换串行扫描与队头阻塞，保持所有守卫、协议置信度、IP速率及失败证据，再申请安静窗口重跑；当前任务继续，未按此失败候选收尾。

## T3-B2 — conservative frame parsing and waiting-admission rejection

编号：T3-B2
日期：2026-12-06
分支 / 目标：exp/10x-permit-fastpath；完整协议原生识别率 >=85–90%、双配置官方正确性全通过。
尝试背景与假设：并发 connect 扫描、原生探测和分离任务/helper 容量能消除旧流水线阻塞；两次信用过期重试足以覆盖普通竞争。
失败用例：GOMAXPROCS=1 样本 PASS、默认 GOMAXPROCS=2 样本 FAIL；后者 B-vulnerable 在 Web 探测 1.952987s 后收到本地 admission 429，误终止为 incomplete，Nuclei 阳性漏报。
实测数据：双核样本总计40.510655s、port6.061641s、service4.127227s、HTTP38.569179s；PG写事务682、callback192、P9548.101196ms；原生124/172、fallback48/172；详细原始报告和裁判输出见 docs/validation/permit-fastpath-stage-b-reconstruction-2.json 及同名前缀 diff 文本。
复现命令：工具经 PATH / SHEN 变量发现，GOFLAGS=-p=1 bench/run_benchmark.sh；go run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json；独立对照固定 GOMAXPROCS=1，再解除该变量。
真实协议 / 调度边界：32个 MySQL/PostgreSQL greeting 声明长度大于服务端关闭前实际发送的字节，不能当完整握手成功；另16个 Redis 线索未完成标准PING响应，保守兜底。并发/网络延迟下正常信用可以连续过期超过三次；固定重试次数不是安全的等待语义。
KILL 原因：拒绝该错误处理版本及将不完整帧冒充成功的替代方案；记录为失败的数据不能充当有效加速样本。
后续重跑前提：保持90ms时隙与15s租约，等待型回调在既有截止时间内规范续领，增加并发续租回归并跑通根模块race；再次协调安静窗口完成两种配置官方复测，追加证据，保留本失败记录。

## T3-B3 — local IPC can consume a narrow permission before dial

编号：T3-B3
日期：2026-12-06
分支 / 目标：exp/10x-permit-fastpath；固定单核和默认双核官方样本均须正确性PASS。
失败用例：修复429后，固定单核样本仍因一个C场景HTTP目标在真正连接前出现 local HTTP permit expired 而FAIL；默认双核样本PASS，二者B-vulnerable和Nuclei阳性均完整召回。
实测数据：单核 total47.575481s、port6.744459s、service9.538289s、HTTP44.794429s、PG651、callback213、P9554.831514ms；双核 total43.585243s、port5.636017s、service5.179513s、HTTP40.746543s、PG646、callback207、P9524.052538ms；原始报告与diff见 docs/validation/permit-fastpath-stage-b-expiry-{1,2}.json 及同名前缀diff文本。
复现命令：工具经PATH/SHEN变量发现，GOFLAGS=-p=1 bench/run_benchmark.sh，分别固定GOMAXPROCS=1和解除该变量；go run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json。
真实时序边界：Agent返回的剩余有效期仍可能被本地IPC递送/调度消耗，helper会在目标拨号前保守拒绝；共享传输层原先将该正常过期当终止错误，且TLS后非等待复核有同类分支。扩大90ms时隙或15s租约无法证明正确，因此拒绝该替代方案。
KILL 原因：该候选未达到双配置确定性PASS，零违规计数不能替代缺失的目标连接证据。
后续重跑前提：仅在可证明未发出HTTP数据的传输分支规范重申许可，保持原调用截止时间、幂等/配额fence及发送后错误不重试；增加回归和全量race后重新协调安静窗口双样本验证。

T3-B2 / T3-B3 后续证据（追加，保留原始失败）：共享传输层仅对拨号前及TLS后未发出HTTP数据的已知许可过期进行重入，保持原截止时间、90ms时隙与15s租约；对应回归及真实PG根模块race通过（921个通过事件、43个可选条件skip）。正式安静窗口下固定单核与默认双核两份官方runner和独立diff均PASS：total46.422147s/41.798638s、PG656/645、B-vulnerable及Nuclei阳性均1/1、记录的安全违规0；原始报告及diff为 docs/validation/permit-fastpath-stage-b-final-{1,2}.json 及同名前缀diff文本。此证据推翻上述两个错误处理版本的正确性阻塞，不推翻T3-B1的原始失败数据，也不代表已达到孤立分支端到端10x、联合阶段5x、官方fallback下降75%或官方permit写事务下降50x的性能目标。

## T3-B4 — rate-slot expiry cannot certify HTTP completion

编号：T3-B4
日期：2026-12-06
分支 / 目标：exp/10x-permit-fastpath；跨Agent按实际连接IP排他执行，原生请求及helper固定占锁严格遵循真实关闭证据。
失败的具体验证用例：独立Kill Gate Stage 1对父提交3ee39c21fd3606045987723537ffe9370edf9117发现P1反例；Agent A的Count=1许可窗口90ms、IP下次预约200ms，但合法HTTP响应仍可延迟2秒，Agent B在200ms后可取得新速率许可，原有Agent实例内semaphore不能跨Agent排他。
实测与证据边界：此前两份官方样本只观测到IP峰值1，并未覆盖该反例，不能作为全局并发不变量的证明；本次新增真实PG、两个真实Agent、1.6秒延迟响应的回归验证。修复后定向race为30个通过事件、零失败/跳过，真实服务端恰好2次请求、峰值并发1；128个短任务仍为2次permit写事务，另有2次所有权写事务，不能隐藏新增开销。
复现命令：配置CONTROL_TEST_DATABASE_URL后，GOMAXPROCS=1 go test -race -p 1 -count=1 ./internal/control ./internal/agent ./internal/httpadmission -run 'Test(Ownership|CancelledLateDial|HelperProcessGate|Postgres.*HTTPInflight|PostgresTwoAgentsHTTPInflight|PostgresNativeSameAgent|PostgresHelperPins|Postgres.*Credit|PostgresHTTPBudgetShared)'。
真实边界与KILL原因：信用的可准入时间不等于请求/响应/socket完成时间；拒绝以Until、TTL、调大超时或历史样本峰值冒充停止证明的设计。网络分区下没有显式关闭或可靠ConfirmWorkerStopped时必须继续占锁，不能同时承诺无条件可用和排他安全。
后续前提：独立http_inflight quota epoch通过实际IP围栏，原生Body与conn关闭后显式释放，helper须真实结束/进程kill并Wait后排空，保留nonce/attempt/session、取消墓碑和FIFO交接；本次不修改裁判或任何helper目录，也不宣称已串行化原指纹helper内部四组主动模板的既有并发，后者由协调者安排Phase 5单独修复。完整测试、升级和未验证边界见 docs/validation/permit-fastpath-inflight-fence.md；本次新修复尚待独立Kill Gate Stage 2，不复用父提交的官方性能样本作为本提交结果。

T3-B4 后续验证（追加）：最终真PG定向race为67个通过事件、零失败/跳过；根模块GOMAXPROCS=1、-p 1、-count=1全量race为13包通过、958个通过事件、43个具名可选跳过、零失败且零缺PG跳过，精确计数和所有skip名称/原因见 docs/validation/permit-fastpath-inflight-tests.json。额外故障回归先复现了“第二次Close返回ErrClosed时第一次物理关闭仍未完成”、无人持有但首位等待者尚未重试时的新到达者插队，以及相同worker/session/nonce的新旧协议错误继承三处边界，再分别以关闭合并等待、完整到达排队和旧式epoch保留命名空间隔离修复后转绿；这些新证据不改写此前任何失败记录，也不构成本修复的官方性能验收或未修改helper内部并发证明。

## T3-B5 — a wall-clock wire loop cannot promise zero slot loss

编号：T3-B5
日期：2026-12-06
分支 / 目标：exp/10x-permit-fastpath；消除独立Round-2唯一P2验证阻塞，保持全部安全不变量和已过审P1生产代码。
首次失败证据：固定提交142fcd051405117e8d01562c9556dca3de84eb87、Tree59809b7259de474a415ee381c8d2db8a635f1019，独立审核的完整真实私有PG根模块fresh race退出1，957个通过事件、1个失败、43个具名可选skip、0 data race、0缺PG skip；唯一失败TestPostgresSessionCreditHTTPArrivals，原始输出为“http_credit_pg_test.go:143: session micro 128 128 4 4”，即128真实请求、consumed128、permit callbacks和写事务均4，被硬编码2/2断言拒绝。
隔离复核证据：同一固定提交另开全新私有PG，单独fresh复核一次退出0，原始观测actual_arrivals=128 permit_callbacks=2 permit_write_tx=2 inflight_write_tx=2 permit_reduction=64.0x zero_overspeed=true elapsed=14.059306576s；该通过不能覆盖首次完整失败，二者完整保留。
根因与边界：旧断言把物理时钟128次请求必用一个128时隙租约误当不变量；生产take仅跳过已过期或收发保守界无交集的窗口，fixture未启动后台续租，未发现提前续领。128-slot跨度14.06s，单个本地窗口至多85ms减去递送不确定性，任意一个未使用时隙损失都可能使回调/写事务2变4；旧日志无逐时隙记录，不能据此声称定位了唯一历史GC暂停或其时长。
处理与重现：仅修改测试，新增标准库synctest受控时钟严格验证零损失128次分配等于1租约，以及250ms/450ms暂停对应1/3个过期时隙；原有真PG事务微测连续三次严格验证128次传统写事务对2次信用grant/settle写事务。真实wire测试保留128 arrivals、consumed128、峰值1和滚动秒<=10/s，逐租约对账、禁止提前续领/NULL结算/不可观测泄漏，按实测E=expired_slots断言leases=ceil((128+E)/128)与callbacks=write_tx=2*leases；新的物理暂停用例已真实复现E=1、leases=2、unused_tail=127、128 arrivals/consumed、peak1、4 callbacks/4写事务，elapsed14.252112593s，零超速。
复现命令：配置CONTROL_TEST_DATABASE_URL后，GOMAXPROCS=1 go test -race -p 1 -count=3 -run '^TestPostgresSessionCreditHTTPArrivals$' ./internal/agent；GOMAXPROCS=1 go test -race -p 1 -count=1 -run '^Test(PostgresSessionCreditHTTPArrivalsWithExpiredSlot|HTTPCreditDeterministicSlotAccounting)$' ./internal/agent；GOMAXPROCS=1 go test -race -p 1 -count=3 -run '^TestPostgresHTTPCreditMicroWriteTransactions$' ./internal/control；GOMAXPROCS=1 go test -race -p 1 -count=1 -json ./...。
KILL范围：废弃真实时钟必定2/2的错误验证前提，不废弃有界信用租约；没有扩大90ms窗口或15s TTL，没有隐藏续领或放松安全裁判，未改任何生产Go文件，也未运行官方bench。详细证据和具名skip见 docs/validation/permit-fastpath-credit-micro-stability.md 及同目录credit-micro-tests JSON；旧T3-B1至T3-B4全部保留，官方Stage2结果仍属于固定父提交，由Round-3独立裁判决定复核/复用。

T3-B5 最终验证（追加）：真实私有PG定向原wire用例-count=3连续三次通过，每次128请求/consumed128、peak1、expired_slots0、permit callbacks2/write_tx2；受控时钟+强制wire损耗5个事件通过，实际强制wire损耗已量化为expired_slots1、unused_tail127、grant/settle各2次、真实4/4且零超速；原有DB事务微测-count=3共3次通过，每次严格128对2。最终真实私有PG根全量fresh race为13包通过、963个通过事件（432顶层、531子测试）、0失败、0 data race、43个具名可选skip（Agent25、Control14、PoC policy1、rule source3）及0缺PG skip；全量自身同时记录普通wire的2/2和强制损耗wire的4/4。精确输出、所有skip名称/原因和原独立Round-2输入哈希见 docs/validation/permit-fastpath-credit-micro-tests.json；仅2个测试Go文件及验证文档/本记录变动，生产P1代码完全未改。


## P5-1 — unchanged full collection and one in-flight request per IP impose a conditional 10-second floor

编号：P5-1
日期：2026-12-06
分支 / 目标：exp/10x-phase5-integration；从main提交32e398da99cc5506d0257a457348f6fdf2e297a2集成，在零漏报、实际IP并发<=1、wire<=10/s、所有安全违规0及全部现有采集语义不变前提下，官方五场景总耗时<=5.33s。

只读边界证明：bench/harness/fixtures.go中的E-tarpit-0/1每次HTTP响应固定等待3s/5s，所有路径均经过等待；bench/judge/judge.go要求任务全完成、核心HTTP22及其余召回，但没有单独强制tarpit图标次数。因此不可变靶场与裁判单独只能推出至少一次5s完整响应，即T>=5.0s，不能把它写成普遍大于5.33s的数学证明。另在主人确认保留的web-full-v2完整采集语义下，根页面未链接图标仍需通用/favicon.ico fallback；不能从根页面推断图标不存在，也不能把其他URL的响应冒充该图标证据。两次请求在实际IP并发<=1约束下必须串行，所以即使所有初始化、调度、CPU、PG和其他网络代价为0，T>=max(2*3s,2*5s)=10.0s；这是有明确语义前提的条件下界。

失败的具体验证：原样bench/run_benchmark.sh与独立diff均PASS仍未达到<=5.33s或追加冲刺10.5–12s。集中冲刺最佳中间样本14.768963581s，A+B+C+D全部任务实际完成14.555021s；最终冻结代码默认16.258923784s、单核20.502966697s，A+B+C+D分别16.061726s/20.234372s，不能用旧最佳冒充最终代码验收。最终默认两个tarpit首次领取1.162601s/1.230805s，单核1.508154s/1.593283s；各自均2次非service HTTP，HTTP总量234、核心22、端口1133、Nuclei1、DOM3/3，所有安全违规0，实测单IP峰值1、最大wire RPS9。默认/单核相对黄金53.289s为3.278x/2.599x，相对合龙参考43.373s为2.668x/2.115x。83项HTTP排队中位仍10.065129s/11.937801s，不能声称已消灭全部调度开销或逼近硬件极限。

复现命令：通过SHEN_GO_BIN、SHEN_WEB_GO_BIN、SHEN_CHROME_BIN、SHEN_NUCLEI_BIN、SHEN_PG_BIN_DIR发现工具；GOFLAGS=-p=1 bench/run_benchmark.sh；go run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json；另固定GOMAXPROCS=1重跑。原样报告/diagnostics的SHA256、准确时间戳提取、RPC及PG数据见docs/validation/phase5-10x-metrics.json，真实输出与验证边界见docs/validation/phase5-10x-integration.md。

KILL范围：在保留完整根页面与未链接图标采集、实际IP并发<=1的语义前提下，停止声称5.33s可验收；不KILL跨IP并发、进程常驻、关闭证据或后续压缩10s之外的工程空间，也不把本轮未达10.5–12s解释成数学不可能。严禁删fallback、改靶场延迟、改裁判或以目标名称/IP/内容特判作为替代方案。
后续重跑前提：新的通用采集语义须由主人明确改变并独立证明零漏报，或者在相同语义下继续优化调度/CPU/PG争用；保留本记录并追加实测，不删除旧失败。

## P5-2 — parallel helper startup does not remove permit delivery or CPU costs

编号：P5-2
日期：2026-12-06
目标 / 上下文：在同一完整采集语义下用多路probe、主动/被动独立matcher与异步冷启动压向10.5–12s；保持所有原有时隙、TTL、超时、配额、身份及目标守卫。
失败的具体验证及数据：中间候选19.232231961s，独立裁判FAIL，core21、Nuclei0，根因是递送时valid_for_ms=0被当非法许可，B主动链路中断；不能凭errors=[]或安全计数0冒充通过。另一个冷启动并发候选19.536549662s，裁判FAIL，core21、Nuclei1，出现实际TLS网络超时，未放宽超时以掩盖。bounded内存去重初版在HybridMap.Scan回调内再次读取同一map，定向用例死锁，SIGQUIT定位锁重入后改为先提取有界keys；失败版本已淘汰。matcher nice=10的官方PASS样本仍约17.777s，达不到预定冲刺阈值，最终改为2；不把单一优先级调整包装成10x方案。

实测归因：隔离引擎EOF冷启动wall1.77s、user1.39s、sys0.20s，CPU样本主要为规则解码/引擎索引；临时pprof overlay看到Control/Agent进程11.25s样本中connect sweep5.64s，syscall6.83s、Control HTTP1.68s（inclusive可重叠），不是单纯matcher锁。该overlay仅诊断，未改受保护源码，也未用于官方加速宣称。最终默认/单核permit回调323/354、P95231.466432ms/698.746136ms、PG写872/888，均保留不利数据，不以总耗时改善推断每个子系统都变快。

修正与复现：只在确定尚未发HTTP数据的既有传输分支以同一序号和原截止时间续领已过期许可；零TTL回归、同IP四worker慢body回归和真实PG交接/lane回归均保留。工具由环境发现后运行官方双配置benchmark及三module GOMAXPROCS=1、GOFLAGS=-p=1、go test -race -p 1 -count=1；精确最终fresh结果及首次失败/可选skip见Phase5验证报告。
KILL原因：淘汰失败候选及“并行一定足够快”的推断；最终正确性PASS不代表10x或10.5–12s冲刺达标。后续只能以新的原样官方数据和完整回归追加推翻证据。

P5-1 / P5-2 最终验证（追加）：最终真实新建私有PG根模块fresh race 15包PASS、1100个通过事件（487顶层/613子项）、0失败、0 data race、18个具名可选skip且0缺PG skip；Fingerprint 158个通过事件、4可选skip、0失败/0 data race，四worker八个慢URL实测requests8/matched8/peak1。Web实际210个通过事件、14可选skip，缺少既有特权隔离launcher导致7顶层组/10子项共17失败事件、0 data race、0新增失败；没有改隔离检查求全绿。真实PG闭环fixture已从手工许可升级为仅自建loopback显式准入的真实permit/ownership状态机，且每次仍验证默认生产guard拒绝；导航测试listener只修正未发送即关闭连接的EOF处理。前两轮失败与全部skip/包耗时/原始日志哈希保存在docs/validation/phase5-10x-tests.json，最终两份官方benchmark与diff均PASS但5.33s与10.5–12s冲刺目标仍未达到。

## P5-P1 — joining template workers is not a physical TLS close proof

编号：P5-P1
日期：2026-12-06
失败版本：24bbf493c102c78749a1d364dc9671509bdb8687，Tree a271c1f988a6ec4d23a485f12cc9d0af57f750d5；独立Kill Gate Stage 1裁决CHANGES_REQUESTED，唯一P1为主动helper无条件声明sockets_closed=true，Stage 2未执行。旧性能与普通慢body测试不能覆盖此关闭证明缺口，保留P5-1/P5-2全部历史。

协议边界及失败用例：Go 1.25.3的http.Transport.getConn在脱离请求取消的后台dial/TLS仍存活时即可返回取消；恢复TCP DialContext的ctx不覆盖之后的隐式addTLS，CloseIdleConnections也不join这些操作。旧版在roundTrip返回时释放实际IP gate，且即使单规则超时仅进入Active.Errors/partial，外层nil error仍可携带true证明，导致同进程新连接或跨Agent epoch交接早于旧socket关闭。另核对persistConn.closeLocked先减MaxConnsPerHost再Close，故不能用连接计数代替物理关闭完成。这些是指定工具链源码和生命周期反例，不冒充新跑的旧版benchmark故障。

KILL范围：废弃“模板worker已join且CloseIdleConnections返回即所有socket关闭”的证明前提；保留主被动lane、常驻ownership、信用时隙与其余已审优化。新实现必须完整跟踪TCP及自定义DialTLSContext中的握手，关闭前拒绝新dial、取消并Wait全部已开始的dial/TLS、合并等待底层Conn.Close；错误或未知关闭继续保持false并让Agent执行kill+Wait，不得用TTL/超时推定关闭。

修复证据：新增真实TLS握手停顿、后台dial/物理Close显式barrier、同池重拨、不同IP进展及等待取消回归；定向race-count=3为39个通过事件、0失败/skip/race。真实PG与race仪器化Fingerprint helper定向-count=3为9个通过事件，六次子用例峰值1；Close barrier期间无IPC证明且远端epoch不能接管，释放后成功关闭证书true可交接，注入Close错误证书false须真实kill+Wait。最终两模块全包fresh结果、全部具名可选skip和原始输出哈希见docs/validation/phase5-active-lifetime-fix.md及同名前缀tests JSON；本轮按明确指令未跑官方benchmark或Web模块，待独立Round-2统一Stage 2，不复用旧样本作为新提交性能证明。

复现：配置运行时Go工具链和真实helper/CLI测试变量；Fingerprint module内GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=3 ./... -run 'TestActive(TLSCancellationJoinsPhysicalCloseBeforeNextIPRequest|LifetimeBarrierKeepsSameIPAndAllowsIndependentIP|PlanClosureProofOnPartialTLS|WorkersSerializeActualIP|KeepAliveAndSeededPath|TrackedTLSNegotiationAndKeepAlive|PoolRedialJoinsPreviousPhysicalClose)$'，根模块配置新建私有PG及race测试helper后以相同参数运行TestPostgresFingerprintTLSClosureCertificateAndHandoff，再分别全包-count=1。后续仅凭物理关闭及完整Wait证据追加推翻，不能删原失败。

P5-P1 最终验证（追加）：实际设置真实CLI变量后Fingerprint全包fresh race为170通过（66顶层/104子项）、4具名可选skip、0失败/0race，1包201.437s；全新私有PG根模块15包PASS、1103通过（488顶层/615子项）、18具名可选skip、0失败/0race/0缺PGskip，Agent206.032s、Control155.743s。新增PG证书回归既在-count=3中9事件通过，也在根全包实际执行；四worker八URL仍8请求/8命中/peak1，HTTP/1.1与h2保持2请求/1连接的正常复用。首次FP全包因未传真实CLI变量多出一个可选skip的167/5结果也保留在测试JSON；最终结果没有将该skip充作通过。独立Round-2需按验证报告构建race测试helper并设置TEST_FINGERPRINT_LIFETIME_BINARY，重新审核及统一运行Stage 2；本轮不宣称已独立通过性能Kill Gate。

## P6-RAW-CONNECT — 非阻塞 RawSyscall 微测不能替代全链路收益（KILL）

日期：2026-12-06。分支：`exp/10x-phase6-arch`，起点 `f90eb11b0031f5c22e8baedeb00ec1c8d0a66356`。
事前目标：完整端口阶段不超过 2.5 秒、全场景不超过 10.8 秒；仅保留端口微测至少 1.25 倍的候选进入全链路验证。
背景：Linux 非阻塞 TCP socket 的 connect、SO_ERROR 和无 linger close 频繁进出 Go 的 syscall 调度器；尝试对 amd64/arm64 直接使用 RawSyscall，并每 32 次拨号让出 Go P。仍扫描完整区间、完成真实 TCP 握手，不推断开放端口。

实测：固定单核、65,535 端口、槽宽 1/16，原样分别 `1.614821248s / 1.313504889s`，候选 `0.972235443s / 1.022862544s`，开放端口召回和停止回归 PASS。
但进入官方全链路的开发样本为 `15.39527224s`、port `9.429s`，远未满足端口目标；此前样本 port `7.997s`。该轮同时启用了三个 slow service 槽，不能把全部差值归因于 RawSyscall；微测也没有包含 namespace、服务、PG、多个 helper 与 Chrome 的 CPU 竞争。因此没有可审核的全链路端口加速证明，不以微测宣传系统加速。

KILL 原因：没有兑现端口事前目标，额外 ABI/unsafe 与非阻塞假设的维护成本缺乏足够收益支撑；编译路径已撤回到标准 syscall，只保留有界让出调度。被否定候选保存在 `experiments/phase6-arch/raw-syscall-kill.patch`，不是生产实现。
复现：在干净隔离分支执行 `git apply --unidiff-zero experiments/phase6-arch/raw-syscall-kill.patch`，再执行 `GOMAXPROCS=1 GOFLAGS=-p=1 STAGE_B_CONNECT_MICRO=1 go test -p 1 -count=1 -v ./internal/agent -run '^TestConnectSweep(Micro|PositiveRecallAndStoppedExecutor)$'`，以及环境发现工具后的 `GOFLAGS=-p=1 bench/run_benchmark.sh`。补丁在本次最终源码上的 apply 检查通过；重跑已包含后续调度修复，不能冒充原开发版本的逐位重建。
重跑/推翻条件：在相同冻结版本对照，双配置官方裁判、完整端口覆盖和生命周期 race 全部通过，并同时证明端口阶段改善及主线程/Control 不被 syscall burst 饥饿；保留本条失败。

## P6-BATCH-DEVELOPMENT — 批量协议与共享锁升级的失败版本（KILL）

日期：2026-12-06。目标：批量控制面仍须保持完整端口、HTTP、Nuclei、DOM 召回和 maintenance/attempt/session 围栏，不能只看总时长或写事务。
失败用例一：旧 benchmark adapter 只解析单项 `task`，批量 `tasks` 中五项端口任务未收到完整 `test_ports`，官方开发样本 `13.918s`、port 0、core 2，明确 FAIL。修复仅对每项应用原有完整区间转换，并观察冷信用的真实 lease schedule；未改靶场、内容、延迟或裁判。该样本不提供性能证明。
失败用例二：合并信用结算后，同一 worker 的多事务持有 SHARE 锁再升级诊断汇总 UPDATE，存在互等结构；开发样本 `24.673s`、PG 501、core 18/22、HTTP 222，裁判 FAIL。原样日志还出现 completion 500 重试和 service deadline，未保存具体 PG deadlock PID，不能把每个 500 的唯一原因都写成已证实。诊断汇总改为 `FOR UPDATE SKIP LOCKED`；它只影响显示摘要，task/quota/epoch 围栏仍独立持锁，新增真实 PG 双 SHARE 持有者回归。
失败用例三：开发期全包 race 中 `TestAgentPoolPauseControlResume` 超时，批量空响应没有转发 `worker_maintenance` 原因字段；已补齐原因，并让测试的响应闸门识别 `tasks`，保留旧 `task` 兼容。该开发期运行中源码仍在变化，不计最终冻结代码验收；结果和失败名称单独保留。
复现命令：配置真实私有 `CONTROL_TEST_DATABASE_URL` 后执行 `GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=1 ./internal/control ./internal/agent -run 'Test(Postgres(BatchClaimReplayAndColdOwnership|AtomicFinalBatchAndHTTPRelease|CompletionWaveAtomicReplayAndSharedWorkerSummary)|AgentPoolPauseControlResume)$'`，再运行官方双配置基准。具体样本指标及输入哈希见 `docs/validation/phase6-arch-10x-metrics.json`；最终验证见同名前缀报告。
KILL 范围：淘汰遗漏批量适配、遗漏 maintenance 原因和阻塞式诊断锁升级的版本；不能将 errors 数组为空、安全计数零或某一阶段为零冒充完整召回 PASS。后续只追加真实复验，不删除这些失败。

## P6-EPOCH-ACK-GAP — 领取的新 epoch 不能因旧释放确认延迟而失去跟踪（KILL）

日期：2026-12-06。目标：批量领取、初始所有权和合并释放必须在丢包、取消及重放下保持每个已授 epoch 可排空，不能牺牲状态机隔离以减少 RPC。
具体失败：`TestInitialGrantDuringReleaseAcknowledgementRemainsTracked` 模拟旧 epoch 的数据库释放已提交、但本地 HTTP ACK 尚未递送，此间领取到同 IP 的新 epoch；`installInitialHTTP` 因旧池项仍为 `releasing` 而跳过新项，旧 ACK 到达后删除旧项，新领取任务也没有 `releaseInitial`。取消发生在拨号前时便没有已登记的新 epoch 可用于显式排空。
实际回归：`GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=1 ./internal/agent -run '^TestInitialGrantDuringReleaseAcknowledgementRemainsTracked$'` 退出 1、包耗时 `0.033s`，输出 `new committed epoch was discarded while old release acknowledgement was pending`，无 data race。该用例是确定性的内存状态机交错，不冒充真实 PG 丢包注入、wire 重叠或云实例泄漏实测。
协议边界：数据库释放提交与本地确认并非同一个时刻；一个以 IP 为唯一键、只保存一个本地 epoch 的池，不能随意丢弃确认间隙中的新授予。普通成功基准的五类违规为零也不能覆盖这个反例。
KILL 原因及处理：组合方案同时未达到 5.0/10.8 秒、PG 少于 200、permit P95 低于 20ms 等预定门槛，又增加了上述正确性缺口；停止扩建该方案，全部生产代码回退基线，完整失败候选和回归保存在 `experiments/phase6-arch/architecture-kill.patch`，没有删除失败。
复现：在基线独立实验分支执行 `python3 experiments/phase6-arch/materialize.py`、`git apply --unidiff-zero bench/.cache/phase6-architecture-kill.patch`，再运行上述命令。素材化只复用固定基线已有的 metadata 拒绝值，公开模板不新增非回环地址字面量。后续重跑必须显式跟踪已授但尚未可安装的 epoch，证明 ACK/领取/取消交错、迟到帧、FIFO、会话轮换和真实 PG 交接全部通过，再附双配置官方性能输出；不以延长 TTL 或确认进程未停时提前释放补洞。

## P6-PROTOCOL-5 — 完整主动规则与既有信用时隙下的 5 秒目标（条件 KILL）

日期：2026-12-07。起点仍为 `f90eb11b0031f5c22e8baedeb00ec1c8d0a66356`，保留归档提交 `775066b49d950d02c951a11a1125016972616c3e` 及上述全部失败记录。
目标及前提：A+B+C+D 全部完成不超过 5.0 秒；主人明确保留零漏报 `web-full-v2`、冻结完整规则、110ms 信用 slot、90ms 执行窗口、实际 IP 并发不超过 1，以及全部关闭和所有权证明。

真实请求证据：外部只读观测记录 B-vulnerable 的 48 次实际 HTTP：采集 2、主动 matcher 45、PoC 1；共 38 个 method/path、42 个 method/path/header identity。六个额外同 method/path 出现不能直接等同于六个可删请求：主动层 48 次 SDK 调用已通过既有缓存复用三次，其余重复 GET 所属单元关闭缓存，POST 不复用响应。未证明可以在一般有状态目标上安全再合并，未使用靶场内容或 IP 特判。
条件下界：单独 10 RPS 对 48 请求只给出 4.70 秒发送跨度，不能写成普遍大于 5 秒。保留 110ms slot 和 90ms 窗口时，即便给予首尾窗口最有利偏移，发送跨度仍至少为 `(48-1)*0.110-0.090=5.080s`，尚不计初始化、响应及完成。该结论依赖当前协议和完整请求图，不是任意 10 RPS 实现的算法下界。协调者已在决策门控明确同意此条件 KILL，未授权改变时隙或省略采集。

完整慢目标边界：E0/E1 均继续请求根页与未链接的通用 favicon fallback；5 秒目标的两次串行请求仍有 10.0 秒网络等待下界。后续观测中两次请求全部存在，未把领取时间冒充实际起飞时间。
复现：工具通过 PATH / SHEN 环境变量发现，运行 `GOFLAGS=-p=1 bench/run_benchmark.sh` 及 `go run ./bench/diff_baseline.go --baseline bench/golden_baseline.json --report bench/report.json`；外部 Go overlay 仅记录现有 handler 收到的 method/path/时刻及 SDK 缓存决策，不改靶场行为。脱敏请求清单、原始 profile 哈希与方法见 `docs/validation/phase6-pprof-sprint-metrics.json` 及同名前缀报告。
后续推翻前提：主人改变信用协议或规则语义，并独立证明新协议配速、安全与完整召回；或者证明通用、无状态机退化的额外响应复用成立。不能删除本条，不能以降低速率精度、扩大窗口或跳过 favicon 取代证明。

## P6-PPROF-CPU — 计算工作量、等待与尚未达到的完整流水线目标

日期：2026-12-07。目标：在既有协议和完整采集下压向约 10.5 秒，先真实剖析再定点优化，拒绝盲目重建所有权/ACK 状态机。
实测：洁净源码 traced 诊断总计 30.334540507 scheduler CPU-s（CPU PROF 的 user+system 为 30.939923342s），最终修正候选为 24.142702288 scheduler CPU-s（user+system 24.261197886s）；同一可执行文件内的 Control、Agent、harness 只能合并计进程 CPU，不能伪造独立三进程数值。traced 样本有观测开销，洁净样本还短暂重叠过一次外部 pprof 摘要命令，不用其 20.780 秒作为空闲宿主时延对照。
边界：前一候选的 24.781358240 CPU-s 除以两核约 12.39 秒，最终样本的 24.142702288 除以两核约 12.07 秒，都只是相应实现工作量的理想两核执行时间，不是不可跨越的算法物理极限；诊断 CPU 也不能与另一次未剖析时延相除冒充精确利用率。pprof 同时显示 CPU 竞争、helper 启动、IPC 及 permit 等待，不能把全部时间归给 PG 写事务。

已按剖析定点减少非阻塞 connect 扫描 syscall 调度及失败 socket 分配、FingerprintHub 重复 JSON/YAML 转换，并修复 probe/browser 的独立 IP 槽位限制。新 AF_UNSPEC 复用只针对已失败断开的 TCP socket，成功连接和超时连接均物理关闭，完整区间和跨目标回归保留；单核 65,535 端口微测为 0.588951218/0.563350608 秒（宽度 1/16）。这改变了旧 P6-RAW-CONNECT 的前提，但最终端口阶段仍为 5.335/5.533 秒，不能删旧 KILL 或声称端口 <=2.5 秒达标，也不能外推为 Masscan/raw SYN 性能证明。
未实施的额外尝试：协调者限一次低风险减 CPU 评估；permit precheck 仅投影 endpoint 字段没有 3–4 CPU-s 的可审核净收益，未实施、未编造加速样本。共享 matcher 引擎及批量 ACK/释放需要更大生命周期改动，未进入生产 diff。旧 ACK 间隙失败原型仍封存，不能称其回归被当前版本修复。
KILL 范围：最终默认 13.379251479 秒、固定 GOMAXPROCS=1 为 15.065331373 秒，均完整裁判 PASS，但约 10.5 秒、PG <200、permit P95 <20ms、HTTP 排队中位 <1 秒和 browser <=2.5 秒均未达到。不能把未达标归结为普遍不可能；收敛范围及剩余准确数字见验证报告，后续只能追加新的同语义实测。

## P6-POOL-AND-DECODER — 并行候选的召回缺口不能被 errors=[] 掩盖

日期：2026-12-07。失败一：首个并行浏览器开发样本 total 15.855438445 秒，errors=[]，但 DOM/截图只有 2/3，裁判明确 FAIL。该轮没有记录 partial 原因，时间线和 busy RSS 与旧逻辑永久标记池 retire 相符，不能写成直接捕获了唯一因果。修正只在无活动 context 时应用既有 idle RSS 回收，保留动态内存/PSI 准入和 context heap cap；新增 busy lease 退役回归，后续真实官方双配置 DOM/截图均 3/3。

失败二：FingerprintHub 直接 JSON decode 快路径虽然通过原靶场，但 JSON 会接纳 YAML tag decoder 忽略的大小写/Unicode 折叠字段。外部负对照移除兼容 guard 后，`TestHubBatchNeutronParity/yaml-uppercase-condition-ignored` 和 `yaml-unicode-field-ignored` 确定性失败，batch=false、历史 neutron=true，存在规则语义漏报。该无 guard 版本 KILL；12.743563158 秒等早期普通候选只能作为探索数据，不能充作最终可交付版本验收。
修正及复现：非 ASCII 小写规范字段、非 JSON 值以及 scalar coercion 均回到历史 YAML 路径；canonical JSON source hash 不变。运行 Fingerprint module 的 `GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=1 ./... -run '^TestHubBatchNeutronParity$'`，包含 numeric-word、uppercase-condition、Unicode-status 三项与真实 neutron matcher 对照。移除 `jsonFieldsPreserveYAML` 检查可复现上述两个失败，保留检查则全通过。最终修正代码的双配置基准与三模块 fresh race 单独记录，早期 PASS 不能覆盖这两个非靶场反例。

## P6-TLS-WATCHDOG — 成功握手取消 watchdog 不能同时启用其关闭分支（KILL）

日期：2026-12-07。失败冻结对象：`f598a70e795d59df5b25dc450ff8fccfa7318092`，Tree `0f2d5cd03b06f75f6d6ffafcac069d61987e3b8b`；独立 Round-2 Stage 1 已 0-BLOCKER，双配置官方及独立 diff PASS，但根 fresh race 中 `TestFullWebRealNavigationEvidence/multihop_resources` 在 0.30 秒失败，父子共 2 个失败事件、0 data race。原错误为 HTTP start 重定向到同一回环端口的 HTTPS secure 时出现 `readLoopPeekFailLocked: read tcp ...: use of closed network connection`。随后同一冻结对象、同一真实 helper 的隔离 `-count=20` 为 20/20 子项通过、40 通过事件、0 fail/skip/race、wall 21.206281 秒；这些通过不能覆盖或解释首次失败。

根因：固定 full-profile 使用的 fastdialer v0.5.19 `closeAfterTimeout` 在成功握手取消时，先取消 handshake-done context，再取消 timeout context；其 goroutine 若此后才进入 select，两个 Done 都已关闭，仍可选择 timeout 分支并 Close 已成功返回的 TLS socket。该取消不表示真实 deadline 到期；错误发生在客户端本地，net/http 的空闲 readLoop 可以在登记首个待收响应前观察到关闭。测试 listener 的 deferred Close 尚未执行，2 秒 peek deadline、1 秒网络预算和 5 秒 entry deadline 均不能解释 0.30 秒内的这次提前本端关闭；保持 listener 与 admission 状态机原样。

确定性反例：新回归以 channel barrier 把成功取消的两个 Done 都置为 ready，确定选择 SDK 可达的 timeout 分支，再等待 transport 的第二次 Close，强制复现上述精确 readLoopPeekFailLocked 错误，不用 sleep 或随机命中次数决定结果。将新回归与父提交的原 full.go 经仓外 overlay 组合，20 次均在 admitted=true 子项失败；修正源码的同项和 TLS 取消/物理 Close barrier 回归均 20 次通过。旧首次失败没有事件栈，不能声称重建了那一次的全部调度；本轮通过可达故障机制、相同错误路径及前后确定性对照验证修复，不把隔离重跑成功当根因证明。

最小修复：仅在 full-profile 原本有 SDK TLS dialer 时，以相同固定 TCP dialer、SDK TLS cipher/min-version/renegotiation 设置与 SNI，在既有 admission context 内显式 HandshakeContext；整个 dial+TLS 继续由同一 BeforeDial/AfterDial 跟踪，失败时同步 Close，再交还控制。新增取消回归保证物理 Close 未完成时 RoundTrip 不能结束。没有新增请求重试、延长 timeout 或修改 ownership/credit/SSRF/httpsLocked/完整 favicon 语义，也不将 nil TLS dialer 的既有分支改写。
复现：Web module 中 `GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=20 -json . -run '^TestFull(TransportCanceledHandshakeWatchdogCannotCloseSuccessfulTLS|TLSCancellationJoinsPhysicalClose)$'`；根模块设置真实 TEST_WEB_PROBE_BINARY 后以相同参数执行 `./internal/agent -run '^TestFullWebRealNavigationEvidence$'`。父源码负对照、真实新建 PG 的全三模块 fresh 结果和全部具名 skip 见 `docs/validation/phase6-navigation-lifetime-fix.md` 及测试 JSON；本轮未把旧 benchmark 数字冒充修复后新性能，生产 Go 修改需独立 Round-3 Gate 决定重测双配置。
## HTTP-IR-MULTIPATH-SINGLE-REPLAY — 多 path 不可降成一个被动响应（KILL）

- 日期：2026-12-07；分支 `yimingy72/http-ir-offline-contract`；起点 `9338281fc501eb1b3e0d796dcec04da0afcf3c85`。
- 目标：第一阶段离线等价转换，匹配与完整结果差异必须为零；未设性能阈值，未做性能收益实验。
- 尝试与失败：初稿把一个 request block 中的多个 path 当作一个可重用本地匹配程序。在本地 Nuclei technologies/exposed-panels 语料首次对拍 187 条候选时，`TestHTTPIRNucleiParity` 在 7.83 秒失败，错误为 `Get "http://fixture.invalid/shop/": no matching complete response evidence`；实际条目是 `http/technologies/shopizer-detect.yaml`，含 BaseURL 与 BaseURL/shop/ 两个 path。执行只使用拒绝一切未提供响应的 `fingerprintReplay`，真实目标网络请求为零；7.83 秒是共享宿主测试耗时，不是性能测量。
- 硬边界与 KILL：现有 Neutron 单元会展开两个请求；现有被动 runtime 只回放独立单请求单元。一份响应不能完成第二个 URL 的义务；不得绕过旧 `independent` 条件、伪造响应或补发网络请求。已删除该转换准入，多 path 保持原完整单元；候选等价数从 187 降为 186。
- 复现：`go -C cmd/fingerprint-worker test -race -p 1 -count=1 -run '^TestHTTPIRNucleiMultiPathRemainsLegacy$' -v .`。该确定性合成用例验证旧单元非 independent、一个本地响应回放失败、新适配器保持 retained；全语料对拍通过 `tools/http_ir_validate.py` 复现。
- 重跑 / 推翻前提：仅在后续版本提供按原顺序冻结的多响应请求链证据、完整完成账本与独立审核后重验；不得删除本次失败。修正后 186 条、930 次合成本地响应判定、156 次命中，匹配与完整来源结果差异为零；这些有限样本不证明全量线上回放。

## HTTP-IR-REVIEW-V1-EQUIVALENCE — 严格解码与 source view 不能靠小样本零差异推定（KILL）

- 日期：2026-12-07；分支 `yimingy72/http-ir-offline-contract`；失败对象 `ac3dc49a84a5fcdb1738065e97f9467b248b60bd`，tree `e903c4e8e850fd0eb2b80d85e615934334b1aa55`。目标为本地匹配与完整输出零差异，未设性能阈值、未做收益实验。
- 原独立六项测试在修复前重跑，实际 2 PASS / 4 FAIL、exit 1，package 0.233 秒（共享宿主 testcase 时间，不是 benchmark）。失败包括：encoding/json 接受 `Op` / `OP` 别名并覆盖字段；未提供 EHole body 被当成正常阴性；Hub `a*` 对 body ` ba` 的旧 hits 为两个空值再到 `a`，新侧丢失详情；完整 decoded body 带 Content-Encoding:gzip 时旧 Nuclei replay 不命中，新侧共用 Hub header 却命中。全部通过无网络接口或固定 fingerprintReplay 执行，真实目标请求数为零。
- KILL 范围：v1 便携解析边界、缺失必需字节的阴性计数、仅取第一处 regex match 的 Hub 详情及跨源共用未清洗 header 投影。原独立报告、测试与日志均保留不改；不能用原有限 corpus 的 0 diff 覆盖这些反例，也不能改旧生产 oracle 或放宽 admission 迎合新 IR。
- 修订：离线 adapter/profile/evidence view 升为 v2；精确匹配声明 JSON key；必需视图缺失给 Unknown；Hub/Neutron 取首个非空 occurrence，Fingers 保留首 capture；Nuclei 使用独立 decoded replay 视图。原六项测试修正后 6 PASS / 0 FAIL，原测试源码不变；额外完整 Frame/Match、编码头/all/raw 视图与 typed missing 回归另列。
- 复现：保持原独立材料只读，运行 `python3 tools/http_ir_review_check.py --review-dir "$HTTP_IR_REVIEW_DIR" --artifacts "$HTTP_IR_ARTIFACTS" --out "$HTTP_IR_RECHECK_OUT"`；它仅生成当前工作区的 overlay 与调整审计输出路径的脚本副本，保留源文件 SHA，检查运行前后原件一致。修复前/后日志和单边/成对分母更正见 `docs/validation/http-ir-offline/VERIFICATION.md`。
- 重跑 / 推翻前提：新版本只能据独立反例与完整可核查逐输入结果重新审核，不能声称所有输入空间或生产重放已证明。B5 的旧 181,121 实际为 181,006 paired 加 115 单侧断言；本轮 missing-header 双方实际执行，Nuclei/Wapp 全部正负输出持久保存并独立计数，原错误声明留在旧提交可复查。

## BROWSER-WAF-SCRIPT-001 — CSP / CDP 禁脚本不能单独约束 Obscura（KILL）

- 日期：2026-12-07；分支：feat/browser-https-waf-ui。
- 目标：识别 WAF 后仅截留静态页面，挑战脚本执行、验证接口请求和第三方请求均为零；本项没有加速宣称或阈值。
- 背景与失败假设：认为响应 CSP 或 `Emulation.setScriptExecutionDisabled` 能在 Chrome 与 Obscura 上同时禁止挑战脚本。
- 失败用例：`TestBrowserWAFStaticEvidenceNoChallengeExecution/obscura`，自有回环靶场返回 403、`cf-mitigated: challenge`，内联测试脚本仅设置标记并尝试访问自有 `/solve`。
- 实测：Obscura 接受 CDP 禁脚本调用，但 `typeof window.WAFSolved` 仍为 `number`；CSP 单独使用也失败。两次测试中目标 HTTP=1、许可=1、第三方命中=0、验证接口命中=0，说明网络守卫有效，但不能证明脚本未执行；Chrome 的 CDP 禁脚本还使外部脚本不再产生 Fetch 事件，不能将未观察到的请求编造为已拦截请求。
- 真实边界：固定版本 Obscura 的 CSP / Emulation 实现与 Chrome 不同，成功应答不等于限制生效；禁止以网络被拦住掩盖脚本已执行。
- KILL：删除对上述限制作为唯一安全边界的依赖。识别出的拦截页先转为显式惰性静态 HTML（脚本、内嵌文档转为惰性文本，事件处理器与 Refresh 禁用），原始响应与摘要独立保留；固定源与固定 IP 准入继续有效，不切换引擎、不验证、不点击、不轮询挑战。
- 复现：Chrome 在 PATH，`OBSCURA_TEST_LAUNCHER` 指向已有自有靶场入口；在 `cmd/web-probe-worker` 执行 `GOMAXPROCS=1 go test -p=1 -race -count=1 -run '^TestBrowserWAFStaticEvidenceNoChallengeExecution$' -v .`。复现已删除的不安全假设时，仅在忽略目录创建 `browser_waf.go` 的 Go overlay 副本，将 `browserStaticWAFBody` 的实现替换为原样返回 body、无 blocked 记录（副本只保留 `net/url` import），以 `go test -overlay "$WAF_UNSAFE_OVERLAY"` 运行同一测试；不得改变生产固定源、准入或 OS 隔离守卫。
- 重跑前提：引擎实际执行 CSP / CDP 限制且上述永久测试证明内联脚本、事件处理器和内嵌文档均不执行。现行惰性渲染路径的通过证据另见 `docs/validation/browser-https-waf-ui.md`；它不推翻原始引擎失败。

## CLOUD-HTTP-DELIVERY — 仅延长准入等待不能保证公网同覆盖恢复（条件 KILL）

日期：2026-12-07。起点 `9338281fc501eb1b3e0d796dcec04da0afcf3c85`。目标：修复服务准入与网络预算混用、原生 socket 关闭后仍保留 task 引用、失败 probe 丢弃有效关闭证明，以及 HTTPx 提前失败没有回调的问题，同时保留信用协议的所有安全边界。

协议边界及实测：`TestHTTPCreditDeliveryUncertaintyFailsClosed` 用标准 synctest 时钟，对原生产分配器提供 128 个时隙、85ms 的发送/接收时间不确定区间，结果为 usable_slots=0、issued_slots=0，按设计拒绝。每个本地窗口宽度为 `90ms - 5ms - (received-sent)`；因此整个区间达到 85ms 时，延长任务或重试等待都不能使这一份租约可用。该结果是本地确定性协议反例，不是历史云节点 RTT、线上 PG 时延或实际 wire 流量测量。

KILL 范围：拒绝“把 350ms 等待移出网络计时即可保证所有公网覆盖恢复”或“本地基准通过即证明历史 40 个入口同一根因”的断言。不扩大时隙、不提前释放未知所有权、不绕过目标及固定源守卫。历史 Nginx 缺少请求耗时、准入响应体与 credit lease ledger 导出，无法从 200/409/499 聚合唯一还原每次拒绝的原因；receipt 是 task 高水位，不能把末次 grant_count 的合计当累计信用发放。具体可证链路、父源码 overlay 负对照和本地串行验证见 `docs/validation/cloud-http-coverage-fix.md`。

复现：根模块执行 `GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=1 ./internal/agent -run '^TestHTTPCreditDeliveryUncertaintyFailsClosed$'`。推翻条件：新增实际请求级、可脱敏的时延/拒绝原因/租约证据证明故障条件已经消除，或者单独审核并证明新信用协议在更大不确定区间仍守住实际 IP 排他、配速、版本及物理关闭围栏；本轮没有实施后者，也没有进行第二次云扫描。

## CLOUD-HTTP-ARCHIVE-RACE — 额外全归档审计与默认 600s 包期限（KILL）

日期：2026-12-07。目标：在本地覆盖修复的完整 race 检查之外，额外启用已安装官方 Nuclei 全归档转换与分类审计。设置 `TEST_NUCLEI_TEMPLATES_DIR` 后，单核 `TestAuditOfficialNucleiArchive` 达到 Go 默认 10 分钟包级期限，`scanplatform/internal/pocpolicy` 在 600.212s 真实 FAIL；这是包级 panic/超时，没有单项 fail 事件，也没有 data race，不能被只统计 Test fail 的摘要误记为通过。

执行边界：3.8GiB 共享宿主，检测到同宿主另一个工作区同时在编译；没有独占 CPU/内存，没有本次审计 profile，不能声称已证明唯一 CPU 或内存根因。随后同一额外配置的 `TestConvertOfficialNucleiArchive` 已启动，止损时仅终止本 worker 的该测试进程，记录为主动中止、包失败，不计通过。原失败和中止日志全部保留。

KILL 处理：停止将额外全归档审计与默认包期限组合当作本轮可通过的验收配置；不修改归档测试、模板内容、解析器或规则语义，不放宽任何单请求/任务期限。完整根模块另以原有默认 opt-in 环境执行，两个归档测试如实列为可选 skip，缺 PG skip 必须为零；真实 Nuclei 二进制的回环合同仍实际执行。该处理不把失败全归档审计变成通过。

复现：设置 `TEST_NUCLEI_TEMPLATES_DIR="$INSTALLED_TEMPLATE_ARCHIVE"`，执行 `GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=1 ./internal/pocpolicy -run '^TestAuditOfficialNucleiArchive$'`。后续须单独安排明确的资源与外层测试期限，再完整验证归档审计和转换；本条失败记录不得删除，不能以普通非 race、局部模板子集或环境未设置时的 skip 作为推翻证据。

## CLOUD-HTTP-SHARED-HOST-RACE — 共享宿主资源竞争下的全模块 race（KILL）

日期：2026-12-07。本 worker 保持模块与基准串行，未修改 Fingerprint 生产源码，但共享宿主还有其他工作区的归档测试和 race 编译。07:35:55 UTC 实际 available 177MiB，swap 为 2622/2623MiB，memory PSI some/full avg10 为 73.94%/20.49%。Fingerprint 包在 `TestHTTPOnlyEngineRetainsHTTPIdentitiesAndResults` 阶段达到默认包期限，包级 FAIL 的 wall 为 610.822s；此前 78 个通过事件、1 个 skip、0 data race，不构成完整通过。

止损：在请求串行资源窗口后，仅停止本 worker 随后启动的 Web 验证子进程，记录为主动中止，不计作已知七组 launcher 失败或验收通过；自有脚本回收该轮私有 PG 和仓外测试二进制。没有停止其他工作区的进程，没有修改测试或单任务/网络期限。该资源样本证明存在严重竞争，但没有 profile，不能把每个历史超时都归因于同一硬件原因。

复现条件及后续：相同共享宿主压力、单核 `GOFLAGS=-p=1 go test -race -p 1 -count=1 ./...`，不能保证默认期限内通过。该验收条件 KILL；后续应取得真正串行资源窗口，以新建私有 PG 重新完成 Root、Fingerprint、Web 全套，保留本条和原始失败，不能以局部重跑或延长生产入口期限冒充修复。

## CLOUD-HTTP-OWNERSHIP-RETEST — 本地合同通过仍不能证明公网覆盖恢复（KILL）

日期：2026-12-07。审定部署 HEAD `47e4461509432ca26d2fdc1fc28dfb2d74984542`，tree `265f542bc6048897458ac42e7439cf33d771121d`。目标：以五台 2C/2GiB 节点，原授权的 256 个公网地址、全 TCP 端口、web-full-v2 和完整 Web 开关复核 service/ownership/HTTP 错误修复；PoC 关闭。复用了已审定向检查，没有重跑全库、race 或基准，也没有使用尚未合入的统一内核。

具体失败：多个 browser 任务在正式 `http-ownership` 请求处 context deadline exceeded，permit_grants=0，部分任务达到 35s 期限并重试；service 出现 90s 任务期限、72 次 execution_failures、44 次 attempt 重试、16 个物理任务失败。现场保存了 task/attempt/worker/session、actual IP、epoch/quota/credit 链及请求日志。运行在 641.271356s 后止损取消，1204 个物理任务仅完成103个，取消1085个；TCP 256/256 完整、开放口3994，已接受服务观测57条（识别端口52、timeout观测3），canonical HTTP 22条/8响应/2identified/14明确deadline错误。不能把大量未完成服务排除后声称 timeout 全面恢复；未见旧 without OnResult 错误也不代表新 ownership 失败已修复。

截图实际持久化1张 WebP（1280×720、2182 bytes），已下载解码查看：画面空白、状态partial，JS/DOM为context canceled，不是成功页面截图。平台还自动删除原节点中的三台并创建两台替代实例；后见心跳年龄不能作为删除起因的证明。最终关闭池并正式回收原五台及两台自动替代实例，全七个精确 ID 两次查询缺失、至少60s无重建，活跃任务和占用/unknown配额均0。

观测边界：后段3862条 Nginx http-permit 请求的P50/P95为241/544ms，但没有 granted 响应体及客户端 sent/received，不能将85ms信用交付不确定度边界认作本次唯一已证根因。PG锁快照在取消后采集，不能排除运行中锁等待；节点资源末段与完整Agent日志在回收前未取到，不能宣称全运行0 OOM/0重启。12-04基线使用14GiB名义内存且公网目标跨日变化；本次为取消诊断，不计算同覆盖加速比。

KILL范围：停止以本地合同通过、延长准入等待或一次受控截图成功保证公网同覆盖恢复的断言；保留物理关闭、速率、actual IP、版本隔离及目标守卫，不在线扩大准入窗口。复现入口为精确部署版本和仓外私有的授权扫描配置、正式五节点准备/监控/取消回收流程；凭据通过受保护配置文件读取，真实目标、账号和云资源标识不进入公仓。后续最小修复须对上述失败任务的所有权及停止链给出可复核反例，再独立审核并重新进行完整真实复测；本条失败不得用局部通过覆盖。

复现命令（在已授权五节点、独立5400s保护及正式回收监督流程内，私有输入冻结256目标、全TCP、完整Web、PoC关闭）：`curl --config "$PRIVATE_ADMIN_CURL_CONFIG" --header 'Content-Type: application/json' --data-binary "@$AUTHORIZED_RETEST_INPUT" "$CONTROL_URL/api/runs"`；保存返回的 run ID 后用 `curl --config "$PRIVATE_ADMIN_CURL_CONFIG" "$CONTROL_URL/api/runs/$RUN_ID"` 读取终态，错误任务、epoch与停止围栏应同时取证，不能单凭该汇总重建缺失请求时序。

## LIVE-HTTP-UNSENT-OWNERSHIP — 信用等待占有执行 IP（KILL）

日期：2026-12-07。起点 `47e4461509432ca26d2fdc1fc28dfb2d74984542`。真实五云复测中，三条 browser 在没有所有权授权、没有信用租约的情况下结束；同 IP 的 service epoch 却持续覆盖其等待期。Nginx 分别记录 59/60/61 次成功处理的所有权轮询及各一次 499，而不是一条 RPC 阻塞 35 秒；没有保存这些响应体，不能将 HTTP 200 当作 grant。关联 service 的失败 attempt 有上百份信用租约，但实际 wire 请求没有逐请求采集，不能把 consumed 未结算值当目标流量。后段信用接口 200 的 3788 个计时样本中位 242ms、P95 544ms，不是那三条早期所有权请求的 RTT。

确定性反例：私有回环 PG、真实 Handler、两个 Agent 和实际 Web helper；service 连续两次收到经过 90ms 延迟的真实信用回包，仍无 HEAD 流量。旧 `BeforeDial` 在信用前持有执行 scope，使较短的 browser-phase helper 在 4s 到期时 owner=0、credit rows=0、wire=0，而 service owner=1。只替换起点 transport 的 Go overlay 在最终 fixture 上退出 1。修复将信用等待放到执行 scope 之前，若所有权等待耗尽信用则先回收未发送的 scope 再重试；同例 helper 得到真实响应、关闭证书，service 仍无目标请求并响应父取消。此 fixture 使用 browser 任务预算及同一外层 helper 所有权链，未运行浏览器渲染引擎。

KILL 范围：停止让无 socket 的信用重试长期占有执行 IP；不扩大信用窗口、速率、任务或浏览器期限，不提前释放已开 socket/未知 helper。上述修复不消除已有 85ms 交付不确定性边界，不保证所有公网覆盖恢复。取消后的 PG 锁快照、缺失的末段节点日志不能证明运行中没有锁等待或资源问题；后见心跳年龄也不能倒推云节点删除起因。真实结果及历史失败继续保留，局部通过不代替部署复扫。

复现：配置自建回环 `CONTROL_TEST_DATABASE_URL` 和已构建的 `TEST_WEB_PROBE_BINARY`，执行 `GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=1 -run '^TestPostgresServiceCreditQueueDoesNotBlockHelperOwnership$' ./internal/agent`；旧代码反例只将 `internal/httpadmission/transport.go` overlay 到上述起点的原字节。推翻旧失败须保留同样的跨 Agent 竞争、信用失效和取消条件；公网完成仍需原冻结配置的真实复测。
