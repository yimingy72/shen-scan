# 失败边界登记本

初始状态：**无失败实验记录**。以下是记录规范和未执行的模板占位，不代表已发生的失败或性能实验。

| 编号 | 日期 | 分支 / 目标 | 背景与假设 | 失败用例、实测数据、复现命令 | 真实硬边界与 KILL 原因 | 重跑 / 推翻前提 | 状态 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| TEMPLATE（占位，未执行） | YYYY-MM-DD | branch / measurable goal | context and hypothesis | exact case; measured values; portable command | physical / protocol / engine / model boundary; why KILL | changed prerequisite and required evidence | NOT RUN |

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
