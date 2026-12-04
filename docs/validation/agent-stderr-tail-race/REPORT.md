# 工作项47：Agent stderrTail 并发诊断追加修复

本地实现提交 `50f1eb811025254607489ae247e8c6387d71b1af` / tree `f0cbd6de32e1d2ac9111e99d6b7a9810678667d2`，独立分支 `yimingy72/agent-stderr-tail-race-fix`，唯一父提交为固定HTTPS候选 `f87dfc0543dd8f9b4c4564e21d586c486f7f38bb` / tree `c8f5b6078e619a8e54e5804ecd494a4c25533c38`。后续文档提交不再改产品；最终HEAD/tree、父链、逐文件blob/SHA、清理和保全记录见本机 `.cache/agent-stderr-tail-race-fix/DELIVERY.json`。

实际配置经本会话turn_context确认 **Codex / gpt-6.1-sol / max**，原件为该证据目录 `model-config.json`。未创建子代理。原HTTPS f87、UI `68422ec18a9de75a4b8ce4d4db96fefe1c2723ec`、原961及旧service/HTTP分支和全部证据保持，不混入UI；没有push、PR、merge、部署、生产连接或公网扫描。

## 根因与最小修复

只读复用了独立reviewer原件：`/var/lib/orca/orca/workspaces/shen-scan/https-producer-contract-review/review-evidence/https-producer-contract/` 内的 `independent-pg.log`、`STATIC_REVIEW.md`、`REPORT.md`、`AUTHOR_HANDOFF.md` 和探针。其四例13次实际请求/13个真授权的HTTP合同断言吻合，但helper Error路径发生 `stderrTail.String` / `Write` race，原Go整轮exit1仍保留为失败。

`internal/agent/port.go` 在e9和f87同blob `0b2d70eaf707c768952cf6b1b86e5f62b272c88c`。两个既有helper错误路径均会在stop/Wait之前读取stderr；os/exec的stderr io.Copy仍可能写入同一个slice。该问题基线已有，与C1/C2或SDK limiter指针修复分开。

产品仅在port.go增加7行：一个 `sync.Mutex`、两个方法入口的Lock/defer Unlock以及禁止使用后复制的注释。Write的全部分支和String的字节转字符串/trim/截断标记均在同一实例的锁内，保护slice header、底层字节及truncated。没有移动错误路径的String/stop顺序、等待进程退出、重写日志或helper生命周期，也没有改HTTP guard、预算、限额、内存或并发门槛。

所有11个产品构造点已完整追踪：web_probe.go三处为指针，web_browser.go和browser_capability.go各一处为指针，runPort、Nmap、HTTPX、Nuclei及Nuclei batch各一处为指针，readBoundedAndDrain的一处局部值只取地址给io.Copy并返回string。两个process结构字段也均为 `*stderrTail`，赋值/传入interface只复制指针，没有使用后复制锁实例；没有外部直接修改data/truncated/limit的产品调用。`go vet -copylocks ./internal/agent` 实际exit0作补充核验。

String继续返回读取时的一致尾部快照，不承诺helper此后不会写新日志。原有字节上限、最后字节、TrimSpace、` [truncated]` 标记、Write返回原输入长度以及drain/capture统计解释保持。没有为零limit、非法UTF8等重定义既有语义。

## 旧失败 / 新通过的持久回归

新增 `internal/agent/stderr_tail_test.go`，全部用标准库：

- 单writer交替超过上限的大写入和小溢出写入，两名reader同时String；保留原追加、移动/截断两条分支的真实并发，最后核对精确尾字节和capture统计。
- 空、trim、恰好上限、逐块溢出、单次超限、零limit、UTF8字符中间截断，逐次检查Write原长度及最终字节/标记。
- 长progress后正常/丢包/接口丢包的最后capture行仍保留，coverage解释不变；既有 `TestStderrBufferDrainsAfterLimit` 同时执行。

旧负对照仅把port.go overlay为冻结f87原件，新增测试源码与新代码测试完全相同；该旧文件与e9逐字相同，原文件及blob/SHA保存在 `baseline-port.go.txt` / `baseline-source.json`。旧direct race实际exit1，9组race警告落在String/Write，原始 `f87-tail-race.log` 不修改。它不是重新执行整条e9 PG链，也不将新的同步代码混入旧负对照。

新产品树运行 `^TestStderr` race三次全部通过，0 race、0 skip；普通字节/截断/capture语义和既有drain断言均通过。额外三个Agent回归验证实际helper进程复用、取消/坏回复后的停止重建、能力超时与真实缺能力区分、永久422一次终止/释放，均exit0、无skip。进程复用单元使用自有httptest服务，不计入下述PG请求/中央授权数，也不将它冒称中央授权集成。

## 真实helper Error链与正常对照

本机证据根为 `/var/lib/orca/orca/workspaces/shen-scan/scan-strategy-tail-fix/.cache/agent-stderr-tail-race-fix/`。只另存适配reviewer的测试新增文件overlay、tap和规则bundle；正式产品函数、validator、permit和claim不被替换。PG只选择两个子例，没有重复原14+5+4矩阵或重编helper。

| 子例 | 实际请求 / 真正granted | 正式结果 |
| --- | ---: | --- |
| `upgrade_default_retry_inline_png` | 4 / 4 | HTTP localhost:80→HTTPS443，真实Host/SNI=localhost；active HTTPS302向HTTP的目的地零事务/零额外80连接，segment2 HTTPS200；两个batch200，首段failed/partial诊断保留，原80计费 |
| `upgrade_default_fault_inline_png` | 3 / 3 | 真实主80→443、PNG与HTTPS active完成后，仅tap将native active回包的URL/IP改成外源并附加顶层Error；Agent只上传invalid_active_response失败诊断，无外源active evidence或目标请求 |
| 合计 | **7 / 7** | 新Go PG整轮race exit0，无skip；attempt1、lease/rate释放 |

授权按每个 `granted=true` 原响应、唯一request_id、批次前数据库requests_used和实际流量对账，不以HTTP200或seq代替。故障例batch/complete200和assets1代表错误观察已接收，**不是成功Web主结果**；`Outcome=error`、`Coverage=incomplete`、`StopReason=invalid_active_response` 保持。真实未篡改native输出与三处故障注入分别存IPC；无伪grant，不向 `outside.invalid` 或127.0.0.2拨号。

HTTP合同与race结论分别记录于 `field-audit.json`：主/active真实事务的URL、status、headers、固定IP、Host、SNI/TLS、observed_at、请求/响应头、body SHA，PNG签名/CRC/像素数据和上传稳定字段对账通过；旧direct race失败、新direct与新PG race通过分别保留。原独立reviewer四例整轮exit1、原SDK race、容量失败、中断与所有作者旧证据均未改绿。

## 实际命令与资源

`commands.jsonl` 保存五条真实命令、UTC、cwd、环境、退出码、每阶段df/最小余量和GOTMPDIR；同名 `.log` 为完整输出。根Go为 `/var/lib/orca/.local/go/bin/go` **1.25.3**，没有下载工具链/依赖。统一 `GOTOOLCHAIN=local GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB GOPROXY=off GOSUMDB=off`。

| 记录名 | 选择 / 命令 | exit |
| --- | --- | ---: |
| f87-tail-race | `go test -race -overlay=…/baseline-overlay.json ./internal/agent -run ^TestStderrTailConcurrentReadWrite$ -count=1` | **1，旧失败** |
| synchronized-tail-tests | `go test -race ./internal/agent -run ^TestStderr -count=3` | 0 |
| copylocks | `go vet -copylocks ./internal/agent` | 0 |
| agent-errors | `go test -race ./internal/agent`，精确选进程复用/取消、能力超时、永久422三项 | 0 |
| targeted-pg | 根Go `test -race`，仅新增探针overlay，精确选上述normal retry与Error两例 | 0 |

各阶段经非阻塞 `flock -n --close /tmp/shen-scan-heavy-build.lock` 执行，没有等待占用者。开始前均确认至少700MiB；wrapper设置400MiB/240秒停止边界。本轮最小实际余量1,405,358,080字节，未触发边界，五命令实际运行总计约54秒。PG使用自建user/network namespace，只lo、routes=[]；80/443仅在该namespace，自有PG25507/socket `/tmp/stderr-tail-07db`，只对自有服务启用既有allow-private。PG没有继承flock。

未运行不相关Service/Nmap/Nuclei、UI、全仓或旧大矩阵；未重跑未变化SDK构造race。普通tail/capture检查是叶子单元，不声称运行过真实masscan或生产采集。

## P3来源描述澄清（原报告不改）

原f87报告把 `source-and-binaries-post-sdk.json` 外部commit字段称为二进制“VCS revision为aca7c406（modified）”，该表述不准确。原build_info与本次实际 `go version -m` 均没有 `vcs.*` 字段；没有证据可以称其为可执行文件内嵌VCS。原报告/manifest/二进制保持不变，本追加报告明确纠正这一点。

本轮未编译helper：web helper复用SHA256 `b24586e39fca928bca9750ef4e20dbb32e931cf6de27017bd91a93707d0a6de4`，fingerprint helper复用 `a0b1b74602d49e1274e1f1d02d9f164809d354cfa6c0d1db3281554dc2394026`。来源以原记录的构建命令、冻结helper/共享依赖源码blob和实际产物SHA作**外部绑定**；本次唯一产品修改agent/port.go不在helper依赖内，f87以来helper/SDK/协议类型均未改。`preparation.json` 保存实际路径、字节数、build_info和空的embedded_vcs_fields，不能将其中本轮Agent commit理解为helper由本轮提交重新编译。

## 保全、清理与交付边界

切分支前干净，原f87和UI684固定对象/tree核对无误；3165个旧HTTPS/UI/独立reviewer及旧调查文件、原引用均已保存SHA，最终复核另见DELIVERY。此分支只追加port.go、回归测试及本报告，不改旧候选或原件。

02:32:05 UTC已先完成清理并handoff交回验证窗口，随后只整理文本/原体：自有PG已stop，无pidfile、socket、25507监听、namespace进程或helper子进程；每条命令GOTMPDIR回收；仅删除本轮新建且已停的40,552,054字节PG数据，保留全部body/JSONL/log/规则及复用二进制。`cleanup.json` 当时锁probe=0、Available=1,491,079,168字节；共享空间后续可由其他获准工作改变，不据全局df变化指认本轮残留。

本修复需原独立reviewer定向复验。没有生产、速度、全段性能或复扫验收结论；没有连接旧60地址/凭据、调整云池、guard或恢复任何run。现场缺完整body及seq57/used55差额等边界未由本次局部诊断同步解决。
