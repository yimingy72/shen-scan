# Prompt 4 Round-3 B3 退修

固定提交 `433694dbcc5b522a8a2eb5982266ee52c4ef740e` 的独立复审确认 B1/B2 已修复，并发现 B3：相对 Nuclei 路径在能力探测改变工作目录后失效，失败结果又被 `sync.Once` 缓存，导致有效引擎失去领取原始模板及批处理任务的资格。

修复仅在 `supportsNucleiOriginal` 的 `exec.LookPath` 成功后增加 `filepath.Abs` 和错误返回，与两条既有执行路径一致。私有工作目录、清理、超时及显式净化环境保持原样。相对路径回归沿用控制面凭据 sentinel，分别验证绝对路径与 `./nuclei-probe` 的 original、batch 和引擎版本结果；脚本还要求全部私有环境目录属于探测的当前目录。既有测试文件及守卫未改。

使用 Go overlay 将能力探测恢复为上述固定提交的原文件，实际得到绝对路径通过、相对路径 `original=false batch=false version=""`，新回归失败；修复后执行完整 Agent suite。overlay 仅用于反事实验证，没有改动实际源码或提交运行产物。

源码和回归写完时尚未收到 CPU 解除通知，已按要求向协调者询问。随后运行管理器通知协调者停止未答，明确要求自主决定；只读检查未发现 Go/编译器、Nuclei、Chrome 或官方 runner 进程后，选择以 GOMAXPROCS=1、单编译并发恢复指定测试。完整测试通过后，又收到明确的窗口释放通知。没有自行运行官方 benchmark。

Go 1.25.3，GOTOOLCHAIN=local、GOMEMLIMIT=512MiB、GOFLAGS=-p=1，通过 `NUCLEI_TEST_BINARY` 与 `TEST_NUCLEI_BINARY` 配置真实 Nuclei 3.11.1，确保 B2 全部真实执行场景运行。

```sh
GOMAXPROCS=1 go test -race -p 1 -count=1 -json ./internal/agent/...
```

最终命令退出 0，**315 通过 / 0 失败 / 20 skip**，无 race 报告；实际输出：

```text
ok  scanplatform/internal/agent 85.261s
```

事件包含 parent/subtest。B3 绝对/相对路径两场景及 parent **3 / 0 / 0**，既有凭据 sentinel **1 / 0 / 0**，B2 的 12 个真实场景及 parent **13 / 0 / 0**。旧源码 overlay 为 **2 通过 / 2 失败 / 0 skip**，失败仅为 relative 子测试及 parent，与缺陷预期一致。

20 项 skip 为未配置的 PostgreSQL、fingerprint/web helper、httpx/Nmap 及额外冻结/浏览器材料，不代表通过。实际结果、包级 JSON elapsed 与逐项 skip 原因记录在 [b3-validation.json](b3-validation.json)。本轮仅验证 Agent 包，不运行其他根包、独立 helper race 或官方基准，不新增性能宣称；完整独立验收留给 Round-4。
