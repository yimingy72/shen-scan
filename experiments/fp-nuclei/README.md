# Stage A：指纹与 Nuclei 重构实验战报

保留 **1B：按产品绑定分桶的隔离 CLI 聚类批处理**，已删除 1A SDK worker、独立 module、依赖清单及驱动器中的 SDK 执行路径。完成根模块和指纹模块全量 race 验证；官方 Keep/Kill 结论仍待 Stage B。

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
- Soft-404 用两个独立随机缺失路径的完整响应建立精确签名。相同通配符响应的产品降为 candidate，不能触发产品 PoC；动态、失败、短响应及预算不足时保守放行。受控通配符用例的 64 个弱碰撞均为 candidate，真实独立路径保留命中。
- 标准产品目录采用 CPE 风格 ID、显式别名及规范数字版本。冻结规则倒排索引支持显式 `info.metadata.affected-versions` OR 区间；未知、后缀版本、矛盾证据和非法范围保留模板。既有用途/执行能力策略继续默认排除 headless/code/fuzz 等高成本能力。
- Agent 只读微缓存为 15 秒、64 条、4 MiB 载荷与响应头、64 KiB 单体。源任务/attempt、run、worker/session、连接 IP、URL、Host 和请求头身份必须匹配；排除 Cookie、认证、未知状态头、条件请求、请求体、私有/no-store 响应、截断和无法重放的压缩证据。命中前重验目标守卫，命中不发包、不消费 HTTP permit。不同请求头会 miss，未声称所有相同 URL 均可零重复。
- 新 CLI profile 最多 32 个原始单响应模板，按产品绑定与相同 endpoint 分桶，复用 Nuclei 原生聚类。每个模板继续核对 ID/SHA/path、完整响应及代理真实交换回执；代理错误页和省略事件保持 unknown。新的请求上限仅施加于新 profile，旧四模板批次和旧代理语义保留。
- 新能力门槛阻止旧 Agent 领取聚类任务；PG 实验验证过期 attempt 不能写回执。全局 HTTP permit、实际连接 IP 校验、目标守卫、HTTPS 防降级、配额表和停止确认协议未改。Nuclei 能力探测也改用私有目录和净化环境，测试确认不会继承控制面凭据。

## race 与边界验证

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

本分支没有修改 `AGENTS.md`、`IMPOSSIBLE.md`、`bench/`、web-probe-worker、web/browser 管线或 HTTP permit 租约表。没有 push 或 PR。

**待 Phase 0 合入 `main` 后接入官方 `bench/diff_baseline.go` 验收。** Stage B 合并 main 后运行 `bench/run_benchmark.sh` 与 diff，核验完整核心召回、真实联合耗时及指纹请求门槛，再进入独立 Kill Gate；当前报告不提前宣告官方 Keep。
