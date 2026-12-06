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
