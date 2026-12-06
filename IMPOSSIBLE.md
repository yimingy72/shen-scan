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
