# PoC 执行库与 Nuclei 上游原库

核对日期：2026-12-02。SHEN 当前的 PoC 执行库和 `nuclei-templates` 上游原库是两个独立数据面。Nuclei 目录的用途分类、重复/冲突盘点和 PoC 选择策略见 [Nuclei 漏洞模板目录与扫描策略](NUCLEI_POC_CATALOG.md)。

## 当前可执行 PoC

当前部署快照的执行库保持 **907 条**：

- 原有 896 条 discovery，用于页面、面板、版本、健康接口、公开元数据等发现检查；
- 11 条 native verification，使用固定 probe / control 和完整请求响应证据验证具体行为。

这 907 条规则继续使用现有 native 与受限 Nuclei 执行路径。任务默认 `poc_enabled:false`；用户必须显式开启 HTTP 任务的 PoC 阶段。产品型规则仍按同源端点的真实技术指纹精确匹配，显式选择也不绕过产品绑定；空绑定通用规则只能手选。任务创建时冻结规则，来源更新不改变运行中或历史任务。

新增的 Nuclei 原始规则在任务快照阶段还要经过用途分类和执行风险检查：`fingerprint` 不会进入 PoC；`mixed`、`unknown`、`invalid` 以及带 `intrusive`、`fuzz`、`headless`、`code`、`oast`、`dos`、`default-login` 等实际能力的模板只有出现在 `poc_rule_ids` 时才进入快照，并且仍须通过 `http-basic-v1` 兼容性检查。自动选择只纳入 `vulnerability` 且无执行风险的模板。

Nuclei 上游原库更新**不会**新增、覆盖、退役或重新启用这 907 条规则。原库中出现相同 template ID、CVE 或路径也不建立自动执行关系。

## Nuclei 全量原始目录

最近一次本机离线盘点使用官方 `main` 归档，下载时 `HEAD` 为 `9aa34110d3bf2700e6078380540c1712b05c2b24`。归档本身不内嵌 commit，数量按该 SHA 复核；更早文档中的 14,075 条是旧 revision 快照，不作为固定值。

- 14,644 个 YAML；
- 14,569 条可解析 catalog rule；
- 未索引 75 个 YAML：31 个 `invalid_template`、44 个 `not_template`；
- 用途分类：`fingerprint` 599、`vulnerability` 8,578、`mixed` 513、`unknown` 4,879；
- 完全重复内容 0 组；近似重复 116 组、涉及 307 条；同 template ID 不同内容 0 组；158 个 CVE 被多个模板引用。

目录规则保留原始 YAML 字节和上游签名注释，不做规范化重写；同时提取 template ID、protocols、capabilities、info、classification、请求数估计、来源 revision / path / SHA-256、用途分类和实际能力风险标记。所有条目初始禁用并标为 catalog-only；DoS、破坏性、fuzz、爆破、默认口令、credential stuffing、password spray 等额外显示默认关闭原因。

这些字段用于浏览、筛选、风险判断和以后迁移，不表示当前 Agent 能执行模板。工作台“上游原库”只提供查看原文和下载；完整 ZIP 带 MIT 许可证和逐文件 SHA-256 manifest。源更新统计写入 `rule_sources.stats.catalog`，包含用途、协议、风险、完全重复/近似重复和冲突计数。

## 原始 YAML 执行子集

[原始 Nuclei YAML 兼容性适配方案](NUCLEI_MIGRATION_PLAN.md) 定义的 `http-basic-v1` 已实现。导入时保留原始字节并由官方 Nuclei v3.11.1 执行，支持 GET / HEAD、最多 3 个静态同源请求及 word / regex / status matcher。原始规则必须显式绑定产品，PoC 仍默认关闭并只在任务显式开启后按指纹派发。

以下能力仍不在执行范围：

- 直接把当前 14,569 条上游目录批量转为执行规则；
- 执行 DSL、extractor、动态变量、raw、payload、fuzz、race、workflow / flow、重定向、code、headless、OAST、DNS 或其他协议；
- 从 `technologies` / `exposed-panels` 模板派生主动 HTTP 发现；
- 将 catalog enabled 状态解释为任务运行许可。

原库同步仍不改变执行库；只有单独导入、通过兼容性检查并启用产品绑定的规则才会进入任务快照。用途为 `vulnerability` 也不等于允许默认执行；风险能力、显式选择和 Agent 能力协商仍是独立闸门。

## 结果语义

discovery 命中通常只确认产品表面或暴露状态，不等于漏洞。verification `matched` 表示正向 probe 和阴性 control 共同满足冻结规则定义；关联 CVE 仍不替代版本归因和影响面分析。指纹模板命中只表示产品识别，不写入漏洞 finding 计数。

`not_matched` 只表示本次固定检查未满足条件，不表示目标已修复；`error` 表示执行或证据不完整，不能推断安全状态。11 条 native verification 的请求、负对照和限制见 [只读漏洞验证](READONLY_VERIFICATION.md)。任务快照的 `poc_decisions` 会记录每条 Nuclei 规则是自动选中、显式选中、跳过、拒绝、去重还是冲突，避免把未执行解释成扫描成功。

## 来源与许可

官方 `projectdiscovery/nuclei-templates` 使用 MIT。控制面跟随最新 HEAD，记录实际 commit 和文件 hash，用于追溯和数据一致性；这不是人工 source pin 或模板执行白名单。完整许可文本随 source 状态及 ZIP 导出提供。

早期 Nemo、`some_nuclei_templates` 和 `poc_map` 调研只用于理解产品关联，不是当前自动数据源。固定官方源、目录 API 和失败保护见 [规则来源](RULE_SOURCES.md) 与 [规则源更新](RULE_UPDATES.md)。
