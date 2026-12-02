# Nuclei 漏洞模板目录与扫描策略

更新日期：2026-12-02。本文记录 Nuclei 上游模板的用途分类、目录盘点、重复/冲突统计和 PoC 选择策略。它不新增漏洞利用代码，也不把指纹识别模板转成漏洞检测。

## 1. 两类模板必须分开

Nuclei 上游目录同时包含产品识别模板和漏洞/暴露检测模板。平台不再按目录名、CVE 标签或 `severity: info` 单独判定类型，而是复用共享分类接口：

```go
assessment, err := rulelib.ClassifyNucleiPurpose(upstreamPath, yamlBytes)
```

共享实现由 HTTP 指纹 worker 维护，接口合同见 [Nuclei 用途分类合同](NUCLEI_PURPOSE_CONTRACT.md)。当前依赖提交：

- `39e8db9f1df792e8351f33afebf63ce4a6460ec8`：用途分类器与指纹兼容性分析；
- `3ba5f5c48098e45bc30f39c54ee486622fee6972`：`purpose_class` / `purpose_reasons` / `risk_flags` 元数据与 `fingerprint-http-v1` 校验。

分类结果只有四类，另把无法解析的目录条目记为 `invalid`：

| `purpose_class` | 含义 | 目录行为 | PoC 行为 |
|---|---|---|---|
| `fingerprint` | 读取固定 HTTP 请求并要求每个匹配分支都出现产品身份证据的产品识别模板 | 保留为 HTTP discovery 目录条目 | 拒绝作为 PoC；由指纹执行路径消费 |
| `vulnerability` | 每个正向匹配分支要求具体响应暴露证据（目前为 passwd root 记录、Git 配置结构、私钥头），仅 CVE/CWE 标签或普通页面标记不算 | 保留为目录条目 | 只有无执行风险时才允许自动选择 |
| `mixed` | 同时具备产品识别和漏洞/暴露信号，或证据互相冲突 | 保留并显式标记 | 只能由用户显式选择，且仍须通过执行能力检查 |
| `unknown` | 没有足够的用途证据，或匹配条件不满足“每个分支都要求产品身份” | 保留并显式标记 | 只能由用户显式选择，不得默认当作漏洞 |
| `invalid` | 分类器无法解析该目录条目 | 保留原因 | 不进入 PoC 选择 |

分类不是严重度映射：`severity: info` 的产品识别模板仍是 `fingerprint`，`severity: info` 的配置暴露模板可能是 `vulnerability` 或 `unknown`。目录名也只是辅助信号，`http/exposed-panels` 中的模板若没有完整产品身份证据会被归为 `unknown`，不会因为目录名自动成为指纹或漏洞。

## 2. 可追溯的目录清单

每条 `rule_source_catalog` 规则保留：

- `upstream.source_id`、`upstream.revision`、`upstream.path`、`upstream.sha256`；
- 原始 `nuclei.template_id`、`protocols`、`capabilities`、`info`、`classification`、`request_count`；
- `nuclei.purpose_class`、`purpose_reasons`、`risk_flags`（用途证据）；
- `nuclei.catalog_only:true`、`runtime_reason`、`default_disabled_reason`；
- 可执行库仍使用独立的平台规则 ID 和原始 YAML 摘要，目录条目不自动变成可执行规则。

目录原文保存在 `rule_source_files` 的 BYTEA 中。catalog JSONB 只保存索引副本并清空 `Template`；详情接口和 ZIP 导出从原文恢复。这样既保留上游注释、行尾和签名文本，又避免把大段 YAML 重复写入索引。

## 3. 当前原库盘点

使用官方 `projectdiscovery/nuclei-templates` 的 `main` 归档，下载时 `HEAD` 为 `9aa34110d3bf2700e6078380540c1712b05c2b24`。归档本身不内嵌 commit，以下统计按该 SHA 复核；旧文档中的 14,075 条是更早 revision 的快照，不应继续当作固定值。

| 指标 | 数量 |
|---|---|
| YAML 文件 | 14,644 |
| 形成目录规则 | 14,569 |
| 未索引：`invalid_template` | 31 |
| 未索引：`not_template` | 44 |
| `fingerprint` | 593 |
| `vulnerability` | 519 |
| `mixed` | 512 |
| `unknown` | 12,945 |
| `exact` 完全重复组 / 条目 | 0 / 0 |
| `near` 近似组 / 涉及条目 | 116 / 307 |
| 同 template ID 不同内容冲突 | 0 |
| 同一 CVE 被多个模板引用 | 158 |

协议分布（一个模板可包含多个协议）：`http` 12,442、`code` 957、`file` 448、`tcp` 303、`headless` 224、`workflow` 207、`javascript` 191、`ssl` 40、`dns` 34、`websocket` 1。

实际能力风险标记（同一模板可命中多个）：`raw` 3,984、`workflow` 2,446、`code` 1,117、`payloads` 1,019、`oast` 968、`intrusive` 705、`authenticated` 598、`default-login` 392、`fuzz` 288、`dast` 251、`token-spray` 247、`headless` 224、`credential-stuffing` 14、`dos` 12、`race` 2、`bruteforce` 1。

严重度分布仅用于展示，不参与用途判定：`info` 5,688、`low` 522、`medium` 2,984、`high` 3,213、`critical` 2,162。

本次盘点的有界摘要保存在 [`docs/validation/nuclei-catalog/9aa34110-summary.json`](validation/nuclei-catalog/9aa34110-summary.json)，含各类计数和最多 20 条重复/冲突样例；完整模板仍在源目录中。统计由 `internal/pocpolicy.AuditCatalog` 在源更新时生成，写入 `rule_sources.stats.catalog`。官方原库当前没有完全重复内容或同 ID 冲突，说明上游本身较干净；目录实现仍会在本地导入、不同来源合并或旧 revision 混合时报告它们，并用单元测试覆盖非零情况。

## 4. 完全重复、近似重复与冲突

| 类型 | 判定 | 处理 |
|---|---|---|
| 完全重复 | 原始模板内容 SHA-256 相同 | 目录保留各来源路径；运行快照按内容只保留一条，并在 `poc_decisions` 记录 `duplicate_of` 和各自来源 |
| 格式近似 | 去掉注释、空行和行尾空白后内容相同，但 SHA 不同 | 只报告，不自动合并 |
| 同 template ID 不同内容 | 上游 template ID 相同、内容摘要不同 | 自动选择整组跳过；显式选择必须只选一个，否则创建任务失败 |
| 同 CVE 多模板 | 多个 template ID 引用同一 CVE | 报告为共享 CVE，保留各自身份，不合并、不互相替代 |

冲突身份在自动资格过滤之前建立：同一 template ID 只要存在两个内容版本，就整组不自动执行，即使其中一个版本因为 intrusive/unknown 被过滤。显式选择仍可指定其中一个版本；选择两个不同内容版本会失败。完全重复去重只在冲突处理后进行，`duplicate_of` 只能指向最终保留的规则。`A/A/B` 这类同 ID 组不会生成指向被冲突移除的 `A` 的去重决策。

“近似组”按信号分别计数（格式近似、同 template ID、同名称/产品/协议），同一模板可能进入多个信号组；统计用于人工复核，不自动合并。

“完全重复”不做跨来源覆盖：每条来源路径和 SHA 都留在目录及决策记录中，便于回溯为什么某个模板没有再次执行。近似重复不自动删除，避免把不同检测变体误当成同一规则。

## 5. 扫描选择策略

PoC 默认关闭，任务必须显式设置 `poc_enabled:true` 且包含 HTTP 模式。选择流程：

1. 冻结任务时读取已启用的 PoC 规则，逐条执行共享用途分类和实际能力检查；
2. `fingerprint`、`catalog_only`、有 `runtime_reason`、不支持 profile、模板无法通过 `rulelib.Validate` 的规则被拒绝；
3. 自动选择（未提供 `poc_rule_ids`）只纳入 `vulnerability` 且没有执行风险标记的 Nuclei 规则，以及有产品绑定的 native 规则；风险证据以已校验原始 YAML/`nuclei.info` 为准，平台可编辑 tags 只能增加风险，不能替换或隐藏原标签；legacy 规则也从模板原文取证；
4. `mixed`、`unknown`、`invalid` 和带 `intrusive`、`fuzz`、`headless`、`code`、`oast`、`dos`、`destructive`、`bruteforce`、`default-login`、`credential-stuffing`、`password-spray`、`token-spray`、`race`、`authenticated`、`raw`、`payloads`、`workflow` 等实际能力/标签的规则，只有出现在 `poc_rule_ids` 时才进入快照；
5. 显式选择只改变“是否被选中”，不绕过 `http-basic-v1` 的 GET/HEAD、静态路径、matcher、协议、隔离和 Agent 能力检查；headless/code/OAST 等模板即使被选中也会带具体原因拒绝；
6. 完全重复按内容去重；同 template ID 不同内容冲突按上表处理；每条被考虑、跳过、拒绝或去重的 Nuclei 规则都写入 `runs.rules_snapshot.poc_decisions`，含规则修订、规则来源、上游 source_id/revision/path/sha 和去重目标。

旧版兼容 Nuclei 规则在任务快照时也复用同一分类器；规则已启用且有产品绑定时，只有明确为 `vulnerability` 且无执行风险才自动选择，无法归类时按 `unknown` 处理并保留显式选择。legacy 规则没有 `Nuclei` 元数据，校验通过后使用与原始 template ID 一致的规则 ID 作为冲突身份，不再把不同模板归入空 ID 冲突。

升级前已存在的 `http-basic-v1` 或 legacy 规则可能没有用途证据，也可能已有过期非空 `vulnerability`。派生值现在带 `policy_class_version`、`policy_content_sha256`、`policy_source_path`、`policy_input_md5`、`policy_reasons` 和 `policy_risk_flags`；`policy_input_md5` 是模板字节长度、原文和 Upstream 路径的 `v1:` 摘要，仅用于缓存新鲜性；original 同时更新 `nuclei.purpose_class` / `purpose_reasons` / `risk_flags`，legacy 使用顶层字段。展示优先使用版本、内容 SHA、来源路径和输入摘要均匹配的值，过期值按当前 template 重新分类。使用 `purpose_class` 筛选前，控制面按 keyset 有界回填到当前版本，再执行 count 和分页；并发回填使用原 JSON CAS，只替换派生字段，未命中时读取最新行并最多重试一次（最多两次写尝试），绝不回退 revision、覆盖新模板或复活已删除/禁用规则。两次写尝试仍未完成时筛选返回 `503 Service Unavailable` 和 `Retry-After: 1`，不把旧分类当成精确 total；下一次无并发请求会修复。普通启用或修改会立即刷新该元数据；单条旧规则无法分类时记录日志并跳过，不阻断整个库。

有用例覆盖的行为：

- 显式选择 fingerprint 模板仍被拒绝；
- 显式选择 catalog-only、unsupported profile 或损坏模板仍被拒绝；
- 同内容不同来源只执行一次，并保留被去重条目的来源；
- 同 ID 不同内容在自动选择时整组不执行，显式选择两个版本时报错；
- 全部规则被跳过时仍留下 `skipped` / `blocked` 决策，不把未执行报告成漏洞扫描成功；
- 分类失败记为 `blocked` 或 `skipped`，不会回退为 `vulnerability`；
- 平台 tags 改成 `reviewed` 等普通值不能隐藏原始 YAML 的 intrusive/DoS/default-login 风险；
- 不同 legacy template ID 在自动和显式选择中都不会互相冲突；
- 同 ID 的普通版本与 intrusive 版本在自动选择时整组跳过；
- `A/A/B` 同 ID 组只在真正保留的规则上生成去重关系；
- 旧 original/legacy 规则的用途展示、筛选和 total 一致，启用/修改后元数据刷新；
- 非空旧 `vulnerability` 按当前分类版本升级为 `unknown`；
- 并发禁用或内容修改不会被回填覆盖，revision 不回退。

## 6. 指纹匹配与保守行为

现有指纹派发继续使用已确认的 HTTP 技术指纹和同目标、同 IP、同端口的服务产品；候选指纹不参与产品匹配。没有匹配产品时不派发产品型 PoC。没有识别结果时不会遍历全库，也不会把指纹命中当成漏洞。

`applies_to` 为空的 native 通用规则仍只允许显式选择。Nuclei 原始规则要求明确 `info.metadata.product`，因此不会出现“无指纹也自动跑全库”的路径。服务产品晚到时沿用现有同端口补派逻辑。

## 7. 执行边界与证据

可执行模板仍受当前 `http-basic-v1` 限制：GET / HEAD、最多 3 个静态同源请求、word / regex / status matcher、无 DSL / extractor / 动态变量 / raw / payload / fuzz / race / flow / 重定向 / code / headless / OAST / 其他协议。Agent 只领取声明能力的任务，并把原文写入临时文件、复核摘要后交给 Nuclei v3.11.1。

默认执行预算不变：每 Worker 一个 PoC，Nuclei 总超时 90 秒、单进程并发 1、bulk 1、速率 3 请求/秒、引擎重试 0；关闭自动更新、interactsh、重定向和认证。取消、租约失效和实例回收继续终止进程组。结果保留逐请求 request/response、匹配状态、截断标记和错误；无事件、证据不完整或摘要不符不会被当作 `not_matched`。

## 8. 验证

本次实现使用本地 fixture 和官方原库离线归档，不扫描公网第三方目标：

```sh
go test ./internal/pocpolicy ./internal/rulelib ./internal/rulesource ./internal/control
TEST_NUCLEI_TEMPLATES_DIR=/path/to/nuclei-templates go test ./internal/pocpolicy -run TestAuditOfficialNucleiArchive -v
npm run build
```

`TestAuditOfficialNucleiArchive` 只读取已解压归档并复用 `rulesource.ConvertNuclei` 与共享分类器；统计数字是本机对该 revision 的盘点结果，不是长期固定常量。
