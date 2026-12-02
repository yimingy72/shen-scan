# Nuclei 用途分类合同（converter 6）

统一入口仍为 `rulelib.ClassifyNucleiPurpose(path, originalYAML)`，返回 `Class`、`Reasons`、`RiskFlags`；执行兼容性另由各 profile 校验，不从用途分类推断。

- CVE/CWE、名称、目录只记录 `vulnerability_intent`；请求中的敏感路径/利用标记记录 `exploit_or_exposure_marker`，均不能单独产生 vulnerability。
- 只有 HTTP 每个成功匹配分支均要求正向 body 暴露证据，才产生 vulnerability：目前保守识别 passwd root 记录、Git 配置结构、私钥头。word/regex 按 AND/OR 判定，negative/internal、可选 regex、status 或普通产品分支不能提供此证据；flow、非 HTTP 和未证明的 DSL 等保留不确定性。此范围不是完整漏洞分类器，也不是漏洞真实性或自动执行许可。
- read-only HTTP + 明确识别意图 + 每个分支的产品标识仍为 fingerprint；同时存在风险意图/行为证据则为 mixed。缺证据为 unknown，mixed/unknown 不自动升级为漏洞。
- 目录映射不变：fingerprint → http/discovery；vulnerability → poc/verification；mixed/unknown → poc/check，原文及拒绝原因保留。
- 消费侧必须以当前 YAML 重新调用共同入口，不能信任旧目录派生标签。执行风险、显式选择、准入、预算仍由消费策略决定。`ConverterVersion=6` 使固定上游 revision 在下次来源更新时重转；不修改 frozen 规则。

最小调用：`assessment, err := rulelib.ClassifyNucleiPurpose(rule.Upstream.Path, []byte(rule.Template))`（无 Upstream 时 path 为空）。metadata-only.yaml 中 GET /login + Acme Portal + 200 + CVE 标签返回 unknown，纯指纹和实际暴露正例、mixed、无标签及 negative/OR/regex 反例见 `internal/rulelib/nuclei_fingerprint_test.go`。转换器回归同时验证 metadata-only 原文和风险意图保留、不会进入 verification。
