# 工作项 30 复审修复报告

日期：2026-12-02。分支：`yimingy72/nuclei`，工作区 `/var/lib/orca/orca/workspaces/shen-scan/nuclei`。

- 复审基线：`b17b4fe2d5f0ca66687a7da8301ab79030b927ef`
- 本报告所在提交为修复后的最终本地 HEAD；完整 SHA 见 worker_done。
- 未 push、未创建 PR、未合并，等待原 reviewer 复审。

## 1. 复审发现修复

### R1（P1）：平台 tags 不能隐藏原始 YAML 风险

`ExecutionRiskFlags` 现在始终读取已校验的 `nuclei.info` 和原始 YAML `info.tags`，再追加平台 `Rule.Tags`；平台 tags 只能增加风险，不能替换或降低原始 intrusive/DoS/default-login/OAST 等信号。legacy 规则从原始 template 提取标签。`normalizeNewRule` 普通创建/修改入口复用同一函数。

验证：`TestExecutionRiskCannotBeHiddenByPlatformTags`、`TestLegacyRiskTagsComeFromTemplate`、`TestNormalizeOriginalNucleiRiskTagsCannotBeHidden`；原 reviewer 的 `TestReviewerRiskTagsOverride` 与 `TestReviewerNormalizationRiskOverride` 通过。

### R2（P1）：legacy 空 template ID 冲突

`Assess` 在 legacy 模板通过 `rulelib.Validate` 后使用与原始 template ID 一致的 `Rule.ID` 作为 `TemplateID`；空身份直接 blocked，不再进入共同空键冲突组。不同 legacy ID 在自动与显式路径都可独立选择。

验证：`TestSelectDistinctLegacyTemplateIDs` 使用带正向暴露证据的 legacy fixture，自动/显式都选 2 条；原 reviewer 的 `TestReviewerDistinctLegacyIDs` 在 R3 后其旧 CVE-only fixture 变为 unknown，因此其“自动 2 条”断言不再适用，显式路径仍通过；我们按协调者要求使用暴露证据 fixture 重新覆盖。

### R3（P1 共享依赖）：metadata-only 不再自动成为漏洞

已 cherry-pick 共享提交 `eb509ffcd2e9cff39ac4a674872a2ccf377cab15`（本地 `00792b6`），包含 `ClassifyNucleiPurpose` 正向响应暴露证据要求、metadata-only 反例、`ConverterVersion=6` 和 [用途分类合同](../../NUCLEI_PURPOSE_CONTRACT.md)。只有每个正向匹配分支要求具体 body 暴露证据时才分类为 vulnerability；仅 CVE 标签、产品页面、status 200 为 unknown。

验证：reviewer `TestReviewerMetadataOnlyClassification` 通过（Class=unknown, AutoEligible=false）。原生 e2e 中旧 CVE+普通页面正/负模板改为显式 `poc_rule_ids` 后通过；另用带 `root:x:0:0` / 私钥头的本地假数据验证自动正/负均执行。

### R4（P2）：冲突先于自动资格，去重只指向保留规则

`Select` 先在所有通过校验、未 blocked 的启用身份上按 `template_id + content_sha` 建立同 ID 多内容冲突；自动模式整组跳过，显式模式允许只选一个版本、选择两个不同版本则失败。完全重复去重只在冲突处理后的候选上执行；`duplicate_of` 只指向实际保留的规则。`A/A/B` 同 ID 组不会生成指向被冲突移除记录的去重决策。

验证：`TestSelectConflictsIncludeIneligibleVersions`、`TestSelectDuplicateRefersOnlyToRetainedRule`；reviewer 的 `TestReviewerConflictIncludesIneligibleVersion`、`TestReviewerDuplicateMustReferToRetainedRule` 通过。

### R5（P2）：旧 original/legacy 用途展示、筛选、计数一致

新增 `internal/control/purpose_metadata.go`：

- 旧 `http-basic-v1` 规则缺失 `nuclei.purpose_class` 时回填 `purpose_class`；
- legacy 规则不能携带 `NucleiMetadata`，回填到 `Rule.PolicyClass`；
- `GET /api/library?purpose_class=...` 在执行 count/分页前按 keyset 有界回填，SQL 使用 `COALESCE(nuclei.purpose_class, policy_class)`，不在分页后过滤；
- 普通 PATCH 启用和 PUT 修改会立即刷新元数据；单条无效规则记录日志并跳过，不阻断整个库；
- 单条展示仍有按原始模板临时计算的回退。

验证：`TestLibraryPurposeBackfillFilterAndEnableRefresh` 覆盖旧 original、旧 legacy、启用刷新和后续筛选；原 reviewer 的 `TestReviewerOldMetadataPurposeFilter` 因其 fixture 仅 CVE+普通页面，在 R3 后显示/筛选为 unknown；该探针的 vulnerability 断言不再适用，等价的新 fixture 使用暴露证据验证 vulnerability 的展示/筛选/total=1。

## 2. 目录统计（R3 定稿后复算）

固定语料使用 reviewer 验证过的 `/tmp/shen-nuclei-fixed`，revision `9aa34110d3bf2700e6078380540c1712b05c2b24`。

| 指标 | 结果 |
|---|---|
| YAML / 目录规则 | 14,644 / 14,569 |
| 未索引 | `invalid_template` 31、`not_template` 44 |
| `fingerprint` | 593 |
| `vulnerability` | 519 |
| `mixed` | 512 |
| `unknown` | 12,945 |
| 完全重复组 / 条目 | 0 / 0 |
| 近似重复组 / 涉及条目 | 116 / 307 |
| 同 template ID 不同内容 | 0 |
| 同一 CVE 多模板 | 158 |

实际能力风险计数：`raw` 3,984、`workflow` 2,446、`code` 1,117、`payloads` 1,019、`oast` 968、`intrusive` 705、`authenticated` 598、`default-login` 392、`fuzz` 288、`dast` 251、`token-spray` 247、`headless` 224、`credential-stuffing` 14、`dos` 12、`race` 2、`bruteforce` 1。

有界摘要：`docs/validation/nuclei-catalog/9aa34110-summary.json`。`ConverterVersion=6` 保证同一 revision 不会命中旧分类缓存。

## 3. 来源证明

复审报告已提供并复核：

- 固定 URL：`https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/9aa34110d3bf2700e6078380540c1712b05c2b24`
- 固定归档 SHA-256：`02f8f955647ba538014af60621b84794d4fe8303d3726ae3d2dd559bd6e4c175`
- 作者 main tarball SHA-256：`982138ad4d5868c51ae0d242fdddbd9e4758f98fe08e89ca01b44eb8024496d7`
- 去掉归档根目录后，两者 **14,979 个常规文件路径集合相同，逐文件 SHA-256 全部相同**；新增/缺失/内容差异均为 0；两份归档均无 symlink/hardlink。

因此固定语料来源不再只依赖 `ls-remote` 或下载时间。`/tmp/shen-nuclei-fixed` 与上述固定归档逐文件一致。

## 4. 测试证据

通过：

```sh
go test ./internal/pocpolicy ./internal/rulelib ./internal/rulesource
```

本地 PostgreSQL 16.2 定向控制面通过：

```sh
CONTROL_TEST_DATABASE_URL='postgres://postgres@127.0.0.1:25452/postgres?sslmode=disable' \
  go test ./internal/control -run \
  'TestNormalizeOriginalNuclei|TestPOCSnapshotPurposeDecisions|TestLibraryPurposeBackfill|TestPOCFingerprintPolicy|TestOriginalNucleiCapabilityClaim' -v
```

覆盖：风险 tags 覆盖、normalize 普通入口、legacy 不同 ID 自动/显式、同 ID 冲突先于资格、A/A/B 去重保留者、旧 original/legacy 回填与筛选、显式能力门控、快照决策和 `poc_policy` API。

原 reviewer 探针（使用其当前旧 fixture）：

- R1 risk tags、R3 metadata-only、R4 conflict/duplicate：通过；
- R2 distinct legacy 与 R5 old metadata：其 fixture 只有 CVE 标签和普通页面标记，R3 后共享分类器返回 unknown，所以旧的“自动选 2 条/vulnerability 筛选 1 条”断言按预期不再成立；没有为维持旧断言削弱策略。对应的新 fixture 回归（带正向暴露证据）通过。

真实 Nuclei v3.11.1 闭环（`/tmp/shen-nuclei-review-bin/nuclei`，二进制 SHA-256 `c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251`）：

- 显式 `poc_rule_ids` 选择旧正/负模板：run completed，正例 matched、负例 not_matched，intrusive/unknown/fingerprint 零目标请求；详情含完整 request/response、engine version、content SHA 和 `http_technology` 触发依据。
- 自动路径使用带 `root:x:0:0` 和 `BEGIN PRIVATE KEY` 正向暴露证据的最小本地模板：自动只选正/负两条，正例 matched、负例 not_matched，metadata-only/intrusive/fingerprint 零请求；快照不随后来编辑改变。

目录审计：

```sh
TEST_NUCLEI_TEMPLATES_DIR=/tmp/shen-nuclei-fixed \
TEST_NUCLEI_TEMPLATES_REVISION=9aa34110d3bf2700e6078380540c1712b05c2b24 \
TEST_NUCLEI_AUDIT_OUT=docs/validation/nuclei-catalog/9aa34110-summary.json \
go test ./internal/pocpolicy -run TestAuditOfficialNucleiArchive -v
```

前端构建此前通过：`cd web && npm ci --no-audit --no-fund --prefer-offline && npm run build`。本轮未改 UI 代码。

## 5. 既有失败与未验证边界

- 完整 `go test ./...` 仍只有既有 `internal/agent TestHTTPRedirectUsesFinalRequestAndRemoteIP` 失败（Go 1.27 重定向自动加 `Referer: .../start`，测试用 `strings.Contains(RequestRaw, "/start")` 误判）；基线 `4f1095a` 同工具链复现。
- 本地完整 `internal/control` 集成套件仍有临时 PG 环境既有失败（如 `TestRuleLibraryAndPOCClosure` "expected HTTP task"），基线同样复现；本次只声称新增定向控制面测试通过。
- 未在生产数据库执行 14,569 条目录更新的耗时/事务体量验证；未执行线上源更新。
- 未重新测量现有部署的 907 条执行库；该数字仍是历史部署快照。
- `headless`/`code`/`OAST` 等模板只做静态拒绝和零请求验证，未实际执行其能力。
- R3 分类修复仍待独立复审；最终合并前应在整合后的固定 HEAD 重跑原 reviewer 更新后的 R2/R5 fixture 与整条控制面 probe。
- 未 push、未开 PR、未合并。
