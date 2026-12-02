# 工作项 30 复审修复报告

日期：2026-12-02。分支：`yimingy72/nuclei`，工作区 `/var/lib/orca/orca/workspaces/shen-scan/nuclei`。

- 第三轮复审基线：`a58754f568723b4b4a3e69539dc3b8752507fb39`
- 本报告所在提交为第三轮修复后的最终本地 HEAD；完整 SHA 见 worker_done。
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

### R5（P2）：旧非空分类升级与展示/筛选一致

`purpose_metadata.go` 不再只处理空分类，而是按派生分类版本和内容身份识别缺失或过期值：

- `Rule` 新增向后兼容字段 `policy_class_version`、`policy_content_sha256`、`policy_source_path`、`policy_input_md5`、`policy_reasons`、`policy_risk_flags`；`PolicyClass` 保留；
- original 规则同时更新 `nuclei.purpose_class` / `purpose_reasons` / `risk_flags`，legacy 使用顶层字段；
- `PurposePolicyVersion = "r3-response-exposure-v1"`；内容 SHA 对 original 使用已验证的 `nuclei.content_sha256`，legacy 对模板字节计算；
- 缓存身份还包含 `policy_source_path` 和 `policy_input_md5`；后者是 `v1:` 前缀、模板字节长度+原文+Upstream 路径的 MD5，SQL 可计算并与 Go 新鲜性判断一致；
- 旧 nonempty `vulnerability` 或 legacy `policy_class=vulnerability` 即使内容未变也会升级为当前 `unknown`；
- 展示优先使用版本、内容 SHA、来源路径和输入摘要均匹配的派生值；过期值按当前 template 和 Upstream.Path 重新分类；SQL 筛选优先顶层派生值并在 count/分页前完成回填；
- 新建/导入、普通 PUT 和 PATCH 启用都会写入当前版本/内容 SHA 及 reasons/risk evidence。

验证：reviewer `TestReviewerPurposeUpgradeNonemptyMetadata`（original 和 legacy 两类非空旧值）通过；`TestLibraryPurposeBackfillFilterAndEnableRefresh` 覆盖缺失值、启用刷新、当前值不重写和筛选/total；`TestPurposeCacheTracksTemplateAndSourcePath` 覆盖 original/legacy 的 legacy 内容变化及来源路径变化。

### R6（P1）：回填不能覆盖并发禁用/编辑

回填改为 CAS：

- 读取的原始 JSON 作为 CAS 条件 `rule=$old::jsonb`，只在完整行未被并发修改时更新；
- 新 JSON 只替换派生用途字段，保留 enabled、revision、其他元数据及未知字段；
- 未命中 CAS 时重新读取最新行并最多重试一次（最多两次写尝试）；禁止回退 revision、覆盖最新模板或复活已删除规则；
- 两次写尝试仍未完成时，`purpose_class` 筛选返回 `503 Service Unavailable` 和 `Retry-After: 1`，不继续用旧分类计算 total；startup 未完成只记录并继续，普通无筛选列表保留计算回退；
- 普通 PATCH 禁用路径不经过回填写回；回填失败只记录并跳过，不无限排队。

验证：reviewer `TestReviewerPurposeBackfillConcurrentDisable` 用真实 PG 行锁和 `pg_blocking_pids` 固定顺序，提交 enabled=false/revision=2 后回填仍保持该状态；新增 `TestPurposeBackfillConcurrentContentEdit` 对 original/legacy 各跑一次，提交新模板/revision=2 后回填保留新内容并写入新内容的当前分类；`TestPurposeFilterRetryExhaustionReturnsRetryable` 断言两次 CAS 未命中时返回 503/Retry-After，禁用/revision=3 保留，下一次安静查询恢复 unknown total=1。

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
CONTROL_TEST_DATABASE_URL='postgres://postgres@127.0.0.1:25453/postgres?sslmode=disable' \
  go test ./internal/control -run \
  'TestNormalizeOriginalNuclei|TestPOCSnapshotPurposeDecisions|TestLibraryPurposeBackfill|TestPurposeBackfillConcurrentContentEdit|TestPurposeCacheTracksTemplateAndSourcePath|TestPurposeFilterRetryExhaustionReturnsRetryable|TestPOCFingerprintPolicy|TestOriginalNucleiCapabilityClaim' -v
```

覆盖：风险 tags 覆盖、normalize 普通入口、legacy 不同 ID 自动/显式、同 ID 冲突先于资格、A/A/B 去重保留者、旧 original/legacy 回填与筛选、legacy 内容/来源路径依赖、CAS 耗尽 503/Retry-After、显式能力门控、快照决策和 `poc_policy` API。

第二轮 reviewer 探针（真实 PG）：

```sh
CONTROL_TEST_DATABASE_URL='postgres://postgres@127.0.0.1:25453/postgres?sslmode=disable' \
  go test -tags=review ./internal/control -run \
  'TestReviewerPurposeBackfillConcurrentDisable|TestReviewerPurposeUpgradeNonemptyMetadata|TestReviewerPurposeMultipleBatchesAndErrors|TestReviewerOldMetadataPurposeFilter|TestReviewerNormalizationRiskOverride|TestReviewerRiskCreateAndUpdate' -v
```

结果：R5 非空旧值 original/legacy 升级、R6 并发禁用、existing 多批/非法单条、旧 metadata unknown 展示/筛选、风险创建/编辑全部通过。新增 `TestPurposeBackfillConcurrentContentEdit` 使用同样的行锁屏障对 original/legacy 并发内容修改各通过一次；旧内容分类没有写回新模板，revision 保持 2。

第三轮 reviewer 探针（真实 PG）：

```sh
CONTROL_TEST_DATABASE_URL='postgres://postgres@127.0.0.1:25454/postgres?sslmode=disable' \
  go test -tags=review ./internal/control -run \
  'TestReviewerRound3CacheDependencyRefresh|TestReviewerRound3RetryExhaustionReadConsistency' -v
```

结果：`CacheDependencyRefresh` 的 missing-version/old-version/content-changed/source-path-changed × original/legacy 八例全部通过，legacy 内容变化与 source path 变化均被 SQL 选中并回填；`RetryExhaustionReadConsistency` 两次实际锁等待后返回 503/Retry-After，禁用/revision=3 保留，下一次查询返回 unknown/total=1。

真实 Nuclei v3.11.1 闭环（`/tmp/shen-nuclei-review-bin/nuclei`，二进制 SHA-256 `c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251`）在上一轮已独立通过；本轮未改分类器/选择/执行链，未重复运行，也不把旧日志当本轮新验证：

- 显式 `poc_rule_ids` 选择旧正/负模板：run completed，正例 matched、负例 not_matched，intrusive/unknown/fingerprint 零目标请求；详情含完整 request/response、engine version、content SHA 和 `http_technology` 触发依据。
- 自动路径使用带 `root:x:0:0` 和 `BEGIN PRIVATE KEY` 正向暴露证据的最小本地模板：自动只选正/负两条，正例 matched、负例 not_matched，metadata-only/intrusive/fingerprint 零请求；快照不随后来编辑改变。

目录审计：

```sh
TEST_NUCLEI_TEMPLATES_DIR=/tmp/shen-nuclei-fixed \
TEST_NUCLEI_TEMPLATES_REVISION=9aa34110d3bf2700e6078380540c1712b05c2b24 \
TEST_NUCLEI_AUDIT_OUT=docs/validation/nuclei-catalog/9aa34110-summary.json \
go test ./internal/pocpolicy -run TestAuditOfficialNucleiArchive -v
```

前端构建在上一轮通过；本轮未改 UI 代码，未重复运行。

## 5. 既有失败与未验证边界

- 完整 `go test ./...` 仍只有既有 `internal/agent TestHTTPRedirectUsesFinalRequestAndRemoteIP` 失败（Go 1.27 重定向自动加 `Referer: .../start`，测试用 `strings.Contains(RequestRaw, "/start")` 误判）；基线 `4f1095a` 同工具链复现。
- 本地完整 `internal/control` 集成套件仍有临时 PG 环境既有失败（如 `TestRuleLibraryAndPOCClosure` "expected HTTP task"），基线同样复现；本次只声称新增定向控制面测试通过。
- 未在生产数据库执行 14,569 条目录更新的耗时/事务体量验证；未执行线上源更新。
- 未重新测量现有部署的 907 条执行库；该数字仍是历史部署快照。
- `headless`/`code`/`OAST` 等模板只做静态拒绝和零请求验证，未实际执行其能力。
- R3 已在第二轮独立复审通过；本轮未重算 14,569 条全目录，也未重新测量生产数据库回填耗时、10,000 上限或真实并发压力。
- 未在生产数据库执行迁移；并发验证只覆盖本地真实 PG 16.2 的确定性双事务屏障。
- 未 push、未开 PR、未合并。
