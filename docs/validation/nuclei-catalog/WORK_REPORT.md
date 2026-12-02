# 工作项 30 完成报告

日期：2026-12-02。分支：`yimingy72/nuclei`，工作区 `/var/lib/orca/orca/workspaces/shen-scan/nuclei`。

- 代码 HEAD：`f3c52a98eb891be21f94f780650c07f55fbd6385`
- 本报告提交后 HEAD 会再前进一个本地提交；最终 SHA 见 worker_done。
- 未 push、未创建 PR、未合并，等待协调者独立审核。

## 1. 交付内容

### 共用分类依赖

按协调者要求复用 HTTP worker 的共享实现，不另写分类器：

- `39e8db9f1df792e8351f33afebf63ce4a6460ec8`：`ClassifyNucleiPurpose` 四态分类和指纹兼容性分析；
- `3ba5f5c48098e45bc30f39c54ee486622fee6972`：`NucleiMetadata.purpose_class` / `purpose_reasons` / `risk_flags`、`fingerprint-http-v1` 校验；
- `0c6160287729ed5bc48872d52bd36d5c13a2d1c9`：修复 `AnalyzeNucleiOriginal` 的 regex 字段读取，并扩展指纹 profile 选项检查；
- `d73f3a7ea4e0931b1f8782b1d480b71879feb104`：regex 备选分支必须要求产品字面量，识别裸 `cve` / `cwe` 标签，转换版本提升为 5。

本地 cherry-pick 提交：`104901f`、`ce458c8`、`14fff38`、`d06e4b2`。

### 漏洞目录/清单

新增 `internal/pocpolicy/catalog.go` 和 `AuditCatalog`：

- 对每条上游 Nuclei 规则复用 `ClassifyNucleiPurpose`，写入 `purpose_class`、`purpose_reasons`、`risk_flags`；
- 统计用途、协议、严重度、实际能力风险；
- 区分完全重复（内容 SHA 相同）、近似重复（格式近似、同 template ID、同名称/产品/协议）、同 template ID 不同内容冲突、同一 CVE 多模板；
- 报告有界样例，保留来源 path/SHA、template ID 和保留项；
- 源更新统计写入 `rule_sources.stats.catalog`；完整原文仍在 `rule_source_files`，catalog JSONB 不重复保存 Template。

本次官方 `main` 归档（`9aa34110d3bf2700e6078380540c1712b05c2b24`，归档未内嵌 commit）盘点：

| 指标 | 结果 |
|---|---|
| YAML / 目录规则 | 14,644 / 14,569 |
| 未索引 | `invalid_template` 31、`not_template` 44 |
| `fingerprint` | 596 |
| `vulnerability` | 8,586 |
| `mixed` | 512 |
| `unknown` | 4,875 |
| 完全重复组 / 条目 | 0 / 0 |
| 近似重复组 / 涉及条目 | 116 / 307 |
| 同 template ID 不同内容 | 0 |
| 同一 CVE 多模板 | 158 |

实际能力风险计数：`raw` 3,984、`workflow` 2,446、`code` 1,117、`payloads` 1,019、`oast` 968、`intrusive` 705、`authenticated` 598、`default-login` 392、`fuzz` 288、`dast` 251、`token-spray` 247、`headless` 224、`credential-stuffing` 14、`dos` 12、`race` 2、`bruteforce` 1。

有界摘要：`docs/validation/nuclei-catalog/9aa34110-summary.json`。

### 扫描策略

新增 `internal/pocpolicy/policy.go`，在 `loadRuleSnapshot` 中冻结 PoC 选择：

- 自动选择只纳入 `vulnerability` 且无执行风险的 Nuclei 规则，以及有产品绑定的 native 规则；
- `fingerprint`、`catalog_only`、`runtime_reason`、不支持的 execution profile 一律拒绝作为 PoC；
- `mixed`、`unknown`、`invalid` 以及带 `intrusive`、`fuzz`、`headless`、`code`、`oast`、`dos`、`default-login`、`credential-stuffing`、`password-spray`、`token-spray`、`authenticated`、`raw`、`payloads`、`workflow` 等实际能力/标签的规则只接受显式 `poc_rule_ids`；
- 显式选择只改变选择策略，仍重新执行 `rulelib.Validate` 和元数据/协议/能力检查；其中 `headless`、`code`、`OAST` 等当前不支持的模板仍会带原因拒绝；
- 完全重复按 `template_id + content_sha` 只保留一条；同 template ID 不同内容在自动选择时整组跳过，显式选择两个版本时创建任务失败；
- 每条 Nuclei 规则写入 `poc_decisions`：`selection`（auto/explicit/skipped/blocked/deduplicated/conflict/not_selected）、用途、执行风险、规则修订/来源、上游 source_id/revision/path/sha、`duplicate_of`；
- 新增 `GET /api/runs/{id}/poc-policy` 提供决策审计视图；
- 目录/规则摘要增加 `purpose_class`、`purpose_reasons`、`purpose_risk_flags`、`execution_risk_flags`、`auto_run_eligible`；`/api/library` 和 `/api/library/sources/{id}/catalog` 支持 `purpose_class` 筛选。

未改 `internal/agent/nuclei*.go`、`scope_proxy.go`、`poc.go` 或截图/浏览器文件；执行子集、限速、并发、超时、重试和取消机制沿用现有实现。

## 2. 测试证据

通过：

```sh
go test ./internal/pocpolicy ./internal/rulelib ./internal/rulesource ./internal/control
```

本地 PostgreSQL 16.2 集成测试通过：

```sh
CONTROL_TEST_DATABASE_URL='postgres://postgres@127.0.0.1:25451/postgres?sslmode=disable' \
  go test ./internal/control -run \
  'TestPOCSnapshotPurposeDecisionsAndExplicitCapabilityGate|TestPOCFingerprintPolicyAndLateServiceReconciliation|TestOriginalNucleiCapabilityClaim' -v
```

通过项包括：显式选择 fingerprint 被拒绝、显式选择 catalog-only/不支持 profile 被拒绝、同 content 不同来源只选一条且保留来源、同 ID 不同 content 冲突、全跳过仍留下决策、自动选择跳过 unknown/mixed/风险模板、`poc_policy` API 返回决策，以及原有指纹晚到补派和原始 YAML 导入/快照路径。

官方归档审计：

```sh
TEST_NUCLEI_TEMPLATES_DIR=/tmp/nuclei-templates \
TEST_NUCLEI_TEMPLATES_REVISION=9aa34110d3bf2700e6078380540c1712b05c2b24 \
TEST_NUCLEI_AUDIT_OUT=docs/validation/nuclei-catalog/9aa34110-summary.json \
go test ./internal/pocpolicy -run TestAuditOfficialNucleiArchive -v
```

前端构建通过：

```sh
cd web && npm ci --no-audit --no-fund --prefer-offline && npm run build
```

完整 `go test ./...` 除下列既有失败外均通过：

- `internal/agent TestHTTPRedirectUsesFinalRequestAndRemoteIP`：Go 1.27 客户端在重定向后带上 `Referer: .../start`，测试用 `strings.Contains(RequestRaw, "/start")` 判定失败；在干净 `main`（4f1095a）用同一工具链复现，与本次改动无关。
- 本地完整 `internal/control` 集成套件在该临时 PostgreSQL 环境还有若干既有失败（如 `TestRuleLibraryAndPOCClosure` "expected HTTP task"）；`TestRuleLibraryAndPOCClosure` 在干净 `main` 同样复现。本次新增的定向控制面测试全部通过。

## 3. 未验证边界

- 未运行真实 Nuclei 二进制端到端，未对公网第三方目标扫描；只使用本地 fixture、单元测试和官方模板归档。
- 未执行线上源更新/迁移；官方归档为手工下载的 `main` tarball，归档本身不内嵌 commit，revision 按下载时 `git ls-remote` 记录。
- 未在实际部署数据库上验证 14,569 条目录更新的耗时和事务大小。
- 未重新测量现有部署的 907 条执行库；该数字仍是历史部署快照。
- `headless` / `code` / `OAST` 等模板只做静态拒绝验证，未执行其能力。
- UI 只增加到源状态统计展示；上游目录的 purpose_class 筛选和展示由 HTTP worker 负责，API 已支持。
- 未 push、未开 PR、未合并；等协调者审核后再按授权流程处理。
