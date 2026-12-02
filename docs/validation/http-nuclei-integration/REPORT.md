# HTTP 指纹与 Nuclei 本地整合验收

日期：2026-12-02。工作区：`/var/lib/orca/orca/workspaces/shen-scan/http-nuclei-integration`，分支：`yimingy72/http-nuclei-integration`。

## 结论与固定输入

本地普通合并完成；发现并修复一处 HTTP/PoC 派生字段交叉导致的筛选错误。真实 HTTP 双 helper → Control 上传/派发 → 官方 Nuclei v3.11.1 正负检查通过。最终整合候选仍须独立 reviewer 审核；本任务没有 push、创建 PR、合入 main 或部署。

| 输入 | 固定 SHA | 状态 |
|---|---|---|
| HTTP 最终 | `5c43937684ec8dd605727dab40aac0476687259f` | 含已通过第二轮独立复审的 `d531369fc5cb02c453c4c367e017e52c87877f0f`；末提交仅文档 |
| Nuclei 最终 | `4b813c8eadef48667bebe2f859b96f7ad412a1a9` | 开始时待审；执行期间协调者交付第四轮独立放行，输入未变 |
| 已合并 main | `a9039f7cafdbb313c38e18e42fbb63446eded63d` | `git fetch origin main` 后远端仍为此 SHA |

共同基线 `4f1095af61fd0be47aa883111b8f8f2c216a6749`。进入工作区时 HEAD=HTTP 最终、状态干净；逐层检查未发现适用 AGENTS.md。没有 reset、cherry-pick 共享补丁、改作者/reviewer 工作区或混入未审 main。

先普通 merge main 为 `5b05204`，再普通 merge Nuclei 为 `f13e083`；完整 SHA/父来源及逐文件身份在 [provenance.json](provenance.json)。本报告所在文档提交的直接代码父提交为下方记录的固定代码 HEAD；最终交付 HEAD 由 `git rev-parse HEAD` 和 worker_done 给出。

**固定代码 HEAD：`fa37d6b883e9fbbe844a7c4daabb0cafa6aad0ba`。**

Obscura 的旧 `ace4caf`、新 `7c28d15` 及未提交文件均未引入。当前 main/HTTP 已有截图行为保留，未来 Obscura 应单独整合审核。

## 合并与唯一实现修复

| 位置 | 合并结果 / 保真检查 |
|---|---|
| 两次 merge | 无文本冲突，无整段 ours/theirs 选择；作者所有提交均保留 |
| `internal/control/library.go` | 自动合并同时保留 HTTP `fingerprint-http-v1` 的 kind=http、原文重分析与 Upstream 身份；PoC `http-basic-v1`/legacy 的 Annotate、拒绝、DefaultDisabledReason、七个 policy 字段及 PATCH 启用刷新均保留 |
| `internal/rulelib/types.go`、`internal/rulesource/nuclei.go`、`web/src/api.ts` | 自动合并；兼容 HTTP 类型、来源与 Nuclei 策略字段；通过 Go/API/TS 实测 |
| eb509ff / 00792b6 的六个共同文件 | 两输入与合并树逐 blob 相同，ConverterVersion=6；没有第二套分类器 |
| `internal/cloud/*`、`web/src/Workers.tsx` | main 改动涉及的每个文件均逐 blob 等于 a9039f7，完整保留 usePageActive、取消/ref、迟到响应和凭据逻辑 |
| HTTP executionRules / helper / agent | 相对 HTTP 输入无生产改动；原文、RuleIDs、source、snapshot、旧 manifest 恢复均重验 |
| Nuclei policy/backfill/catalog | 相对 Nuclei 输入保留全部策略实现；共享 HTTP normalize 以外没有修改其漏洞/PoC 语义 |

整合发现：HTTP 原文编辑可以携带 Nuclei 新增的旧 `policy_class=vulnerability` 等缓存。HTTP normalize 会正确重建 `nuclei.purpose_class=fingerprint`，但用途 SQL 优先顶层 `policy_class`，产生“展示 fingerprint、筛选 total=0”。实际 PG PUT 反例见 `logs/http-policy-fields-before.log`，退出 1。

最小修复是 HTTP normalize 分支的九行（两行说明加七个字段清空）：`policy_class`、`policy_class_version`、`policy_content_sha256`、`policy_source_path`、`policy_input_md5`、`policy_reasons`、`policy_risk_flags` 只属于 PoC 缓存，不应覆盖本次重建的 HTTP 分类。未调整分类规则、PoC 选择或能力门控。最小反例通过后，HTTP revision=4、当前原文 SHA 正确、Upstream 原身份不变、筛选 total=1；所有七字段均不再返回。见 `logs/http-policy-fields-final.log`、`artifacts/catalog-api.json`。

新增测试文件 `internal/control/http_nuclei_integration_test.go` 复用了已有 `newPolicyTestServer`、callAPI、真实 Nuclei reviewer 闭环结构与官方旧包 fixture；未增测试框架。UI 脚本复用仓库已有 Playwright-core 路径方式，仅复制既有本地工具到本工作区被忽略的 `.cache/ui-check`。

## 实际 HTTP → PoC 消费链

`TestIntegrationHTTPToNucleiClosure` 的原型来自 Nuclei reviewer `round2/probes/reviewer_e2e_test.go`；已删除手写 Technology 的插入，换成真实 Agent HTTP 任务与两个重建 helper。

1. 实际 ConvertNuclei → 目录落库 → GET 原文 → JSON import（默认禁用）→ PATCH 启用。HTTP snapshot 冻结 YAML、来源路径/版本/原始 SHA。纯指纹显式 PoC 选择返回 400。
2. API 以 TEST-NET `http://198.51.100.80/` 声明运行，冻结 HTTP 与 PoC 列表、`poc_decisions`、baseline-v2 package/manifest。真实历史包经 import API 发布，未用当前程序伪造旧包。
3. 测试将未领取任务的唯一 endpoint 替换为随机 loopback fixture；真实 Agent 注册/claim/规则下载，web-probe-worker 收集 `/`、`/favicon.ico`，fingerprint-worker 主动 GET `/login`，仅该路径正文有 `Acme Portal`。
4. 真正的 HTTP observation 通过 batches/complete 上传。Control 从其实际 `acme` 技术命中调用派发，产生一个 Nuclei batch；没有直接插入 HTTP assets、完成状态或 PoC tasks。
5. 同一 Agent 领取 PoC、执行校验过 SHA 的官方 `/tmp/shen-nuclei-review-bin/nuclei`，上传正负结果并完成；API findings/detail 取回完整证据。

| 场景 | 实际目标请求 | 结果 |
|---|---|---|
| explicit unknown | `/`、`/favicon.ico`、`/login`、`/positive`、`/negative` 各 1 | 两个 unknown 仅显式执行，matched / not_matched |
| automatic exposure | 同上各 1 | 正向暴露证据模板 auto；metadata-only、mixed、intrusive 不执行 |
| no product | `/`、`/favicon.ico`、`/login` 各 1 | helper 未命中产品，0 PoC tasks、0 findings，即使 snapshot 有两个 auto 模板 |

每个正场景断言：仅两个 POC 条目；HTTP 指纹不入 PoC；unknown/mixed/intrusive 路径请求为 0；修改库中正例路径到 `/changed-after-freeze` 后执行仍用旧 snapshot（该新路径 0 请求）；最终 snapshot JSON 逐字不变。mixed 明确为 `Class=mixed`，auto 场景 `Selection=skipped`，显式未选择时 `not_selected`。原文字段 SHA、revision、engine version=3.11.1、负例 CanProveNoMatch、request/response、trigger_reason=http_technology、matched_products=[acme] 全部断言。

HTTP evidence 的 match.RuleID 与 Technology.RuleIDs 均核对完整 `nuclei:<library-id>:<content-SHA>`，Source 与冻结 HTTP 规则一致。HTTP snapshot 仍保留 Upstream 完整身份。产物：

- [自动闭环](artifacts/real-control-automatic-true.json)
- [显式 unknown 闭环](artifacts/real-control-automatic-false.json)
- [识别不命中不派发](artifacts/no-product-no-dispatch.json)
- [实际导出 HTTP snapshot](artifacts/frozen-http-rules.json)

**接缝边界：** 不是生产部署集群。除声明 endpoint 替换，还使用了测试内独立的 loopback HTTP permit fixture：仅接受本测试随机端口和 127.0.0.1，先将同一请求送给未修改生产 Handler，要求它仍返回 `400 connect IP is not authorized`，然后才在独立 fixture 路由返回短期许可。每个正场景实际为 5 个 fixture permits。没有设置 `s.allowLocal=true`、关闭生产 API 地址保护或修改生产 permit。生产 permit 的真实 PG 配额/lease/checkpoint/fence 另由既有 `TestPostgresHTTPFullCheckpointClaimBudgetAndFence` 验证；不声称这个 loopback 闭环同时完成了真实 permit 配额端到端验收。生产 create-run 对 loopback 也实际断言 400。所有目标请求只到自有 loopback，无 TEST-NET 或第三方扫描。

## API、共享回归与 UI

真实 PG 目录 fixture 包含 fingerprint×2、unknown×1、vulnerability×1、mixed×1，验证 UpstreamCatalog 实际使用的 `purpose_class`、`purpose`、q、limit/offset、total/revision/ConverterVersion；分页最后一页 items=0 而 total=2；不相容 purpose 组合为 0；非法分类返回 400。source stats.catalog 与各用途数量一致。目录与执行库分开，HTTP 原文导入后默认禁用，再启用/禁用/合法注释编辑保留来源与修订。证据见 [catalog-api.json](artifacts/catalog-api.json)。

既有定向 PG 重跑保留：两个 profile normalize、原文编辑、HTTP executionRules/snapshot、旧合法包重新发布及 frozen hash 恢复、旧公开 Goby 包取消/重导入/新运行恢复、default manifest 修复、PoC snapshot/选择/能力 claim、旧元数据升级、PATCH 启用刷新、original/legacy 并发内容 CAS、两次冲突 503 + Retry-After:1、内容与来源路径新鲜性。源目录不会替换执行库，截图隔离回归也通过。

rulelib/rulesource/fingerprintbundle/pocpolicy 测试覆盖风险 tags 不可隐藏、AutoEligible metadata-only 反例、显式 mixed/unknown/风险仍须 profile/能力、不同 legacy ID、同 ID 不同内容冲突、A/A/B 去重保留者审计。Agent 与 helper 定向检查保留主动/被动开关、不同路径、RuleIDs、多来源、non-HTTP 拒绝、重复 header/大小写、旧包、重定向、8 请求跨源限制等。Go1.27.4 的 Referer 回归精确请求行测试另跑通过。

浏览器验收通过（`logs/ui-api-verified.log`，退出0，18.344s）：用途统计 fingerprint=1/unknown=1；unknown 筛选/count/原文可见但无 HTTP 导入入口；fingerprint 从上游原文导入默认禁用，启用、禁用，再编辑 YAML 注释得到 revision=4，新 SHA 与原 Upstream SHA 分离；POST 方法非法编辑显示真实 API 错误，revision 未变；单次503故障展示清晰错误和可用“重试”，之后回到真实 API 成功。浏览器 pageerror 数量0。实测记录/请求轨迹在 [ui-check.json](artifacts/ui-check.json)，截图 [目录](artifacts/ui-catalog.png)、[非法编辑](artifacts/ui-invalid-edit.png)。浏览器使用实际生产构建、真实本地 PG API；仅 503 UI 展示/重试的单次响应是故障注入，真实 CAS 503 合同由 PG 段负责。实际浏览器不操作外部账户、不启动远端源更新。

## 命令、退出码与初次失败

所有重型段独立 `flock /tmp/shen-scan-heavy-build.lock`，Go `GOMAXPROCS=2 -p=1`，结束释放；无整条长链持锁。原始日志逐字保留（目录属性仅免除日志的空白告警），命令清单去掉终止空格。脚本与逐段完整命令、日志、退出码在 `scripts/` 和 `logs/<name>.{command,log,exit}`。PG 为本任务自有 `/tmp/shen-http-nuclei-integration/pgdata`、127.0.0.1:45873、用户 orca，每例独立 schema，EXIT trap 停自己的 PG。PG16.2、locale C/SQL_ASCII；UTF8 多字节摘要合同沿用已读 Nuclei 第四轮独立证据，未冒称本任务重验。

| 验证段 | 命令概要 | 退出码 |
|---|---|---:|
| unit | Go1.25 `go test -p=1 ./internal/{rulelib,rulesource,fingerprintbundle,pocpolicy} -count=1` | 0 |
| build-server/agent/fingerprint/web-probe、build-server-final | 四段分别 `go build -p=1 -o /tmp/shen-http-nuclei-integration/<binary>` | 全 0 |
| control-pg | 两 profile、manifest、snapshot、回填/503、source、截图隔离 | 1：只新增目录 fixture 意图错误；下述修复样例后通过 |
| catalog-final / integration-mixed-final | 真实目录筛选统计；三场真实识别→派发链，含 mixed 对照 | 0 / 0 |
| http-policy-fields-before | HTTP 携带旧 policy 缓存的实际 PG 反例 | 1（真实整合缺口） |
| http-policy-fields-after | 修复后链与 Nuclei normalize/CAS 回归 | 1：生产过滤已通过，仅探针复用解码结构保留省略字段，见下文 |
| http-policy-fields-final | 新响应结构断言七字段清空、SHA/来源/过滤 | 0 |
| public-bundle-recovery | `TestFingerprintReimportChangedPublicSemantics`，真旧公开包与真 helper | 0 |
| agent-focused | 真双 helper 开关/来源、重定向、跨源/8请求、身份等 | 0 |
| worker-focused / worker-old-packages | non-HTTP、header、受控传输与主动/被动合同；补跑真实 v1/v2 旧包/错误 hash 拒绝 | 0 / 0 |
| go127-redirect | Go1.27.4 `TestHTTPRedirectUsesFinalRequestAndRemoteIP` | 0 |
| web-install-node22 / web-build-node22 | 只本工作区 `npm ci --offline`，TS、Vite、压缩 | 0 / 0 |
| ui-api-verified | 真实浏览器+本地 PG/API；仅 transient503 展示做故障注入 | 0 |

初次失败均保留，不归为“已知基线”来掩盖：

- 目录未知样例最初从 HTTP detector 改 tags 但保留 `name: Acme detector`。分类器明确以名称 detect 作为识别意图，与 CVE 意图共同成为 mixed。对 unknown/exposure 样例改名 Acme issue；另保留原 detector+CVE 作为 mixed 反例，验证筛选与自动跳过。未放松生产分类或修改预期到任意类别。
- 真 Agent 初跑无目标请求：生产 HTTP permit 正确拒绝 loopback。独立 fixture permit 初版检查未解压生产 gzip 错误体，导致仍拒绝；改为仅内部 guard 断言请求不接受 gzip。所有日志分别保留 `real-chain*`，最终真实链成功日志为 `http-policy-fields-after`（其中链子测试全 PASS）及 `integration-mixed-final`。没有改生产保护。
- 七字段清除后，第一版测试将省略字段的 JSON 再次 Unmarshal 到原污染结构，Go 会保留未出现字段。SQL filter 已返回 1；改用全新 Rule 接受实际 PUT 响应并继续严格断言全部字段为空，最终通过。不是放松字段清理断言。
- 默认 `/usr/bin/node` 是12.22.9，旧 npm 安装未带 Typescript7 平台包，首次 build 失败。换用机器现有 Node22.23.5 离线 npm ci 后 TS/生产构建成功，lockfile 未变，无全局配置修改。Vite 仅原有大 chunk 提示。
- UI 脚本初次使用旧 Drawer content/英文关闭选择器，后续遇到中文按钮空格、图标可访问名称、关闭焦点恢复、同名后台规则。针对实际 AntD6 DOM 修正定位并等待关闭动画/焦点恢复；没有 force click 或修改产品代码绕过。首次日志保留，最终结果单独记载。
- 初次 control 段的旧公开包用例因未设 BASELINE_PUBLIC_BUNDLE 被 skip；之后单独提供历史包并通过，不把 skip 计为覆盖。worker-focused 的旧包测试同样初次缺 TEST_FINGERPRINT_BINARY 而 skip，已在 worker-old-packages 单独补跑通过；全语料 archive 用例按任务要求不启用。

## Reviewer 重点与未验证项

1. 检查唯一新增生产差异：HTTP normalize 清除七个 PoC 派生字段，确认创建/import/编辑的公共入口均正确，PoC 分支原样；重点重跑 before/after 筛选反例。
2. 检查 merge 父 SHA 和自动合并的 normalize/types/catalog/UI 接线，确认 HTTP original/source identity 与 PoC policy 不互相覆盖。
3. 重跑 `TestIntegrationHTTPToNucleiClosure`，核对 actual helper observation → 派发 payload → findings detail；审视本地 endpoint/permit 接缝，不将其误称完整生产控制面地址/配额闭环。
4. 检查 source catalog purpose_class 的真实 count/page 与 source stats，以及 HTTP 目录导入和编辑；保留 mixed/unknown/风险的显式/自动差异与能力拒绝。
5. 复核 `provenance.json`：共同分类单一实现，cloud/Workers 对 main 相同，helper 源码与 HTTP 输入一致。外部独立证据入口仍为 HTTP `HTTP_INDEPENDENT_REVIEW-ROUND2.md` 和 Nuclei `REVIEW-ROUND4.md`，不将其标成此 worker 新跑结果。

没有重跑 14,569 全目录、全 Rust、已知失败完整控制面套件、旧性能基准、生产迁移/并发压力、真实云登录。没有测试生产 10,000 回填上限耗时或线上来源更新。Obscura 独立 js_dom_runtime/screenshot_runtime/注册/heartbeat 修改不在本候选。最终 screenshot 合入后共享字段还需独立验收。UI 截图宿主缺中文字体，部分字形显示方框，断言以真实 DOM 文本及 API 为准，不声称做了完整排版/视觉验收。
