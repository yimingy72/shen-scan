# HTTP 指纹修复与规则盘点（工作项 27）

审阅基线为 `4f1095a`，工作分支为 `yimingy72/http-fingerprints`。本次复用现有 HTTP 采集、fingers/Neutron、规则快照、目录、预算与 JSONL 设施，没有增加扫描依赖或第二个主动指纹 CLI。代码、测试和统计仅在本机完成；没有扫描第三方目标，没有 push、PR、合并或云资源创建。提交 SHA 以交付消息为准。

**独立审核修订**：首次交付 `22b4deed930ad9cf378d18936eaa88c128e383fd` 因五项发现未获放行。本轮在原分支修复并补证，以下“独立审核五项修复与升级操作”是本轮结论；首次交付的通过日志不替代本轮反例和复审。共享分类修复已先单独交付 `eb509ffcd2e9cff39ac4a674872a2ccf377cab15`；最终合并 API/TS 验证和 reviewer 放行仍未完成。


## 调用链和根因证据

1. `internal/control/admin.go` 创建任务时调用 `library.go:loadRuleSnapshot`，冻结启用的 HTTP 规则、原始模板、来源及 fingers 包；`executionRules` 现在保留 Nuclei 原文和 Upstream。
2. `internal/agent/http.go:runHTTP` 解析冻结规则，经 `web_probe.go` 进入 `web_full.go:runWebFull`。现有 `cmd/web-probe-worker` 收集页面、HTTP/TLS/图标证据，Wappalyzer 只匹配这些证据；原有浏览器任务边界不变。
3. `internal/webevidence/protocol.go` 的 `MatchRequest` 携带完整有界响应、图标和原始指纹模板。`fingerprint-worker/main.go:matchEvidence` 做零网络被动匹配；`active.go:executeActive` 在同一常驻进程执行主动 fingers、FingerprintHub、兼容 Nuclei 单元。
4. 主动执行仍通过 `activeTransport`、`internal/httpadmission` 的已有固定 IP、Host/SNI、同源限制、许可、期限、请求/证据预算和 checkpoint。完整原始模板是一个执行单元，多请求链不能拆成独立 matcher。
5. Agent 将命中合并为产品展示，保留 `RuleIDs` 和原始 matcher 证据；Control 的 `Technology` 同步接收该字段并存入 assets，`results.go` 返回结果；`web/src/Results.tsx` 的识别依据显示来源 ID。产品名相同可以合并展示，但不能丢弃对应规则。

| 根因 | 修复位置 | 可运行证据 |
|---|---|---|
| Hub 被动解析丢弃 method/path/自定义请求/多请求链，任意响应可满足异路径模板 | vendored `fingerprinthub/passive_template.go`、`fingerprinthub.go`，worker `main.go` | `TestPassiveDoesNotEraseRequestConstraints`，异路径、POST、自定义 header、链的反例 |
| Hub 默认强制不区分大小写，又把原响应转小写，破坏大写 regex 和显式 case-insensitive=false | `fingerprinthub.go` 默认保留 matcher 原标志 | `TestPassivePreservesRequestScopeCaseAndNegative`，status、negative、大小写、尾斜杠正负例 |
| Neutron `all_headers` 把 `X-Product` 改成 `x_product`，常规 header word 失配 | vendored `neutron/protocols/http/request.go` | `TestActiveNativeDecodedBodyHeaderAndExactDuplicate` |
| EHole 把正则转小写，`\D` 变成 `\d` | vendored `ehole/ehole.go`，保留表达式，使用 `(?i)` | `TestEHoleRegexEscapeAndNativeIconPath` |
| native 忽略实际库中的 `regexps.favicon`（Jenkins 1 条）和 `favicon.path`（OA A6/A8 共 4 条含重复） | vendored `fingers/rules.go`、`matcher.go`、`fingers.go` | 同上及 `TestActiveNativeIconPathCannotMatchOtherPayload` |
| native 被动规则无视 send_data 的请求作用域；显式 Accept-Encoding 的主动响应未经解压就匹配 | vendored `fingers/fingers.go`、worker `active.go:sender` | 路径作用域回归、gzip 本地 fixture |
| Goby 第 7084（零基）项把完整产品记录嵌入 rule 数组，JSON 默认解码忽略未知字段后产生空 feature | `validation.go`、`full_bundle.go`、默认加载入口 | `TestFullPublicHTTPBundle`；保留原文并拒绝该 1 项，不猜测嵌套逻辑 |
| 原始 Nuclei validator 用 type+"s" 寻找 regex，错误读取 `regexs` | `internal/rulelib/nuclei_original.go` | `TestNucleiFingerprintRegexUsesOriginalField` |

原版本复现使用 `git archive 4f1095a go.mod go.sum internal cmd/fingerprint-worker` 的独立临时目录，加入同名本地 fixture。基线日志见 [baseline-failures.txt](validation/http-fingerprints/baseline-failures.txt)，修复后回归日志见 [regressions.txt](validation/http-fingerprints/regressions.txt)。原始 fixture 源码见 [baseline-fixture_test.go.txt](validation/http-fingerprints/baseline-fixture_test.go.txt)，可复制到基线 helper 目录并运行上述四个 Test。旧 redirect 测试把合法 `Referer: /start` 误认为请求行未更新，本次仅把断言改为精确验证 `GET /final HTTP/1.1`；没有改重定向实现。

## 实际规则库、来源与执行

下面统计指本次固定原始文件，不能当作部署数据库内用户自定义/已启用规则数量。机器可读文件保留各资源原始 gzip SHA、解压 SHA、固定提交 URL 和每项拒绝信息：[embedded-inventory.json](validation/http-fingerprints/embedded-inventory.json)。

fingers 来源统一固定为 [chainreactors/fingers@e870395e898422e43e271ec08f47ff2ccb4003ee](https://github.com/chainreactors/fingers/tree/e870395e898422e43e271ec08f47ff2ccb4003ee)，模块版本 `v1.2.2-0.20260927063431-e870395e8984`；模板运行时为已 vendored 的 Neutron `v0.1.1-0.20260714062907-716c6b167cb6`。

| 实际资源（`cmd/fingerprint-worker/third_party/fingers/resources/`） | 格式及来源 | 原始/装载 | 完全重复/近似 | 当前执行 |
|---|---|---:|---:|---|
| `fingers_http.json.gz` | gzip JSON finger/rule；chainreactors/fingers | 8727 / 8727 | 4374 / 89 | 被动 + native 主动；53 个含主动请求单元，去除完全重复后 28 个 |
| `fingerprinthub_web.json.gz` | gzip JSON Nuclei 风格；0x727/FingerprintHub 经 fingers 汇编 | 3139 / 3139 | 1 / 82 | 被动可复用独立 GET 的原作用域响应；完整模板主动单元 3139，唯一 3138 |
| `ehole.json.gz` | gzip JSON `{fingerprint:[...]}`；EdgeSecurityTeam/EHole | 958 / 958 | 0 / 7 | 被动 header/body/title、关联 favicon；无主动执行器 |
| `goby.json.gz` | gzip JSON label/feature/logic；gobysec/Goby 经 fingers 汇编 | 7085 / 7084 | 0 / 0 | 被动布尔表达式；1 条不支持并保留原文、原因 |
| `aliases.yaml` | YAML/JSON 别名映射；fingers | 39 / 39 | 0 / 0 | 名称归一配置，不是指纹或请求单元 |

HTTP 指纹共 **19909** 条，装载 **19908**，完全重复 **4375**，唯一装载原记录 **15533**，非完全重复的近似记录 **178**；另有别名 39 条。原始主动单元共 3192 个，完全重复复用后 3166 个。这里的“装载”包含可运行的重复记录，不能将重复数再误作拒绝数。

同目录确实存在、但本 HTTP helper 没有启用的资源（原文件哈希见 [auxiliary-resources.json](validation/http-fingerprints/auxiliary-resources.json)）：

| 资源 | 原记录数 | 用途/加载边界 |
|---|---:|---|
| `wappalyzer.json.gz` | 7226 apps | fingers 自带旧库；不重复注册，当前 HTTP 采集只用任务的 Wappalyzer CFF |
| `fingers_socket.json.gz` | 54 | socket 指纹；HTTP snapshot 安装时清空服务数据 |
| `fingerprinthub_service.json.gz` | 11938 | network/service 模板；不计 HTTP 识别覆盖 |
| `nmap-service-probes.json.gz` | 187 probes | SDK 服务探测资料；未作为 HTTP 执行器 |
| `nmap-services.json.gz` | 27454 services | 端口/服务映射；不是 HTTP 产品规则 |
| `port.yaml` | 端口预设配置 | 非指纹规则；HTTP snapshot 不使用 |

Xray 没有实际嵌入规则数据或当前 HTTP 调用入口，不将 provider 名称当成已整合规则库。

其他实际识别来源：

- **WappalyzerGo v0.2.96**：`cmd/web-probe-worker/go.mod` 固定的 `projectdiscovery/wappalyzergo` 模块中有 7607 apps，`fingerprints_data.json` SHA256 为 `349c5bd2daf5cb3cbdf96c814bfc8caa14af1ffd81aaaee4f4c6e9361409fdcc`。线上来源通过 `internal/rulesource/fetch.go` 获取明确 commit，`wappalyzer.go` 保留完整原始 app JSON，加载任务 CFF；被动匹配响应。JS/DOM 依赖已有独立浏览器采集能力，不能用静态 HTML 假装完成。模块库数量与任务中启用的 CFF 数量不同。
- **旧 HTTP native fallback**：`internal/agent/fingerprint_http.go` 的 7 个 generator、5 个 body、7 个 header/cookie 判据，复用已有响应；旧快照保留。`internal/rulelib/builtins.go` 另有 22 个服务产品映射，其中 9 个 HTTP banner 产品映射，属于端口/服务识别。已退役的 157 条 HTTP/补采种子没有重新启用。
- **自定义 native/HTTPCollection**：由规则库数据库导入或用户创建，没有可从本仓库推定的固定数量。保留既有采集计划和响应匹配，未把这些规则转换为漏洞 PoC。
- **Nuclei 官方原库**：不是源仓库内置资源。固定 [9aa34110d3bf2700e6078380540c1712b05c2b24](https://github.com/projectdiscovery/nuclei-templates/tree/9aa34110d3bf2700e6078380540c1712b05c2b24) 下载验证，归档 SHA256 `02f8f955647ba538014af60621b84794d4fe8303d3726ae3d2dd559bd6e4c175`。扫描本地 YAML/YML 共 14644 个：fingerprint 593、mixed 512、unknown 12945、vulnerability 519、无法按模板检查的文件 75（包含辅助 YAML）。指纹兼容 543、拒绝 50，纯指纹原文件 SHA 完全重复 0。逐文件 ID、SHA、拒绝原因见 [nuclei-inventory.json](validation/http-fingerprints/nuclei-inventory.json)。

更新入口仍为规则源更新/执行包导入：fingers 只拉取五个固定资源文件，经 helper `--prepare-bundle` 编译、严格字段检查、统计后原子发布，保留失败前包；Nuclei/Wappalyzer 保留原始文件、commit、license 和转换版本。分类变更将 `ConverterVersion` 提升为 6。Nuclei 更新仍先进入原库目录；兼容识别模板通过目录详情的“导入 HTTP 指纹库”复用原有 JSON 导入，保留 Upstream，默认禁用，由已有启用操作进入新任务。

许可证证据区分代码和规则数据：WappalyzerGo 与固定 Nuclei 原库均有 MIT `LICENSE.md`；fingers 汇编的四类指纹数据只可追溯至各自上游，当前复制目录没有 fingers/Neutron 根 LICENSE，不能把其子目录 `fingers/wappalyzer/LICENSE.md` 或 `neutron/common/dsl/LICENSE.md` 的 MIT 扩大到全部数据库。现有 `internal/rulesource/fingers.go:FingersNotice` 保留多个来源与此限制，未新增规则再分发或宣称统一许可证。上游各独立库精确原始发布版本/许可证未能从汇编文件反推，应以保存的 fingers commit 和各上游原始声明为边界。

## 语义适配与单一主动执行工具

主动指纹选择 **`cmd/fingerprint-worker`**。它已能消费全部四种嵌入库的可用记录，原有 fingers native + Neutron 保留 finger/send_data 与模板链；再将兼容 Nuclei 原文交给该进程内同一 Neutron 运行时。无需增加 Nuclei CLI、EHole CLI 或 Goby CLI，也无需将几万条规则改写到另一套定义。基础 HTTP/图标/已有候选补采仍由既有采集 helper 收集证据，Wappalyzer 与 EHole/Goby 的识别不额外发请求；它们不是第二个主动指纹扫描器。

- Native 保留规则组、版本、body/header/cert/hash、send_data、favicon 路径；favicon 与 regex 的既有组合关系不被擅自改成 AND。
- Hub 保留完整 method/path/headers/body/请求链、matcher 条件、negative、status、favicon、已有 extractor/cookie 语义。当前原库有 3140 请求块（3138 GET、2 POST），不是把全部模板强行降成根 GET。POST 留在原有受控主动流程，被动从不使用 GET 响应冒充。
- EHole 的 keyword/regular 多值 AND 与 title/favicon 语义保留。Goby 保留 label 及 `&&`/`||`/`!`/`is_equal`，验证缺失 label/空 feature；原有 `rdp` 子串候选质量标记保留。
- Nuclei 指纹 profile 为 `fingerprint-http-v1`：静态同源 GET/HEAD、至多 3 条路径、word/regex/status、AND/OR/negative、受支持 headers、redirects/host-redirects、有限 max-redirects、stop-at-first-match、非 internal 的 regex/kval 提取。只为已有类型差异生成临时运行时 metadata；原 YAML/签名注释/哈希不改，不声称已验证上游签名。
- Nuclei 命中优先使用明确的单一 metadata.product 作为产品名，检测器标题、原始 ID 与 source 保留在模板/证据中，避免把“产品 Detect”当成另一产品。
- Nuclei 的 raw/flow/DSL/payload/fuzzing/internal 提取、其他协议、某些 header-variable matcher part、动态/query/fragment 路径、超出请求数或不兼容 extractor 明确拒绝，留目录。50 项按文件列出原因，没有删字段后强行导入。
- 被动模板匹配只复用完整且哈希一致的原作用域 GET 响应；自定义 headers、多请求链和 HEAD 进入主动。重定向后的最终 URL 不能充当另一路径的响应，partial/hash-only 不能用于 negative/hash 声明。所有被动调用都不会建立网络连接。
- 主动响应缓存只共享实际请求键相同的独立请求。不同 method/query/header/Host/IP 或有状态链不会因路径相同而共享。不同采集阶段默认 headers 不同的请求，不冒充相同请求来压低请求数。

用途分类与兼容性是两件事：`ClassifyNucleiPurpose(path,data)` 返回 `Class/Reasons/RiskFlags`，`AnalyzeNucleiFingerprint(data)` 再验证兼容 profile。目录名、info severity 或没有 CVE/CWE 均不足以成为指纹；需要识别意图、只读请求，以及每个可命中分支都必须含正向产品证据。regex 的可选产品串、`Acme|.*`、OR status 绕过、negative-only 均不能提供身份。混合/不确定保留为 mixed/unknown，不自动转换为漏洞验证；PoC 策略与漏洞执行由另一个工作项负责，本分支没有改其核心实现。

共享调用示例：

```go
assessment, err := rulelib.ClassifyNucleiPurpose(sourcePath, originalYAML)
// assessment.Class is fingerprint/vulnerability/mixed/unknown; assess errors explicitly.
analysis, err := rulelib.AnalyzeNucleiFingerprint(originalYAML)
// Only a successful analysis grants fingerprint-http-v1 compatibility.
```

## 去重、身份与历史包

`internal/fingerprintbundle/dedup.go` 以原 JSON 的 canonical hash 区分完全重复；stable_id 绑定 engine + resource path + content hash，重排数组不变。原文、数组索引、来源 commit、原 ID、索引式 UnitKey 全保留；UnitKey 继续用于旧 checkpoint，不被 stable_id 替换。所有同名不同条件的规则仍参与匹配。EHole/Goby/native/Hub 都在编译变更前计算源哈希。

“语义近似”仅移除描述性 metadata 后分组，输出 similarity_hash/similar_to；这不是逻辑等价证明，不删记录、不共享执行结局。完全重复的独立/完整模板可复用已完成结果，但每个原始 UnitKey 都有完成回执；失败不会被缓存为完成。导入回执显示 total/loaded/exact_duplicates/rejections，原文目录展示稳定 ID、重复/近似关系和拒绝状态；产品展示保留所有来源 ID。

v2 中缺少新增统计字段的旧包可继续读取，前提是重算的有效字节和既有统计仍一致。ManifestHash 恢复原执行目录投影，排除四个新增派生去重字段；合法基线 v1/v2 的 frozen manifest 已由真实 helper 验证可执行。扩展目录投影仅在由当前已验证包重新计算出相同 hash 时兼容。重新发布时从已验证包计算当前 manifest，并原子刷新现有 default 引用上的派生 hash；新任务冻结该引用，历史其他 digest 回退原存储身份，已有 progress 原样保留。这样不需要每个 HTTP 任务重新解析整个目录。

有效内容确有变化的旧包（例如错误 Goby 末项）继续拒绝，不接受旧嵌入 manifest 冒充新语义。现有系统没有多 helper 路由，本次选用已实测的“取消旧 run → 重导入发布新 digest → 创建新 run”流程；没有承诺切回旧 helper 可与新增 profile 同时运行。详见下节的具体 API、身份和验证。

## 验证和审阅边界

使用本地 `httptest` HTTP/TLS fixture，固定请求路径、大小写、压缩、header、favicon 与负例；没有向原库中的目标地址执行模板。原库盘点只解析/编译模板，543 条兼容表示加载和表达能力，不代表在 543 个真实产品上测得识别率。每个来源均实际加载计数，未以文件数冒充成功数。

所有重型命令在本机以 `GOMAXPROCS=2`、`GOFLAGS=-p=1` 和 `flock /tmp/shen-scan-heavy-build.lock` 串行执行：

```sh
# root module
GOMAXPROCS=2 go test -p=1 ./...
GOMAXPROCS=2 go build -p=1 ./cmd/agent ./cmd/server

# nested helper modules
(cd cmd/fingerprint-worker && GOMAXPROCS=2 go test -p=1 ./...)
(cd cmd/fingerprint-worker && GOMAXPROCS=2 go build -p=1 -o /tmp/shen-fingerprint-worker .)
(cd cmd/web-probe-worker && GOMAXPROCS=2 go build -p=1 -o /tmp/shen-web-probe-worker .)
/tmp/shen-fingerprint-worker --inventory

# no requests: pinned source parse + classifier + actual Neutron compilation
(cd cmd/fingerprint-worker && NUCLEI_FINGERPRINT_CORPUS=/tmp/shen-nuclei-fixed \
  NUCLEI_FINGERPRINT_REVISION=9aa34110d3bf2700e6078380540c1712b05c2b24 \
  NUCLEI_FINGERPRINT_REPORT=../../docs/validation/http-fingerprints/nuclei-inventory.json \
  GOMAXPROCS=2 go test -p=1 -run TestNucleiCorpusInventory -count=1 -v)

# isolated local PostgreSQL schemas; actual built helpers
CONTROL_TEST_DATABASE_URL='<local fixture database>' TEST_FINGERPRINT_BINARY=/tmp/shen-fingerprint-worker \
  GOMAXPROCS=2 go test -p=1 ./internal/control -run 'TestFingerprint|TestPostgresHTTPFull|TestNucleiIdentification' -count=1 -v
TEST_WEB_PROBE_BINARY=/tmp/shen-web-probe-worker TEST_FINGERPRINT_BINARY=/tmp/shen-fingerprint-worker \
  GOMAXPROCS=2 go test -p=1 ./internal/agent \
  -run 'TestRealWebProbeHelpers|TestWebProbe|TestP2AgentEnrichmentRealHelper|TestP2ClaimAdvertisesOnlyExactEnrichmentCapability|TestP2RealEightRequestAndCrossOriginBoundary' -count=1 -v

# same three steps as web/package.json build, using Node 24 available locally
cd web
node node_modules/typescript/bin/tsc --noEmit -p tsconfig.app.json
node node_modules/vite/bin/vite.js build
node scripts/compress.mjs
```

首次交付验证记录（旧 HEAD，本轮证据见下一节）：

| 检查 | 结果 / 日志 |
|---|---|
| 根模块 `go test ./...`；agent/server 构建 | 通过；[root-tests.txt](validation/http-fingerprints/root-tests.txt)；无 DB 环境的常规运行会跳过数据库项，已另跑下列 DB 项 |
| 指纹模块完整测试 | 通过，16.403 秒；[worker-tests.txt](validation/http-fingerprints/worker-tests.txt) |
| 专项语义、正负例、同名来源与去重回归 | 通过，5.691 秒；[regressions.txt](validation/http-fingerprints/regressions.txt)；原版本相同场景失败见基线日志 |
| 固定 Nuclei 原库解析/实际编译 | 通过，26.201 秒；[nuclei-corpus.txt](validation/http-fingerprints/nuclei-corpus.txt) |
| 独立本地 PostgreSQL：原子发布、来源导入、冻结快照、租约下载、checkpoint/多来源 ID | 通过，1.849 秒；[database-tests.txt](validation/http-fingerprints/database-tests.txt)；已有租约 fixture 补齐当前 supports_web_scan_options 能力，没有放宽生产判定 |
| 两个真实 helper：HTTP/TLS、回收复用/取消、跨源/预算、manifest 与逐项错误隔离 | 通过，27.685 秒；[real-helpers.txt](validation/http-fingerprints/real-helpers.txt) |
| web-probe-worker / fingerprint-worker 构建 | 通过，产物在 `/tmp`，未提交二进制 |
| 前端 TypeScript、Vite、压缩 | 通过；[web-build.txt](validation/http-fingerprints/web-build.txt)；现有大 chunk 提示保留，无类型或构建错误 |
| diff whitespace | 通过，vendored Goby 保持原 CRLF，检查使用 `git -c core.whitespace=cr-at-eol diff --check` |

最初借用的本地数据库已退出，随后改用本任务独立临时 PostgreSQL。首次新目录 fixture 缺少 Upstream revision、既有租约 fixture 缺少新 Web 能力，均补齐真实调用所需输入后通过；没有改产品逻辑绕过断言。前端导入统计的 TypeScript reduce 推导问题改用普通循环后通过。前端用途分类的汇总字段及 purpose_class 查询由漏洞 worker 同期提供，需在协调者集成后复核；本分支用既有 catalog 原文接口即可导入指纹。没有合并该 worker 的漏洞策略，也没有触碰截图专属实现。

完整文件列表见 [changed-files.txt](validation/http-fingerprints/changed-files.txt)。漏洞 worker 已在本地 `b17b4fe2d5f0ca66687a7da8301ab79030b927ef` 接入同一分类接口和用途查询；本分支与该分支的合并集成验证留给协调者审核。

审阅 diff：`git diff 4f1095a..HEAD -- cmd/fingerprint-worker internal/agent internal/control internal/fingerprintbundle internal/rulelib internal/rulesource internal/webevidence web/src docs`。共享分类提交按顺序为 `39e8db9`、`3ba5f5c`、`0c61602`、`d73f3a7`；集成时保留漏洞 worker 的同等 cherry-pick，避免重复应用。

## 独立审核五项修复与升级操作

本轮只修改 HTTP 识别、共享分类及对应恢复/编辑边界。没有改漏洞扫描策略或截图实现，没有修改 reviewer 工作区、报告或其数据库。

| 审核项 | 根因与修复 | 失败 → 通过证据 |
|---|---|---|
| 1 / P1 非 HTTP 逃逸 | `DisallowUnknownFields` 认识 network/tcp/udp/ssl/tls，不能代替 profile 限制。资源验证和 Hub 构造入口拒绝这些字段（含空数组、null、JSON 名称大小写）；Neutron 的 HTTP transport 执行入口再验证模板和实际编译单元，禁止删掉字段后执行混合模板。 | [http-boundary-before.txt](validation/http-fingerprints/review-fixes/http-boundary-before.txt) 复现；[http-boundary-after.txt](validation/http-fingerprints/review-fixes/http-boundary-after.txt) 中真实 helper、两个 loopback 端口、MaxRequests=1，拒绝前 HTTP=0/TCP=0，stdout 无 matched/complete；清除源码字段仍不能绕过编译单元检查。 |
| 2 / P1 历史身份 | Catalog 的 stable_id/duplicate_of/similarity_hash/similar_to 被加入执行 manifest；不可变包行又保留旧派生值。`ManifestHash` 排除这四项，保留来源 hash、UnitKey、能力和拒绝状态；helper 可验证旧执行投影及曾使用的扩展索引投影。`applyFingerprintBundle` 将已校验包的当前投影保存到可变 default 引用，即使 digest 不变也刷新；`initializeHTTPProgress` 仅给新 progress 使用该发布身份，绝不覆盖已有 progress 或包行。 | [api-before.txt](validation/http-fingerprints/review-fixes/api-before.txt) 记录同 digest 重导入后新任务仍失配；[control-publication-final.txt](validation/http-fingerprints/review-fixes/control-publication-final.txt) 验证重导入 → 新任务初始化 → 真实 helper 命中及 resume 身份不变；[http-boundary-after.txt](validation/http-fingerprints/review-fixes/http-boundary-after.txt) 验证真实基线 v1/v2 frozen IPC、错误 manifest 拒绝、旧公开包和旧嵌入语义拒绝。 |
| 3 / P1 元数据授权漏洞 | 元数据 risk 直接产生 vulnerability。共享 helper 现在把风险意图与正向响应证据分开，按 AND/OR 和 regex 必需分支保守证明；只识别有限的 passwd/Git 配置/私钥暴露证据，其余保留 unknown/mixed。CVE/目录/名称/敏感请求路径均不足以授予漏洞分类。 | [classifier-before.txt](validation/http-fingerprints/review-fixes/classifier-before.txt)、[classifier-after.txt](validation/http-fingerprints/review-fixes/classifier-after.txt)，使用 reviewer 原 metadata-only.yaml；[converter-after.txt](validation/http-fingerprints/review-fixes/converter-after.txt) 包含两个此前未跑的 ConvertNuclei 回归及未知用途保留测试。合同见 [NUCLEI_PURPOSE_CONTRACT.md](NUCLEI_PURPOSE_CONTRACT.md)。AutoEligible 消费由 Nuclei 作者接入同一共享提交复验。 |
| 4 / P2 header 偏差 | 被动 parser 强制小写并用 LF，主动保留名称且用 CRLF。二者现在共用 `protocols.HTTPHeaderBlock`：对已解析的 header 名排序、保留名称/值大小写和重复值、每值一行 CRLF，不含状态行；Hub 被动保留实际 Content-Length 等响应 headers，body 仍使用已有解码证据。 | 同一真实响应复用测试覆盖 word/regex、CRLF、显式大小写、positive/negative、重复值和 Content-Length；主动/被动命中一致，被动不增加请求，见边界前后日志。此表示保留 Go 解析后的 headers，不声称保留原始 wire 排列或大小写。 |
| 5 / P2 编辑失效 | 编辑器保留旧 SHA，后端 fingerprint profile 提前返回。正常 PUT/创建规范化入口现在用 `ParseNucleiFingerprint` 重新分析当前 YAML、生成新执行元数据，仍走严格 profile 和 SHA 验证。 | PG API 在编辑前增加注释即 400；修复后 revision=2、新 SHA 与当前字节一致、Upstream 原 SHA 不变，旧 revision=409、不支持 YAML=400，直接篡改 SHA 的 Validate 仍拒绝，见 API 前后日志。 |

### 历史任务的实际升级行为

小包 fixtures 在 `internal/fingerprintbundle/testdata/`，由 reviewer 用完整 `4f1095a` 基线生成，未用新代码重造。合法 v2 digest 为 `cb16a2989d1535f6f65dcbef6eb799a377333d6dc51fe2142d42897c624593b6`，原 frozen manifest `87dcd3d72b29872742de45c1b009dc8129d1c3fb10177584bdf2e776fbf45c9b` 恢复兼容；原包重导入仍是该 digest，新任务及原 frozen IPC 均命中 `old-token`。扩展索引 hash `68a2513ab509491ac9b20d0d856c5fba213d6eee6436853bcba730cef5cf2058` 也只针对同一已验证包兼容，任意错误 hash 仍拒绝。

旧公开包 digest `04cf719d67b3e6e77fe93f1ac58e1a0efbe83258c03ad78d2ae85cad472639e9` 包含被旧解码器静默接受的 Goby 末项，其原 manifest `cf8c2a02feaf3c9fc9fc24def2798f119967325484b1817e5f2c9fea32bfd1c8` 不能恢复到当前语义。该身份用基线本身的 Decode/ManifestHash 对 reviewer 原文件再次确认，见 [baseline-public-identity.json](validation/http-fingerprints/review-fixes/baseline-public-identity.json)。

对这种不兼容的旧任务，管理员操作如下（身份保持不可变）：

1. 使用现有运行详情的取消操作，或 `POST /api/runs/{old-run-id}/cancel`（空 body）。已终结的 failed/partial 运行无需再次取消。PG 回归已验证 queued task 变 cancelled，payload 的旧 manifest 保持原值。
2. 外部包用 `POST /api/library/fingerprint-bundles/import`，Content-Type 为 application/json、body 为保存的完整旧 package JSON。重新准备保留原始字节、报告 Goby 1 条拒绝，发布新 digest `8a01e3b419b33a7c0350931d1c90d4a02a6defe7ecdfd6b508db4a523c765363`；旧 package、manifest 与旧任务均未更新。导入成功时新 default 已原子切换。
3. 在“新建扫描”中复用原运行里仍有效、已获授权且被 API 接受的实际 targets，并保留原 modes、poc_enabled 和 web_scan_options 设置；通过 `POST /api/runs` 创建时同样复用这些目标和设置。必须创建新 run，不是 resume 旧 run。新任务使用新的 manifest，保留独立 deadline/预算；公开包回归在真实 helper 命中 4 条产品证据。

本报告中的 loopback 地址只用于内部 helper fixture，不能作为 `POST /api/runs` 的新建目标直接照抄；该 API 仍执行 protected-address 校验。第二轮 reviewer 的恢复 API 验证使用 TEST-NET 声明目标，并让 helper 仅离线匹配给定响应，没有向 TEST-NET 或公网发送扫描请求。

旧嵌入任务若已经冻结 `cf8c…`，同样取消并新建；它没有外部文件，不需要第 2 步。尚未初始化 progress 的嵌入任务会取得当前 manifest。当前嵌入 raw bundle ID 仍为 `6f267d…`，语义发布身份为 manifest `14eb473b7b4f58c30226371590a896d81f84c06a82f2c149e6cd761882f75df1`，原 review 版的扩展索引身份 `1d3e2e…` 对同一有效数据仍可验证；真正旧 `cf8c…` 不在兼容集合。没有增加多引擎路由，也没有关闭 manifest 检查。

### 复跑本轮最小反例

在根目录设置 `CONTROL_TEST_DATABASE_URL` 为自己新建的本地 fixture 数据库，设置 `TEST_FINGERPRINT_BINARY`、`TEST_WEB_PROBE_BINARY` 指向本轮构建产物；设置 `BASELINE_PUBLIC_BUNDLE` 为 reviewer 保存的原 `old-public-v2.json`。`HTTP_FROZEN_RULES_OUTPUT` 为本轮可写临时路径，先跑 Control 导出，再跑 Agent 消费。不要使用或修改 reviewer 数据库、输出目录。

```sh
flock /tmp/shen-scan-heavy-build.lock env GOMAXPROCS=2 go -C cmd/fingerprint-worker test -p=1 \
  -run 'TestHubRejectsNonHTTPFields|TestHubMixedProtocolCannotLeaveHTTPBoundary|TestHubHeaderRepresentationMatchesActiveResponse|TestFrozenBaselinePackagesAndManifestGuard' -count=1 -v
flock /tmp/shen-scan-heavy-build.lock env GOMAXPROCS=2 go test -p=1 ./internal/control \
  -run 'TestFingerprintEditorTemplateChange|TestFingerprintReimportBaselineManifest|TestFingerprintReimportChangedPublicSemantics|TestFingerprintNewTaskDoesNotTrustStaleDerivedManifest|TestFingerprintExportFrozenNuclei' -count=1 -v
flock /tmp/shen-scan-heavy-build.lock env GOMAXPROCS=2 go test -p=1 ./internal/agent \
  -run 'TestFrozenNucleiRealHelperSwitches|TestFingerprintHelperManifestAndErrorIsolation' -count=1 -v
```

### 本轮验证和未验证边界

所有 Go 构建/测试各自使用 `flock /tmp/shen-scan-heavy-build.lock`、`GOMAXPROCS=2` 和 `-p=1`；锁在单项验证后释放。PG 为本 worker 新建的 loopback `http_fixture` 数据库、每个测试独立 schema，未使用 reviewer 数据库，交付前已停止本任务的临时 PG。基线公开包仅本地解析/编译/重导入，没有对模板地址执行扫描。

| 本轮命令（省略上述锁和 env 前缀） | 结果 |
|---|---|
| `go test ./internal/rulelib -count=1 -v` | 全包通过；metadata-only、标签有无、纯指纹、实际暴露、mixed、negative/OR/可选 regex |
| `go test ./internal/rulesource -count=1 -v` | 全包通过；线上下载和另两个可选外部语料测试按原约定 skip，固定 Nuclei 语料另跑 |
| fingerprint-worker `go test ./... -count=1` | 全模块通过，22.732 秒；[worker-final.txt](validation/http-fingerprints/review-fixes/worker-final.txt) |
| fingerprint-worker 四个 `TestHub…/TestFrozenBaseline…` 定向探针，真实 helper + baseline public | 通过，9.499 秒；协议预算、headers、旧 v1/v2/public/embedded 身份 |
| `go test ./internal/control -run 'TestFingerprint\|TestPostgresHTTPFull\|TestNucleiIdentification' -count=1 -v`，真 PG + 真 helper | 通过，26.947 秒；[control-publication-final.txt](validation/http-fingerprints/review-fixes/control-publication-final.txt)；checkpoint fixture 改为真实有效包以对齐实际发布身份，未放宽生产断言 |
| 旧 default 表缺少 manifest 字段、已有同 digest 默认行的升级回归 | 通过，0.350 秒；[default-upgrade-final.txt](validation/http-fingerprints/review-fixes/default-upgrade-final.txt)，真实 ALTER 迁移与 ON CONFLICT 发布后新 task/helper 命中，旧包行保持不变 |
| Agent `TestFrozenNucleiRealHelperSwitches` + `TestFingerprintHelperManifestAndErrorIsolation` | 通过，7.734 秒；[helper-switches.txt](validation/http-fingerprints/review-fixes/helper-switches.txt)：active 命中、passive 异路径不命中、passive 实际 /login 命中、both-disabled 不命中、rule-disabled 不命中；基础 GET / 和 favicon 仍采集 |
| Agent 原有 HTTP/TLS/进程取消/同源/8 请求/FullWeb/redirect/来源 ID 定向回归 | 通过，14.607 秒；[agent-final.txt](validation/http-fingerprints/review-fixes/agent-final.txt) |
| fingerprintbundle / webevidence 包 | fingerprintbundle 通过；webevidence 无测试文件，已通过编译和真实 IPC 消费；[bundle-final.txt](validation/http-fingerprints/review-fixes/bundle-final.txt) |
| agent/server、fingerprint-worker、web-probe-worker 构建 | 全部成功，helper 产物位于 `/tmp/shen-http-review-fixes`；[build-final.txt](validation/http-fingerprints/review-fixes/build-final.txt) |
| `TestFullPublicHTTPBundle` manifest 常量与两种投影不变量 | 通过，11.258 秒；[manifest-invariants.txt](validation/http-fingerprints/review-fixes/manifest-invariants.txt) |
| 固定 Nuclei 语料仅最终复算一次 | 通过，24.941 秒；[nuclei-corpus-final.txt](validation/http-fingerprints/review-fixes/nuclei-corpus-final.txt)，与原固定 commit/归档一致 |

Converter 6 的最终计数为 fingerprint **593**、mixed **512**、unknown **12945**、vulnerability **519**、invalid **75**，总计 **14644**。兼容仍为 **543**，拒绝指纹 **50**，原文完全重复 **0**。相比旧分类，三条含 internal matcher/flow 的原不兼容候选保守归为 unknown，原文仍保留（路径及原拒绝原因见 [declassified-fingerprints.json](validation/http-fingerprints/review-fixes/declassified-fingerprints.json)）；没有丢失任何原兼容指纹。519 是有限证据下的用途分类，不能当作自动 PoC 数量或漏洞真实性；unknown 增多是撤销元数据授权，不是删除规则。

本轮没有改前端代码或漏洞策略，没有将旧 merge-tree 视作新 HEAD 集成通过。最终目录 purpose_class API、双方合并后的 PG/TS、Nuclei AutoEligible 策略消费与原 reviewer 对新 HEAD 的独立复审仍由协调者安排。未用浏览器操作编辑器，验证的是其真实 PG API payload；未测公网产品识别率、未验证上游签名，也没有把基础采集开关和指纹匹配开关混为一谈。控制面到 Agent 的证明沿用真实冻结 artifact → 两个 helper 和独立 API ingestion 两段，没有宣称已启动完整生产集群。


本轮与其他分支的共享位置：`internal/rulelib/nuclei_fingerprint.go` 和 `internal/rulesource/fetch.go` 的分类/version 修复已在独立 `eb509ff` 中；`internal/control/fingerprint_bundles.go`/`http_full.go` 改默认发布投影和新 progress 初始化；`internal/control/library.go` 只改 fingerprint profile 正常编辑入口，保留漏洞侧 http-basic 分支归属；`internal/webevidence/protocol.go` 只改 manifest 常量，未触碰截图作者负责的 BrowserCapability/js_dom_runtime/screenshot_runtime，也未改 agent 注册和 Control heartbeat。
