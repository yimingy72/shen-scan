# 阿里云账号验证与保存稳定性回归

日期：2026-12-02。基线：`4f1095a`；分支：`yimingy72/aliyun-login`。本地开发验证，没有访问真实云账号或创建、购买实例，没有修改生产部署。

## 实际链路

本项目的阿里云“登录”是 Workers → 阿里云账号的 AccessKey ID / Secret / 可选 STS Security Token 验证与绑定。不是阿里云网站扫码、浏览器登录或 SSO，没有 OAuth 重定向/回调。工作台入口另用 `SCAN_ADMIN_TOKEN`，保存在当前标签页的 sessionStorage，通过 Bearer 头访问管理 API。

前端 `web/src/Workers.tsx` → `POST /api/cloud/aliyun/verify` 或 `PUT /api/cloud/aliyun` → 管理员认证中间件 → `internal/cloud/settings.go` → STS GetCallerIdentity、ECS DescribeZones、VPC DescribeVpcs、CMS DescribeSystemEventAttribute。旧版 CMS SDK 在部分地域还通过 Location DescribeEndpoints 发现地址；成功检查仅证明身份和这些读取能力，不证明创建、删除资源权限。

PUT 验证通过后才以 AES-GCM 加密写入 PostgreSQL `cloud_account_settings`；默认密钥文件为 `data/cloud-credentials.key`，权限 0600。数据库中的配置优先于环境变量，重启通过 `loadAccount` 解密恢复。GET 只返回掩码和账号元数据。加密密钥丢失仍会阻止加载已有账号，必须与数据库一起备份。

## 根因与证据

未取得线上失败日志，以下是从代码和本地复现确认的缺陷，不把它们声称为所有历史登录失败的唯一原因。

| 缺陷 | 原始行为与复现 | 修复 |
| --- | --- | --- |
| 无界排队 | `adminSettings` 对测试与保存都先执行 `c.reconcile.Lock()`，取得锁后才创建 60 秒超时；锁被云网络准备或调度占用时，浏览器的 90 秒请求期限不能限制等待。基线 `TestAccountSaveDoesNotQueueBehindReconcile` 在持锁 200ms 的确定性测试中失败。 | 只读验证使用独立客户端，不占调度锁；PUT 使用 TryLock，忙时立即 409。保留保存、调度间的互斥和 expected_revision。 |
| 取消不进入 SDK | SDK v1 API 不接受 context，原实现只在各次调用返回后检查 ctx；取消时仍可持续 DNS、连接或响应体读取。 | 标准 RoundTripper 合并外部 context 与 SDK 每次调用的超时，保持取消到响应体关闭。单次仍为 12 秒，整个验证/保存上下文为 45 秒；总体超时 504，取消 408。删除提交后无必要、且不受请求期限限制的 SetPoolProvider 再次写库，启动时注册的回调已读取当前配置。 |
| CMS 假成功 | SDK 可对 HTTP 200 / `Success:"false"` 返回 nil error。原验证与后台事件轮询均未检查 Success。基线 `TestSystemEventBusinessFailure` 得到 nil error 而失败。官方 [DescribeSystemEventAttribute 文档](https://www.alibabacloud.com/help/zh/cms/cloudmonitor-1-0/developer-reference/api-cms-2019-01-01-describesystemeventattribute) 明确区分 Success。 | 两处复用 `systemEventError`；false 或缺少 Success 都拒绝，保留 Code 与 RequestId。身份响应缺少 AccountId 也拒绝。 |
| 脱敏截断顺序 | `safeAccountError` 先调用截断到 1000 字节的 shortError，再替换完整密钥；密钥横跨截断边界时残留前缀。基线 `TestAccountErrorRedactsBeforeTruncating` 失败。 | 对普通错误先替换凭据及 URL 编码值，再进行通用脱敏、截断。SDK 自身截取片段与重试聚合丢失类型的遗漏分别见下方 F1、F1-R2；SDK 错误不再依赖完整值匹配或正则猜测片段。 |
| STS 过期后的恢复死锁 | 原 PUT 无条件禁止在池运行或存在未释放实例时保存；过期凭据无法释放实例，更新凭据也被同一限制拒绝。 | 仅当新凭据验证得到的 AccountId 等于已保存身份，并且地域、可用区均不变，允许续期。账号、地域、可用区切换和没有已保存身份的初次绑定仍要求停池并释放实例。原有调度互斥、数据库事务和版本检查均保留。 |
| 前端旧验证状态 | 修改输入、验证失败后仍能沿用旧验证结果；已保存的 verified_at 被显示为当前“已验证”；离开表单不取消测试。 | 区分“保存时验证于”与本次验证；修改、重试或保存时清除旧结果，测试中禁止改输入，提供取消测试，卸载表单及主导航隐藏 Workers 页面时均取消并忽略迟到响应。运行中的已保存账号可输入新凭据续期，地域字段仍锁定。 |

没有引入自动重试或自动保存重放。临时网络故障允许用户重试；拒绝、过期、版本冲突不会被后台重复提交。新建或更换 STS 凭据时，应填写匹配的一组 ID、Secret、Security Token；同一组凭据留空的字段保留原值，填写 Secret 时未提供 Token 则清除旧 Token。

## 独立审查 F1 / F2 修复（2026-12-02）

首轮提交 `3c1879b0981ec2269e0f3ae84245f41729cf129d` 的覆盖不完整；本节记录返修提交 `966a572ffcb3a80d396a5cfc0c5216d817c1b349` 的验证。该版本的 API / 直接 CMS 路径与 F2 已由 reviewer 独立复验通过，但随后发现的重试聚合遗漏另见下节 F1-R2，不能由本节的通过结果推断其安全。未修改独立 reviewer 的工作区或报告。

- **F1：SDK 自身提前截取秘密。** 固定 SDK 的 JSON 解析失败返回 `ClientError`，其 Message / OriginError 含已经截短的响应上下文。现在 `cloudErrorText` 先按类型筛选：ClientError 仅保留类型和错误码；ServerError 仅保留类型、错误码、HTTP 状态与 RequestId。`verificationError`、`safeAccountError` 与后台告警使用的 `shortError` 均复用此边界，未扩展正则猜测片段。API 另保留验证阶段，CMS 池 warning 保留操作名称。不能从 ClientError 可靠恢复 RequestId 时不会解析原始响应来猜测。
- **F2：隐藏页面仍然挂载。** `CloudSettings` 通过既有 `usePageActive()` 监听主导航活动状态，inactive 时中止进行中的只读验证，沿用 aborted 检查忽略迟到结果。表示云实例活动的 `active` 参数未改变用途；保存失败、显式取消、表单编辑与内部页签清理保持原行为。

实际复现及修复后证据见 [review-before.txt](review-before.txt) 和 [review-after.txt](review-after.txt)：

| 检查 | 修复前（3c1879b 的实现） | 修复后 |
| --- | --- | --- |
| 原审核 TestReviewerMalformedResponseRedaction / TestReviewerMalformedProxyBodyAtAPI | 两条均失败，真实 SDK 解析后的错误含伪造 token 片段 | 两条均通过，保留 SDK.ClientError / SDK.JsonUnmarshalError |
| 新增 TestMalformedSDKResponsesDoNotExposeCredentialFragments | 两种异常 JSON × 四个 API 阶段及后台 CMS，共 10 子用例均失败 | 全部通过，检查完整 token、前缀、后缀和中间片段均未进入输出 |
| 后台 ServerError 诊断 | 本轮补充回归 | 实际 SDK 解析 403 后保留类型、Forbidden、403、RequestId，移除响应 Message / Cookie |
| 原审核并发验证、事务 INSERT 中取消后重试 | 原审核已通过 | 在自有 25439 测试库重新通过，无 race 报告 |
| 主导航隐藏后释放延迟响应 | aborted=false / lateSuccessToast=true / returnsAsVerified=true | aborted=true / lateSuccessToast=false / returnsAsVerified=false |

原审核 Go 探针只临时复制到本工作区运行，之后移除；新的 API/后台片段回归已保存在 `internal/cloud/settings_test.go`，浏览器导航、409/500 保存失败与重复点击断言已保存在 [ui-check.mjs](ui-check.mjs)。浏览器直接检查本次验证 fetch 的 AbortSignal，防止把旧请求的超时误计为当前请求取消。

该次返修在自有临时 PostgreSQL 上执行云模块测试、race 检查，并构建控制面和前端；浏览器 13 项检查通过。重型命令均使用共享 flock，未重跑已独立确认的 7 项控制面既存失败。`unit.txt` 和 `control-baseline.txt` 保留首轮记录，前端构建和浏览器日志仍对应 966a572；最新云模块结果对应下节返修。

## 第二轮独立审查 F1-R2 修复（2026-12-02）

第二轮目标 `966a572ffcb3a80d396a5cfc0c5216d817c1b349` 仍有后台重试聚合泄露。本轮先逐字复制 reviewer 的 `TestRound2RetryWarningSanitization` 到作者工作区，在自有 PostgreSQL 25439、独立 schema 中复现，再修改实现；原探针、原审查报告和 reviewer 工作区均未改动。

准确数据流为 `runCreateOperation` 返回原始 SDK 错误 → `reconcileCreateOperations` 的 `errors.New(joinErrors(errs...))` → `joinErrors` 调用成员的 `err.Error()`，丢失 SDK 类型 → 外层 `shortError` 只能处理普通字符串 → `UpdatePoolRuntime` 把错误写入 `worker_pool.error`，管理 API / UI 再回显。操作表自身调用 `shortError(callErr)` 并不保护这条池告警路径。

生产修改仅两处：`joinErrors` 对每个非空成员先调用现有 `shortError`，再拼接；重试调用方先安全格式化 SDK 错误，再加入 `retry create operation <幂等键>` 上下文。没有改 SDK 错误白名单、扩大正则或引入错误框架；继续保留现有 1000 字节错误长度限制。没有把全部成员交给一次 `errors.As`，每个 SDK 成员都保留可公开的类型、错误码及可用的 HTTP 状态 / RequestId，本地解码上下文也保留。

完整原探针的前后输出见 [review-round2-before.txt](review-round2-before.txt)、[review-round2-after.txt](review-round2-after.txt)，只记录泄露布尔值，不转储敏感正文：

| 原探针（真实 SDK 解析器 + mock RunInstances） | 修复前 | 修复后 |
| --- | --- | --- |
| JSON token 前缀 | 操作 error 安全，池 warning 泄露，失败 | 两处均不含凭据片段，通过 |
| JSON token 后缀 | 操作 error 安全，池 warning 泄露，失败 | 两处均不含凭据片段，通过 |
| HTTP 500 Message / Cookie | 操作 error 安全，池 warning 泄露，失败 | 两处均无 Message / Cookie，通过 |

原探针前命令退出 1、后命令退出 0，三例的状态均保持 `unknown`，每例恰好一次 mock RunInstances，真实云调用为零。临时探针运行后移出生产包目录；持久回归保存在 `internal/cloud/aliyun_integration_test.go` 与 `internal/cloud/cloud_test.go`：

- 数据库回归重放上述三类响应，检查 `cloud_operations.error`、`worker_pool.error` 和管理 API 无完整 token、前缀、后缀、中间片段、Message 或 Cookie。
- 每例验证 prepared 执行、立即重跑的冷却期、把测试行时间设为 31 秒前后的重试。mock 调用数依次为 1 / 1 / 2，始终复用原幂等键；状态为 unknown，容量继续保留，没有假成功或额外创建。
- 三项 SDK 错误加一项本地解码错误同时出现时，池 warning 保留各操作阶段 / 幂等键、SDK 诊断和本地解码上下文；mock 调用数为 3 / 3 / 6，保留四份待确认容量，本地无效详情保持 prepared。
- 独立聚合单元检查一个 ClientError、两个不同 ServerError 和本地错误，确认两个业务码、两个 HTTP 状态、两个 RequestId 都存在，Message / OriginError / 响应上下文均被排除，空成员不生成告警。

检查过全部云模块聚合及相关字符串化调用点：

| 路径 | 结论 |
| --- | --- |
| `joinErrors` 两个生产调用点：创建重试与最终池 warning | 均经过逐成员过滤。指纹第三方代码中的同名函数属于独立包，与云调用无关，未修改。 |
| `reconcileAliyun` 的实例查询、同步、CMS、首次创建、删除告警，以及操作表 / setup 操作表 | SDK error 在 `%s` / 字符串转换前均经过 `shortError`；本轮补齐重试聚合边界。 |
| `waitVPC` 等 `%w` 包装、验证 API 的 `verificationError` / `safeAccountError` | SDK 类型保留到现有安全格式化边界；未改变已通过的 API / 直接 CMS 行为。 |
| quota 的 `errors.Join`、本地配置 / DB / 固定错误的 `Error()` | quota 只聚合本地和数据库错误，无 SDK 成员；本项目的 AK / STS 客户端构造不发送 HTTP，固定 SDK 构造失败只含本地地域校验信息。没有发现其他云响应先转为普通字符串的调用点。 |

本轮按单段获取共享锁，结束即释放；自有测试数据库不依赖 reviewer 已清理的端口。实际命令（Go 位于 `.cache/toolchain/go/bin/go`，DSN 为本地假账号测试库）：

```sh
GOMAXPROCS=2 CONTROL_TEST_DATABASE_URL='<local-test-db>' flock /tmp/shen-scan-heavy-build.lock \
  .cache/toolchain/go/bin/go test -p=1 ./internal/cloud -run '^TestRound2RetryWarningSanitization$' -count=1 -v
GOMAXPROCS=2 CONTROL_TEST_DATABASE_URL='<local-test-db>' flock /tmp/shen-scan-heavy-build.lock \
  .cache/toolchain/go/bin/go test -p=1 ./internal/cloud -run 'Test(Round2RetryWarningSanitization|CreateRetryWarnings|JoinErrors)' -count=1 -v
GOMAXPROCS=2 CONTROL_TEST_DATABASE_URL='<local-test-db>' flock /tmp/shen-scan-heavy-build.lock \
  .cache/toolchain/go/bin/go test -p=1 ./internal/cloud -count=1 -v
GOMAXPROCS=2 GOMEMLIMIT=1500MiB CONTROL_TEST_DATABASE_URL='<local-test-db>' flock /tmp/shen-scan-heavy-build.lock \
  .cache/toolchain/go/bin/go test -race -p=1 ./internal/cloud -count=1 -v
GOMAXPROCS=2 flock /tmp/shen-scan-heavy-build.lock \
  .cache/toolchain/go/bin/go build -p=1 -o .cache/review-round3/scan-server ./cmd/server
```

实际结果：云模块 19 个顶层测试全部通过，普通测试退出 0（0.968s），race 退出 0（2.337s），数据库用例未跳过、无数据竞争报告；服务端构建退出 0，`git diff --check` 通过。测试包含 SDK 脱敏、各阶段取消、保存冲突 / 失败 / 续期、数据库 API 和新增重试聚合用例，结果见 [cloud-db.txt](cloud-db.txt)、[cloud-race.txt](cloud-race.txt)。测试结束后已停止自有 PostgreSQL，未操作其他任务进程。

本轮没有前端变更，因此不重跑已独立通过的 13 项浏览器检查与前端构建，也不重跑 7 项基线失败。F2 的 `usePageActive`、取消 / 迟到结果与表单行为保持不变；后续 Obscura Workers 文案集成应只改其三处文案，不能整文件覆盖这些行为。未 push、创建 PR 或合并，交协调者安排固定最终 HEAD 的第三轮独立复审。

## 本地验证

使用 Go 1.25.0、Node 22.23.5、PostgreSQL 14.24、已安装的系统 Chrome。数据库仅监听本机 25439，测试使用独立临时 schema；所有云 HTTP 请求由测试 transport 接管，仅使用明显标注的 fixture 凭据。前端浏览器检查用本地静态页面及 mock API，没有接入生产服务。

受影响范围的验证命令：

```sh
GOMAXPROCS=2 go test -p=1 ./internal/cloud ./internal/control ./cmd/server -count=1
CONTROL_TEST_DATABASE_URL='<local-test-db>' GOMAXPROCS=2 go test -p=1 ./internal/cloud -count=1
CONTROL_TEST_DATABASE_URL='<local-test-db>' GOMAXPROCS=2 go test -race -p=1 ./internal/cloud -count=1
GOMAXPROCS=2 go build -p=1 ./cmd/server
cd web && npm ci && npm run build
```

UI 脚本不增加应用依赖；在仓库根目录使用可删除的测试工具目录运行（系统 Chrome 路径见脚本）：

```sh
npm install --prefix .cache/ui-check --no-save --package-lock=false --no-audit --no-fund playwright-core@1.56.1
flock /tmp/shen-scan-heavy-build.lock node docs/validation/aliyun-login/ui-check.mjs
```

在共享小内存机器执行上述 Go、前端构建或浏览器检查时，统一以 `flock /tmp/shen-scan-heavy-build.lock` 串行运行；race 编译额外设置 `GOMEMLIMIT=1500MiB`。没有修改机器全局配置。

- 云验证测试覆盖长期 AK、STS 成功、错误 ID/Secret、STS 过期、ECS/VPC 拒绝、CMS HTTP 200 业务失败、缺失成功字段或身份、错误可用区、5xx、各 SDK 阶段（包括 Location）取消、响应体读取取消、SDK 单次超时保留、编码凭据、应用层截断边界脱敏及 SDK 原始响应解析后的片段隔离。
- 数据库/API 测试覆盖管理员拒绝、持有调度锁时的独立测试、加密保存及重载、不回显凭据/密文、失败/取消不落库、重复/并发保存冲突、并发测试，以及运行中和有未释放实例时的同账号续期、跨账号/地域/可用区拒绝。
- 本地 Chrome 检查覆盖成功、编辑后失效、过期、取消、取消后重试、保存清空输入、切换页签和主导航取消、保存 409/500 后保留输入、同步双击去重，以及运行中允许续期但不允许编辑地域。
- 非数据库测试输出见 [unit.txt](unit.txt)；云数据库及 race 结果见 [cloud-db.txt](cloud-db.txt)、[cloud-race.txt](cloud-race.txt)；UI 检查结果见 [ui-check.json](ui-check.json)；前端构建见 [web-build.txt](web-build.txt)。前端仅有既存的大 chunk 警告。

扩大到整个 `internal/control` 数据库集成套件时有 7 项失败；已在未修改的 `4f1095a` 上分别复现相同的 7 项失败，见 [control-baseline.txt](control-baseline.txt)。它们是 HTTP 派生任务/认领的既有断言失败，未修改其指纹、截图或 Nuclei 职责代码：

- TestPostgresHTTPEnrichmentSnapshotAndCapabilities
- TestRuleLibraryAndPOCClosure
- TestBinaryObservationBatchRoundTrip
- TestP0CorePipelineAndQuotaRecovery
- TestP0IndependentWebEntriesShareTwoTargetSlots
- TestPostgresSchedulingInvariants
- TestWappalyzerFingerprintIsFrozenInHTTPRuleSet

## 部署与真人验证边界

检查过 `cmd/server/main.go`、`web/vite.config.ts`、`.env.example`、`deploy/scan-platform.service` 及部署文档。默认前端与 `/api/` 同源，开发代理指向本机 8080；systemd 要求 data 目录可写并保留凭据密钥。部署用的公开控制面 URL、CA、下载包 URL/哈希是创建 Worker 的前置条件，不是扫码或回调地址。凭据验证成功和云网络 ready 是两个状态。

未取得真实部署代理、DNS、域名、服务器时间或线上账号的访问条件，不能宣称已经验证这些实际环境。账号验证相关反向代理的等待时间需大于后端 45 秒（建议至少 60 秒）；控制面需能通过 HTTPS 访问 STS、ECS、VPC、CMS 及 Location 端点。代理参数遵从 Go 标准 HTTP transport 的 HTTPS_PROXY / NO_PROXY 等设置。没有修改生产代理配置。已验证的是本地 SDK 错误格式化与模拟代理错误正文；没有将这些结果扩大为对 SDK 可选 debug/tracing、外部代理日志或所有非 SDK 错误的全面日志安全审计。

余下真人验收只需由账号持有人在已部署的工作台内操作，无需在聊天提供凭据：用有对应读取权限的长期 AK 或有效 STS 测试并保存，刷新/重启后再测试；用已过期 STS 确认错误码及 RequestId，再以同账号新凭据续期；确认页面展示及真实网络可达性。不需要扫码、验证码或购买/创建任何实例。涉及已有生产实例的续期应在协调者审核、发布之后，由持有人对既有账号确认；本次只验证了本地数据库模拟状态。
