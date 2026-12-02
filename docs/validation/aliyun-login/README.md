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
| 脱敏截断顺序 | `safeAccountError` 先调用截断到 1000 字节的 shortError，再替换完整密钥；密钥横跨截断边界时残留前缀。基线 `TestAccountErrorRedactsBeforeTruncating` 失败。 | 对原始错误先替换凭据及 URL 编码值，再进行通用脱敏、截断；验证不回显 SDK 原始请求、响应头或 Cookie，只保留阶段、错误码和 RequestId。 |
| STS 过期后的恢复死锁 | 原 PUT 无条件禁止在池运行或存在未释放实例时保存；过期凭据无法释放实例，更新凭据也被同一限制拒绝。 | 仅当新凭据验证得到的 AccountId 等于已保存身份，并且地域、可用区均不变，允许续期。账号、地域、可用区切换和没有已保存身份的初次绑定仍要求停池并释放实例。原有调度互斥、数据库事务和版本检查均保留。 |
| 前端旧验证状态 | 修改输入、验证失败后仍能沿用旧验证结果；已保存的 verified_at 被显示为当前“已验证”；离开表单不取消测试。 | 区分“保存时验证于”与本次验证；修改、重试或保存时清除旧结果，测试中禁止改输入，提供取消测试，卸载表单时取消并忽略迟到响应。运行中的已保存账号可输入新凭据续期，地域字段仍锁定。 |

没有引入自动重试或自动保存重放。临时网络故障允许用户重试；拒绝、过期、版本冲突不会被后台重复提交。新建或更换 STS 凭据时，应填写匹配的一组 ID、Secret、Security Token；同一组凭据留空的字段保留原值，填写 Secret 时未提供 Token 则清除旧 Token。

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

- 云验证测试覆盖长期 AK、STS 成功、错误 ID/Secret、STS 过期、ECS/VPC 拒绝、CMS HTTP 200 业务失败、缺失成功字段或身份、错误可用区、5xx、各 SDK 阶段（包括 Location）取消、响应体读取取消、SDK 单次超时保留、编码凭据与截断边界脱敏。
- 数据库/API 测试覆盖管理员拒绝、持有调度锁时的独立测试、加密保存及重载、不回显凭据/密文、失败/取消不落库、重复/并发保存冲突、并发测试，以及运行中和有未释放实例时的同账号续期、跨账号/地域/可用区拒绝。
- 本地 Chrome 检查覆盖成功、编辑后失效、过期、取消、取消后重试、保存清空输入、切换页签取消，以及运行中允许续期但不允许编辑地域。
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

未取得真实部署代理、DNS、域名、服务器时间或线上账号的访问条件，不能宣称已经验证这些实际环境。账号验证相关反向代理的等待时间需大于后端 45 秒（建议至少 60 秒）；控制面需能通过 HTTPS 访问 STS、ECS、VPC、CMS 及 Location 端点。代理参数遵从 Go 标准 HTTP transport 的 HTTPS_PROXY / NO_PROXY 等设置。没有修改生产代理配置。

余下真人验收只需由账号持有人在已部署的工作台内操作，无需在聊天提供凭据：用有对应读取权限的长期 AK 或有效 STS 测试并保存，刷新/重启后再测试；用已过期 STS 确认错误码及 RequestId，再以同账号新凭据续期；确认页面展示及真实网络可达性。不需要扫码、验证码或购买/创建任何实例。涉及已有生产实例的续期应在协调者审核、发布之后，由持有人对既有账号确认；本次只验证了本地数据库模拟状态。
