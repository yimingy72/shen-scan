# 平台管理员认证修复与验证

**最新状态（2026-12-03，独立审核后修订）：** 已修复认证失效后父级确认框残留的 P2。新增产品变化仅为让 `AntApp` 随认证工作台一起卸载，包含确认框、消息、通知及其 holder 生命周期；原独立综合脚本由作者复跑为 14/14，新增 holder 回归和原认证/UI 检查通过，待同一 reviewer 定向复审。完整新提交/tree、原反例的失败与观测限制、证据和命令见 [审核后修订报告](followup/REPORT.md)。以下正文保留首次交付历史，原证据未覆盖。

日期：2026-12-03。分支：`yimingy72/platform-auth-fix`。本轮仅修改和验证本地工作区；没有 push、PR、合并、SSH、部署、生产令牌变更、服务重启或扫描。生产 10 个云节点、主控节点和两个已取消扫描均未由本任务操作。

## 固定版本

| 对象 | 完整标识 |
| --- | --- |
| 开始时 HEAD 与 origin/main | `49d1d8779c144e63f0ad2f6a33d855f2a4268654` |
| 基线 tree | `ef97aa3303b7870b8c63966764c0be47ddac66e7` |
| 修复、测试和证据提交 | `5bfb5399b64de0a70ea1c5c6b11c4e1a541ef69d` |
| 修复、测试和证据 tree | `f9895166c27cc54d0c9e2ce966977cbe109dfa8e` |

开始时工作树干净。上述修复提交包含本次实际验证的全部代码；紧随其后的提交只添加本报告，以避免文档引用自身提交 SHA 的循环。交付 HEAD/tree 由 worker_done 给出；独立审核应固定交付 HEAD，并确认其父提交为上述修复提交。服务端生产代码未改变，浏览器前后两轮均使用基线构建的真实 `cmd/server`；二进制与前后端入口文件摘要见 [artifact-sha256.txt](artifact-sha256.txt)。

## 实际机制与边界

- 平台是单管理员静态 `SCAN_ADMIN_TOKEN`，经 `Authorization: Bearer …` 访问管理 API。没有用户名密码、服务器登录会话、自动过期、refresh token、RBAC 或 SSO。
- 原有存储为当前标签页的 `sessionStorage`，键 `scan-platform-connection` 包含 API base 与令牌；任务摘要另有 sessionStorage 缓存。此次保留存储位置和格式。
- 后端 `Server.admin` 对令牌 SHA-256 做常量时间比较。`SCAN_JOIN_TOKEN` 只引导 Worker 注册；注册后 Worker 使用独立 token 与 worker/session 标识。此次未改任何生产鉴权中间件或 Agent 接口。
- 阿里云 AK/STS 是 Workers 内另一条链。它通过管理员鉴权后调用 `/cloud/aliyun/verify`、`PUT /cloud/aliyun`，云验证失败返回 422 等业务错误，保留原有安全格式化、AES-GCM 保存与取消语义。
- “退出”只清除本标签页的认证、数据缓存和在途请求，不撤销服务器配置的共享管理员令牌。持有仍有效令牌的其他客户端继续可用，符合现有单令牌机制。

## 已复现的根因：旧失败、新通过

复现使用系统 Chrome、独立本地 PostgreSQL 和真实 Go HTTP 服务；只注入已取消/已完成的测试记录，未执行扫描。基线前端在编辑前构建并保留于 `.cache/platform-auth/baseline-dist`。

| 触发 | 基线问题 | 修复行为与证据 |
| --- | --- | --- |
| 正确登录后刷新，暂停保护 API 的响应 | `readConnection` 的存在直接挂载 Workspace；身份尚未确认，已显示管理员导航和缓存私有任务。 | 先验证既有 `/worker-pool`，确认响应结构后才能挂载 Workspace。旧/新 [before](before/refresh-before-validation.png)、[after](after/refresh-before-validation.png)。 |
| 本地服务改用另一 fixture 令牌，再在旧页面刷新 | 后端正确返回 401；ApiClient 仅抛普通错误，页面仍显示管理员、旧任务，保存的无效令牌未清除。 | 当前客户端 401 统一取消本会话所有请求并清除认证、任务缓存和工作台，返回登录。旧/新 [before](before/401-still-admin.png)、[after](after/401-login-required.png)。 |
| 登录的 API 地址误填为 `/wrong-api` | Go SPA 回退返回 HTML 200，`request` 解析失败得到 undefined，旧登录只看 Promise 是否成功，因此误报登录成功并保存令牌。后端管理 API 并未被绕过。 | 校验 `/worker-pool` 的必要字段；HTML、空响应或非预期对象不能完成登录。[旧误登录截图](before/wrong-api-false-login.png)、[新检查结果](after/results.json)。 |

另从源码确认 `useLoad` 原来在检查请求 sequence 前就写缓存，取消和组件卸载不能阻止迟到成功响应回填缓存。修复在写缓存之前检查请求取消、sequence 和客户端生命周期；浏览器用真实后端响应延迟到退出之后，确认缓存不会恢复。此项的基线依据是代码路径，未单独把旧版迟到写缓存做成浏览器反例。

这些是可以复现的前端认证状态和错误恢复缺陷，不声称它们解释了所有历史生产登录失败，也不是后端未鉴权读取数据。

## 修改方式及逐文件清单

| 文件 | 变化 |
| --- | --- |
| `web/src/App.tsx` | 登录提交与恢复共用认证 gate；只有校验通过的 ApiClient 能进入工作台；失败保留明确错误和显式重试；401/退出清理凭据、缓存、当前客户端；回调以客户端实例身份隔离。 |
| `web/src/api.ts` | 添加可取消的客户端生命周期与 `verify`；JSON、下载、截图共用 401 处理；合并调用方取消/原有超时，收到响应及读完响应体后再次检查取消；403、422、网络及 5xx 仍按原错误传播。 |
| `web/src/ui.tsx` | 取消、旧 sequence 或已退出客户端的成功结果不能写入任务缓存。 |
| `web/package.json` | 增加 `npm test`，用现有 TypeScript 编译器及 Node 自带 test runner，不增加应用依赖。 |
| `web/tests/api.test.mjs` | 9 项客户端回归，包括并发 JSON/图片 401、同令牌新登录与旧响应、响应体迟到、调用方取消及错误区分。 |
| `internal/control/platform_auth_test.go` | PostgreSQL 管理员/Agent/join 正负边界；query token 不构成鉴权；错误 Worker session 拒绝。生产 Go 代码不变。 |
| `docs/validation/platform-auth/browser-check.mjs` | 真实服务、数据库、Chrome 的前后对照和回归脚本；只允许本机专用 `auth_browser` 库，停止自己启动的服务与浏览器。 |
| `docs/validation/platform-auth/aliyun-check.mjs` | 重用既有云凭据 UI 脚本，仅适配 main 已改的“已绑定阿里云”状态文字和保存按钮的图标可访问名称。历史脚本及证据不改写。 |
| 本目录 `before/*`、`after/*` | 两轮结果 JSON、仅含路由/状态/时长的真实服务日志、9 张界面截图。 |
| 本目录 `api-tests.txt`、`control-tests.txt`、`web-build.txt`、`aliyun-ui.json`、`artifact-sha256.txt` | 执行记录与产物摘要。构建日志只去掉行末空白，以通过 diff 检查。 |
| 本文件 | 根因、证据、复跑方法与发布边界。 |

已与 service worker 协调：本任务占用 `api.ts` 认证方法部分；其可选 PortResult 字段不冲突。未修改 `internal/control/server.go`、`agent.go`、调度/派发、`Results.tsx` 或 Nuclei 策略。

## 实际执行的验证

环境：Go 1.26.0、Node 22.23.5、PostgreSQL 16.2、Google Chrome 158.0.8127.107、独立测试工具 `playwright-core@1.56.1`。PG 仅监听 `127.0.0.1:25463`，HTTP 仅监听 `127.0.0.1:18163`。所有重型构建/浏览器执行使用共享 `/tmp/shen-scan-heavy-build.lock`；Go 设置 `GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB`。

| 命令 | 退出码 | 结果 |
| --- | --- | --- |
| `npm ci --prefix web` | 0 | 锁文件安装；没有变更依赖。 |
| `go build -o .cache/platform-auth/server ./cmd/server` | 0 | 基线服务端供两轮真实联调复用。 |
| 基线 `npm run build --prefix web` | 0 | 编辑前构建，保留 baseline-dist。 |
| 修复后 `npm run build --prefix web` | 0 | TypeScript 检查、生产构建与压缩通过；既有大 chunk 警告保留。[日志](web-build.txt)。 |
| `npm test --prefix web` | 0 | 9/9。[日志](api-tests.txt)。 |
| `CONTROL_TEST_DATABASE_URL=… go test ./internal/control -run 'Test(PlatformAuthBoundaries\|PostgresScreenshotArtifactServing)$' -count=1 -v` | 0 | 2/2，数据库用例未跳过；截图原图/缩略图真实 PNG、no-store、执行版本隔离一起通过。[日志](control-tests.txt)。 |
| `node docs/validation/platform-auth/browser-check.mjs --baseline` | 0 | 10 项复现探针；3 项标记 `oldBugReproduced:true`。这是成功复现旧缺陷，不表示旧产品行为通过。[结果](before/results.json)。 |
| `node docs/validation/platform-auth/browser-check.mjs` | 0 | 20/20，真实前后端主链路通过。[结果](after/results.json)。 |
| `node docs/validation/platform-auth/aliyun-check.mjs` | 0 | 既有 13 项云凭据 UI 回归通过，8 次验证/3 次模拟保存；未访问真实阿里云账号。[结果](aliyun-ui.json)。 |
| `git diff --cached --check` | 0 | 提交前通过。 |

浏览器主链路覆盖：无凭据初始页、无效提交不持久化、正确登录、校验前不展示数据、刷新恢复、校验阶段 503 显式重试、同令牌重启、改令牌后的当前会话 401、错误 API base、403/503/网络故障、真实截图缩略图与 Modal、退出后迟到成功、退出/同令牌新登录后迟到 401、旧 sessionStorage 令牌与缓存、退出后刷新、浏览器异常和日志泄露检查。

真实请求链之外的控制手段明确如下：403/503/网络错误由 Playwright 注入；初始校验前暂停网络观察 UI；竞态测试先收取真实服务器响应，再通过测试专用 fetch 包装忽略 abort 并延迟交付，以确定性检查迟到响应隔离。不存在生产中使用的测试后门。JSON 与图片并发 401、响应体迟到由 Node 单元测试验证。没有新增自动重试循环；原有页面正常轮询未删除。

截图读取同时核验：有效管理员 200 与 PNG 内容，缺失令牌 401，`Cache-Control: private, no-store`，浏览器 `<img>` 使用 `blob:`；令牌只进请求头，不进 URL。[真实截图 UI](after/protected-screenshot.png)、[退出后刷新](after/logout-refresh.png)。无效/join/Worker 令牌读管理员 API 与截图均拒绝；管理员/join 也不能冒充 Worker heartbeat。

浏览器本机缺少中文字形，截图中部分中文显示方框；中文 DOM 文本与可访问名称由自动断言核验，英文 fixture 名称、401 文本和页面结构仍可见。本报告不把这些截图作为字体/视觉质量验收。

脚本开发期间曾出现非产品失败：旧 TypeScript 编译 API 不可用（已改为 tsc CLI）；Ant Design 隐藏 radio、中文关闭按钮和页面切换未等待导致 locator 超时；历史云脚本引用旧状态文字和精确保存按钮名称。已修正测试工具并完成上述最终通过轮次；未为了让测试通过放宽生产鉴权。未重复全仓或 helper 重型构建，未运行完整根模块/云 SDK 后端 suite；云后端未改动，不能把 UI 模拟回归表述为新的真实云验证。

## 复跑

使用自己的可丢弃本地 PostgreSQL，创建 `auth_browser` 数据库。此脚本会向该库插入 fixture 已取消任务和已完成 HTTP/截图记录，不适用于生产库。示例准备（可用现有 PG 工具调整路径）：

```sh
mkdir -p .cache/platform-auth
initdb -D .cache/platform-auth/pg -A trust -U fixture --no-locale
pg_ctl -D .cache/platform-auth/pg -l .cache/platform-auth/pg.txt \
  -o '-h 127.0.0.1 -p 25463 -k /tmp' -w start
createdb -h 127.0.0.1 -p 25463 -U fixture auth_browser
export CONTROL_TEST_DATABASE_URL='postgres://fixture@127.0.0.1:25463/auth_browser?sslmode=disable'
export GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB
flock /tmp/shen-scan-heavy-build.lock go build -o .cache/platform-auth/server ./cmd/server
npm ci --prefix web
flock /tmp/shen-scan-heavy-build.lock npm run build --prefix web
npm install --prefix .cache/ui-check --no-save --package-lock=false --no-audit --no-fund playwright-core@1.56.1
npm test --prefix web
flock /tmp/shen-scan-heavy-build.lock go test ./internal/control \
  -run 'Test(PlatformAuthBoundaries|PostgresScreenshotArtifactServing)$' -count=1 -v
flock /tmp/shen-scan-heavy-build.lock node docs/validation/platform-auth/browser-check.mjs
flock /tmp/shen-scan-heavy-build.lock node docs/validation/platform-auth/aliyun-check.mjs
pg_ctl -D .cache/platform-auth/pg -m fast -w stop
```

必要时设置 `AUTH_TEST_PSQL` 和 `AUTH_TEST_CHROME` 指向已安装可执行文件。旧版对照另外需要从上述基线构建 UI 并放置 `.cache/platform-auth/baseline-dist`，再运行 `--baseline`。当前工作区留有此基线产物以供审核，但不把构建产物提交入 Git。本次结束已停止自己的 Go 服务、Chrome 和 PostgreSQL，未清理其他 worker 数据。

## 生产只读旁证

来自已授权诊断 worker `dispatch:ctx_ecf56e3b0890` 的消息 `msg_9eb98054b4ed`，时间为 2026-12-03 14:35:35 UTC；本任务未自行访问生产或读取生产凭据：

| 路径 | 缺失/无效凭据 | 有效管理员 |
| --- | --- | --- |
| `/api/worker-pool` | 401 / 401 | 200 |
| `/api/runs?summary=true` | 401 / 401 | 200 |
| `/api/observations/nonexistent/screenshot` | 401 / 401 | 404 |

该 worker 使用严格 CA 校验，只远端比较当前管理员令牌与已有配置备份，报告“未变”；更早是否轮换未知。没有操作用户浏览器，因此线上是否出现本文 UI 状态问题仍未知；有限 journal 未见可解析 401/403 不能视为完整访问日志。以上旁证说明当时生产后端拒绝/放行符合预期，不证明已修复或已上线。

## 兼容性与上线方式

前后端 API 不变；沿用已有 `/worker-pool` 响应和存储格式，无数据库迁移、令牌格式变更或 TTL 调整。有效旧令牌刷新后会重新确认；失效令牌返回登录。403、云 422、5xx 和网络错误不当作管理员身份失效；初始验证异常保持登录 gate、保留已保存凭据并提供显式重试。

退出中止的是浏览器等待与数据回填，不能承诺撤回已经在服务器提交的写操作。此次没有实现全局撤销共享令牌或跨标签页登出，也没有引入此类新能力。

独立审核通过且收到发布任务后，正常构建并发布 `web/dist` 即可应用此修复；静态资源先于 index 发布或原子切换目录，保留旧哈希资源以兼容打开中的页面。单独此认证改动不要求重启 Go、重启 Agent、轮换凭据或改动云节点；用户刷新页面才能加载新前端。回滚恢复旧静态产物即可，原数据与凭据不受影响。若与并行 service 修复一并发布，其后端发布与复验由协调者另行处理。

当前交付是待独立审核的本地固定提交，不是上线完成；剩余工作是独立审核、处理反馈，以及协调者随后授权的 GitHub 发布/检查与最终合并。
