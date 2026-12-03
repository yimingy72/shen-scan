# 审核后修订：认证会话持有弹层生命周期

2026-12-03，task `task_96e05072b0fa` / dispatch `ctx_16a44292cc48`。作者已修复 P2 并完成本地验证，等待同一 reviewer 对新固定 HEAD 定向复审；本报告不是新的独立审核批准。无 push、PR、merge、部署或生产访问。

## 固定身份与范围

| 对象 | Commit | Tree |
| --- | --- | --- |
| 本轮开始时的受审 HEAD | `c01fe2f4e3ca31862ea627c3621bb3cd9c3aacfb` | `88889215cc7e93893c04793a054e30be6c2760f5` |
| 本轮代码、回归及证据提交 | `428f2b16503fbf50ff3b5a835d4d844b36f2d753` | `b539e9746e6e9edc48f0c270d793a27b7217bf3f` |

后续报告提交只更新本文件和父目录作者报告；最终交付 HEAD/tree 在 worker_done 中给出，避免报告引用自身 SHA 的循环。产品 diff 只有 `web/src/App.tsx` 的 3 行新增、1 行删除，其他变更都是本目录回归工具和证据。未改 ApiClient、取消/401/403/422/5xx 处理、缓存、Go 生产代码、Agent/join 鉴权或全局令牌语义；未合入并行 service 分支。

## 原始复现与最小修复

完整独立报告原件仍位于 `/var/lib/orca/orca/workspaces/shen-scan/platform-auth-review/review-evidence/PLATFORM_AUTH_REVIEW.md`，原工作区及其证据未修改。这里保存了 [原报告副本](reviewer/PLATFORM_AUTH_REVIEW.md)、两个原脚本、原最小反例的 JSON/DOM/截图/日志，以及原综合检查 13/14 的结果。所选副本与原文件逐字节一致，[SOURCE.json](reviewer/SOURCE.json) 记录对应原路径和 SHA-256；原报告内其他链接仍应在完整 reviewer 工作区查看。

在修改产品代码前，使用自己的 PostgreSQL（25463）和 Go 服务（18166）运行审核者原最小反例，只替换本地端口和输出路径。得到真实请求 `worker-pool 200 → runs 200 → runs 401`，无写操作；三个 sessionStorage key 均清空、导航为 0，但含私有任务名的确认框仍可见，退出码 **1**。见 [本轮旧失败 JSON](before/confirmation-repro/results.json)、[截图](before/confirmation-repro/401-private-confirmation.png)、[日志](before/repro-confirmation.txt)。

原因是 `<AntApp>{api ? <Workspace/> : <Login/>}</AntApp>` 使父级 context holder 始终挂载。TaskTools、Library、Workers、RunActions 通过同一 `AntApp.useApp()` 获得 modal/message/notification API，子工作台卸载不释放父级确认框。

修复把 `AntApp` 移入已认证分支：

```tsx
return api ? <AntApp><Workspace api={api} logout={() => disconnect()} /></AntApp>
  : <Login ... />
```

认证失效或显式退出现在卸载整个 holder 子树及其 portal、引用和回调所属组件。新登录创建新的 holder 实例，与令牌字符串是否重复无关。没有用 CSS 隐藏弹层，也没有逐个入口追加特判或更改第三方库。旧 ApiClient 的 dispose 防线仍阻止被外部保留的旧确认回调发出请求。

## 验证结果与原脚本限制

Go 生产代码未变，复用上轮已构建的真实服务二进制；未重跑无关 Go 全套。环境仍为 Go 1.26.0、Node 22.23.5、PostgreSQL 16.2、Chrome 158.0.8127.107、playwright-core 1.56.1。前端构建和浏览器检查全部串行获取 `/tmp/shen-scan-heavy-build.lock`。

| 实际命令（省略已配置的 PATH / 本地测试 DSN） | 退出码 | 结果 |
| --- | --- | --- |
| 修改前 `node .cache/platform-auth-followup/repro-confirmation.mjs` | **1** | 原私有确认框残留反例复现成功。 |
| `npm run build --prefix web` | 0 | TypeScript、Vite 生产构建、压缩通过；仅既有 chunk 警告。[日志](after/web-build.txt)。 |
| `npm test --prefix web` | 0 | 9/9 客户端测试。[日志](after/api-tests.txt)。 |
| 修改后 `node .cache/platform-auth-followup/repro-confirmation.mjs` | **1** | 已记录 `dialogVisible:false`，然后原脚本读取已不存在的 dialog 文本超时；详细解释如下。 |
| `node .cache/platform-auth-followup/independent-browser.mjs` | 0 | 审核者综合脚本原断言复跑 **14/14**，原失败项现在 `privateTextVisible:false, dialogText:[]`。[结果](after/independent/results.json)、[日志](after/independent-browser.txt)。 |
| `node docs/validation/platform-auth/followup/session-holders.mjs` | 0 | 6 项记录通过，包括 TaskTools/Library × 401/显式退出四种情况、真实 StrictMode 和四次同令牌重新登录。[结果](after/holders/results.json)、[日志](after/session-holders.txt)。 |
| `node .cache/platform-auth-followup/browser-replay.mjs` | 0 | 原作者认证浏览器回归 20/20，新目录保存，不覆盖首次证据。[结果](after/replay/after/results.json)。 |
| `node docs/validation/platform-auth/aliyun-check.mjs` | 0 | 原云凭据 UI 回归 13 项通过，8 verify/3 save，取消/迟到回调不回归。[日志](after/aliyun-ui.txt)。 |
| `git diff --cached --check` | 0 | 修复与证据提交前通过。 |

**不把原最小脚本的修改后退出码冒充通过。** 其第 54 行先记录 `dialogVisible=false`，随后无条件调用 `getByRole('dialog').innerText()`，正确卸载弹层后会等待不存在的元素 30 秒。该脚本只有“不应存在弹层”的断言，却在断言前要求弹层存在以读取文本。按要求保留原断言和注入语义后，修改后原样复跑仍退出 1；[原样结果](after/confirmation-repro/results.json) 和 [原样日志](after/repro-confirmation.txt) 已保留。与修改前明确的 `true !== false` 失败原因不同。没有为了得到 exit 0 修改此原脚本；原综合脚本与新增回归用允许不存在节点的观测和明确 count=0 断言完成验证。

所有旧脚本的复跑调整由 [prepare-replays.py](prepare-replays.py) 生成，只涉及端口、输出位置及 Vite import 路径；完整替换列表和源/目标摘要见 [before](before/replay-adjustments.json)、[after](after/replay-adjustments.json)。断言、令牌轮换、后台轮询时钟注入均保留。前后 UI 和复用 server 摘要见 [artifact-sha256.txt](artifact-sha256.txt)。

## 持久回归的具体覆盖

`session-holders.mjs` 使用本轮实际源代码、真实 Vite 开发模式的 `<StrictMode>`、真实 Go/PG 和本地 fixture；验证首次 effect 重放的两个 signal 为 `[true,false]`。测试专用 Vite transform 只暴露 Workspace 已获得的 `AntApp.useApp()` context，便于保留旧 holder 和实际 onOk 闭包做负测试；不修改 holder 生命周期、认证、API 路由或产品构建产物。

四种情况均先打开真实 TaskTools 或 Library 确认框，再通过同一个 holder 创建不会自动过期的私有 message/notification：

1. TaskTools 通过快进既有 60 秒后台轮询取得真实 401；Library 无空闲 runs 轮询，因此在确认框下面触发既有刷新按钮 handler，发出真实管理 GET/401。
2. 显式退出情况在确认框下面触发真实 `.user-button` handler；这是测试发起的 DOM click，不是绕过认证调用假的 disconnect。
3. 检查登录表单可见，导航、sessionStorage 均清空，`.ant-app` 和所有 dialog（包括隐藏节点）、confirm、message、notification 节点数量为 0，页面没有私有任务名/规则名。
4. 使用相同 fixture token 重新登录，确认新 holder 与旧 holder 是不同对象、无旧弹层；直接调用测试保留的旧 onOk，得到 `AbortError`。旧 message、notification、confirm API 也不能重新挂载内容。
5. 所有 API 非 GET 请求都会被测试拦截并记为失败，实际记录为 **0**。没有点击有效会话的确认删除，没有删除真实数据，也没有用服务端拒绝结果掩盖旧回调已经发送写请求的问题。

旧 holder API 的刻意负调用在 Ant Design 开发模式产生两条 notice warning，日志已保留；测试断言没有浏览器未捕获异常、没有私有内容复现、没有写请求。这些 warning 来自刻意调用已经卸载的 API，不把它们描述为正常 UI 调用。

截图：[TaskTools 401](after/holders/TaskTools-401-logged-out.png)、[TaskTools 退出](after/holders/TaskTools-logout-logged-out.png)、[Library 401](after/holders/Library-401-logged-out.png)、[Library 退出](after/holders/Library-logout-logged-out.png)、[原综合脚本修复后](after/independent/401-with-open-confirmation.png)。本机仍缺少中文字形；中文内容通过 DOM 断言核验，截图用于确认页面及弹层结构。

## 逐文件变化与复跑方式

- `web/src/App.tsx`：唯一产品变化，认证分支拥有 `AntApp` 生命周期。
- `followup/session-holders.mjs`：新的持久 holder/旧闭包/StrictMode 浏览器回归。
- `followup/prepare-replays.py`：生成仅改本地路径和端口的三个复跑脚本。
- `followup/reviewer/*`：上述审核报告、反例和失败证据的原样副本；`SOURCE.json` 为逐文件出处和摘要。
- `followup/before/*`：本工作区修改前的原反例、失败日志和截图。
- `followup/after/*`：每个命令的 `.exit`、日志、JSON、截图、数据库终态及端口清理结果。
- `followup/artifact-sha256.txt`、本报告、父目录 `REPORT.md`：固定产物、证据说明和最新状态入口。

先按父报告准备自己的隔离 PG、已构建 `.cache/platform-auth/server`、`web/node_modules` 和 `.cache/ui-check`。复用本作者工作区数据库时，先启动其 `.cache/platform-auth/pg`（25463）；不要使用 reviewer 的数据库或端口。首次在全新库中运行时先执行生成的 `browser-replay.mjs`，它会插入原反例依赖的本地已取消任务/已完成截图 fixture；holder 检查另插入一条本地禁用的端口规则。

```sh
export CONTROL_TEST_DATABASE_URL='postgres://fixture@127.0.0.1:25463/auth_browser?sslmode=disable'
export AUTH_TEST_PSQL=/path/to/psql
python3 docs/validation/platform-auth/followup/prepare-replays.py after
flock /tmp/shen-scan-heavy-build.lock npm run build --prefix web
npm test --prefix web
flock /tmp/shen-scan-heavy-build.lock node .cache/platform-auth-followup/browser-replay.mjs
flock /tmp/shen-scan-heavy-build.lock node .cache/platform-auth-followup/repro-confirmation.mjs
# 上一命令的原始观测缺陷预计仍返回 1，须读取 dialogVisible 与 error。
flock /tmp/shen-scan-heavy-build.lock node .cache/platform-auth-followup/independent-browser.mjs
flock /tmp/shen-scan-heavy-build.lock node docs/validation/platform-auth/followup/session-holders.mjs
flock /tmp/shen-scan-heavy-build.lock node docs/validation/platform-auth/aliyun-check.mjs
```

本次仅启动自己的服务和数据库，已全部停止。HTTP/Vite 的 18163/18166/18167/18168/18169/18170 和 PG 25463 均关闭，见 [端口检查](after/ports-closed.json)；本地数据仍为一条 cancelled run、两条 completed task，见 [终态](after/local-db-state.txt)。未修改其他 worker 的数据或文件。

发布方式仍为审核后正常构建并发布前端静态产物，本改动不要求 Go/Agent 重启、数据库迁移或令牌轮换。当前只交本地固定提交；剩余为同一 reviewer 定向复审以及协调者后续 GitHub 发布与合并。
