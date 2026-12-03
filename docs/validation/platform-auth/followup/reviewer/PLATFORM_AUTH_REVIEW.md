# 平台登录认证固定提交独立审查

审查日期：2026-12-03 UTC。工作项 48；task `task_c6a9726e9b35` / dispatch `ctx_4568b8585f47`。审查者在独立工作区完成源码审查、独立构建、真实本地 PostgreSQL/Go/Chrome 验证，没有修改待审产品实现。

## 发布结论：需修复后再合并

发现 **1 项 P2 阻塞项**：当前会话收到真实 401 后，认证信息和任务缓存会清空、Workspace 会卸载，但由 `AntApp` 承载的删除确认框仍留在登录页上，显示私有任务名并覆盖登录表单。必须让认证会话结束时一并销毁这些确认框，再对新固定提交复验。

没有发现后端管理员权限绕过、令牌进入新增生产 URL/日志、静态令牌兼容性破坏或服务器认证机制被擅自替换。认证 gate、客户端取消、同令牌新旧会话隔离、非 401 错误保留会话、截图与导出 401 主路径均通过本次验证。上述通过不抵消确认框清理缺口。

## 固定身份与完整范围

| 对象 | Commit | Tree |
| --- | --- | --- |
| 待审 HEAD | `c01fe2f4e3ca31862ea627c3621bb3cd9c3aacfb` | `88889215cc7e93893c04793a054e30be6c2760f5` |
| 代码、测试与证据父提交 | `5bfb5399b64de0a70ea1c5c6b11c4e1a541ef69d` | `f9895166c27cc54d0c9e2ce966977cbe109dfa8e` |
| 基线 | `49d1d8779c144e63f0ad2f6a33d855f2a4268654` | `ef97aa3303b7870b8c63966764c0be47ddac66e7` |

精确验证 `HEAD^ = 5bfb5399…`、`5bfb5399…^ = 49d1d877…`；HEAD 相对父提交只添加 `docs/validation/platform-auth/REPORT.md`。开始时工作树干净，结束时 tracked/index 均无变化，仅新增本目录审查产物；HEAD 未移动。未以分支名推定任何代码身份，未合入并行 service 分支。

基线到 HEAD 共 **27 个文件、986 行新增、36 行删除**。完整文本 diff（含二进制文件变更清单）见 [full-diff.patch](full-diff.patch)，逐文件 SHA-256、PNG 尺寸和构建产物摘要见 [manifest.json](manifest.json)，断言脚本与记录见 [verify-scope.py](verify-scope.py)、[final-scope.log](final-scope.log)。审查覆盖：

| 文件范围 | 审查内容 |
| --- | --- |
| `web/src/App.tsx`、`api.ts`、`ui.tsx` | 全量修改及登录、恢复、登出、会话 callback、fetch/body 取消、loadCache 调用上下文。 |
| `web/package.json`、`web/tests/api.test.mjs` | 唯一 script 增加及全部 9 项客户端测试；依赖、锁文件没有变化。 |
| `internal/control/platform_auth_test.go` | 全部新测试；追读 `server.go` 路由、admin/join/worker、`authenticateWorker`、截图 handler 及 PG test helper。生产 Go diff 为空。 |
| `docs/validation/platform-auth/REPORT.md`、`browser-check.mjs`、`aliyun-check.mjs` | 完整报告、脚本、fixture 安全范围、真实调用与注入边界；追读复用的 `docs/validation/aliyun-login/ui-check.mjs`。 |
| 同目录 `before/results.json`、`after/results.json`、`aliyun-ui.json` | 全部声称的结果，对照脚本断言和独立运行结果。 |
| 同目录 `before/server.txt`、`after/server.txt`、`api-tests.txt`、`control-tests.txt`、`web-build.txt`、`artifact-sha256.txt` | 全部历史日志、构建与摘要。 |
| 同目录 9 张 PNG | before 的 `401-still-admin`、`refresh-before-validation`、`valid-login`、`wrong-api-false-login`；after 的 `401-login-required`、`logout-refresh`、`protected-screenshot`、`refresh-before-validation`、`valid-login`；全部纳入文件摘要，关键 gate 对照及独立反例进行图像核对。 |

还追读了 `main.tsx` StrictMode、`HTTPScreenshot.tsx` 对象 URL/卸载、`TaskTools.tsx` 导出和确认框、Workers/Library 的确认框调用，以及所有 sessionStorage/localStorage/fetch/缓存入口。Ant Design 的本机已安装 `app/App.js` 与 `modal/useModal/index.js` 证实确认框由父级 context holder 持有。

## P2 阻塞：401 后私有确认框跨越认证边界

**位置：** `web/src/App.tsx:229–234` 的 `disconnect` 仅清理客户端、缓存和 React 认证状态；`web/src/App.tsx:254` 的 `<AntApp>` 在 `api ? Workspace : Login` 外保持挂载。`web/src/TaskTools.tsx:32–46` 创建的 `modal.confirm` 由该父级持有，包含 `run.name` 和旧会话回调，Workspace 卸载不会销毁它。

**最小触发：**

1. 用本地有效静态令牌登录，已有一条 cancelled fixture 任务 `AUTH FIXTURE PRIVATE RESULT`。
2. 打开该任务的“删除任务”确认框，**不确认删除**。
3. 只重启 reviewer 自己的 Go 服务，将测试管理员令牌换成另一个 fixture 值。
4. 让工作台原有后台轮询发出 GET `/api/runs?summary=true`；本反例用 Playwright 时钟推进 61 秒触发原定时器，HTTP 请求仍访问真实 Go/PG。
5. 服务返回真实 401。登录页可见、导航数量为 0，三个 sessionStorage key 均为 null；但是私有任务名仍在可见确认框内，确认框还覆盖登录表单。再推进一秒也未消失。

**独立证据：** [最小脚本](repro-confirmation.mjs)、[命令/退出码 1](confirmation-repro.log)、[结果 JSON](confirmation-repro/results.json)、[页面文本](confirmation-repro/dom.txt)、[截图](confirmation-repro/401-private-confirmation.png)、[真实服务日志](confirmation-repro/server.log)。最小反例的 API 网络序列只有 `GET /worker-pool → 200`、`GET /runs → 200`、`GET /runs → 401`，没有写操作。综合额外探针也独立发现相同问题：[independent/results.json](independent/results.json)。

**影响与严重度：** 私有任务信息在本标签页认证失效后仍显示；用户需要手工取消旧确认框才能使用登录页。这是中等严重度的 UI 会话清理缺口，不是后端越权或全局令牌撤销漏洞。旧 ApiClient 已 dispose，源码会阻止它继续发送请求；本测试没有点击删除，不将它表述为能未授权删除任务。父级 holder 的生命周期是既有设计，本次新增的自动 401 登出路径仍未处理它，因此未满足本轮“401 清理私有工作台状态”的验收边界。

**修复方向：** 让认证会话拥有这些 context holder 的生命周期，或明确销毁该会话创建的 modal/notification/message；失去会话时应连同旧确认框和闭包一起释放。不要仅隐藏确认框或只清理 loadCache。补充“打开含私有名称的确认框 → 后台 401 → 没有旧弹层/文本 → 同令牌重新登录没有旧弹层”的浏览器回归。TaskTools、Library 等使用相同 holder 的入口应一起覆盖。审查者未修改实现。

## 独立验证与命令记录

工具固定为 Go **1.26.0**、Node **22.23.5**、npm **10.9.9**、PostgreSQL **16.2**、Chrome **158.0.8127.107**、playwright-core **1.56.1**。系统默认 Node 实为 12，故没有使用默认 PATH。环境固定在 [run.py](run.py)：`GOTOOLCHAIN=local GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB`。重型编译、PG Go 测试和所有浏览器运行均使用 `/tmp/shen-scan-heavy-build.lock`。

PG 为 reviewer 自建 `.cache/platform-auth/review-pg`，仅监听 `127.0.0.1:25483`，数据库 `auth_browser`、用户 `reviewer`。HTTP 使用本机 `18183/18184/18186`；开发 StrictMode 的 Vite 使用 `18185` 并代理到 reviewer Go 服务。未使用作者的运行中服务、数据库或浏览器，未访问生产或阿里云账号。基线 UI 来自 **固定基线的 `git archive … web`**，在本工作区 `.cache/review-baseline/web` 独立编译，复用本工作区已安装 npm 依赖。

所有命令、UTC 开始/结束时间和真实退出码见 [commands.jsonl](commands.jsonl)。以下命令均由 `python3 review-evidence/run.py <记录名> <命令>` 包装执行：

| 命令 / 记录 | 退出码 | 独立结果 |
| --- | --- | --- |
| `npm ci --prefix web --no-audit --no-fund` | 0 | 锁文件安装成功。 |
| `flock … go build -o .cache/platform-auth/server ./cmd/server` | 0 | 独立编译真实服务；[server-build.log](server-build.log)。 |
| `flock … npm run build --prefix web` | 0 | TS noEmit、Vite 生产构建和压缩通过；[web-build.log](web-build.log)。 |
| `flock … npm run build --prefix .cache/review-baseline/web` | 0 | 固定旧版独立构建；[baseline-build.log](baseline-build.log)。 |
| `npm test --prefix web` | 0 | 9/9，无 skip；[api-tests.log](api-tests.log)。 |
| `flock … go test ./internal/control -run 'Test(PlatformAuthBoundaries\|PostgresScreenshotArtifactServing)$' -count=1 -v` | 0 | 2/2，无 skip，真实 PG；[pg-auth-screenshot.log](pg-auth-screenshot.log)。 |
| `flock … node review-evidence/browser-replay.mjs --baseline` | 0 | 11 条观测，三个旧缺陷均复现；[before 结果](replay/before/results.json)。这是复现成功，不是旧版符合预期。 |
| `flock … node review-evidence/browser-replay.mjs` | 0 | 20/20；[after 结果](replay/after/results.json)。 |
| `flock … node docs/validation/platform-auth/aliyun-check.mjs` | 0 | 13 项 UI 回归，8 次 verify、3 次 save，取消/导航隔离通过；[aliyun-ui.log](aliyun-ui.log)。 |
| `flock … node review-evidence/independent-browser.mjs`（最终轮） | **1** | 14 项中 13 项通过，1 项确认框清理失败；[independent-browser.log](independent-browser.log)。 |
| `flock … node review-evidence/repro-confirmation.mjs` | **1** | 单独最小反例再次失败，见上节。 |
| `python3 review-evidence/verify-scope.py` | 0 | 精确图/tree、27 文件、tracked 零改动与 diff whitespace 断言通过。 |
| `pg_ctl -D .cache/platform-auth/review-pg -m fast -w stop`、`python3 review-evidence/check-cleanup.py` | 0 / 0 | PG 停止、全部自有端口关闭、服务退出；[cleanup.log](cleanup.log)。 |

浏览器 replay 只将作者脚本的输出目录、HTTP 端口和基线 dist 路径换成 reviewer 自有值，修改可由 [prepare.py](prepare.py) 重现；作者的 tracked 证据文件没有被覆盖。另写的 [independent-browser.mjs](independent-browser.mjs) 不以作者 `passed` 字段作为断言依据。

独立产物的 baseline/current `index.html` SHA-256 分别为 `b84195ec…` / `44c7b5b7…`，与作者摘要一致。独立 server 摘要 `da20d503…`，完整值和 [构建信息](server-build-metadata.log) 已保留；不声称不同工作区编译的服务二进制字节相同，服务端生产源码无 diff 已单独核对。

### 验证覆盖和依据

- **认证 gate：** 初次无令牌、无效提交、有效静态令牌、保存连接刷新均复跑。独立暂停验证期间只观察到 `/api/worker-pool`，没有 runs/截图等工作台请求，没有导航、缓存任务名；旧持久化任务缓存已删除。真实错误 API base 的 SPA HTML 200、注入无效 JSON 和字段类型错误均不能进入工作台。
- **错误恢复：** 初始验证的 403、422、500、网络错误，及 replay 的 503，保持 gate、保留已保存凭据，单次失败不自动循环重试，显式 retry 能恢复。已登录 403/422/5xx/网络错误不触发失效；Aliyun 的 422 和保存失败/取消/重新验证也通过既有 UI 回归。
- **旧会话隔离：** 客户端测试同时发 JSON/image 401，仅一次 invalidation，其余请求取消；dispose 后不再发凭据。真实浏览器延迟收取旧 401，然后退出、使用同一 token 登录，旧 401 不影响新会话。独立额外实验分别延迟真实旧成功的 fetch 返回和 `text()` 完成，在同令牌新登录前更新 fixture 任务名，释放旧响应后新 DOM/新 sessionStorage 缓存均未变化。
- **取消/卸载：** API 在 fetch 前后及响应体完成后检查组合 signal；`useLoad` 在写缓存前检查调用方取消、sequence 和客户端 lifetime，Map 以客户端实例区分。Workspace 中的数据视图随卸载消失；截图对象 URL 在卸载时 revoke 已实际核验。开发 Vite 真实 StrictMode 产生两个验证 signal `[aborted=true, aborted=false]`，后者可成功登录，随后退出/同令牌重新登录正常；不能把生产 build 中包裹 StrictMode 当作已验证开发 effect 重放。
- **下载和截图：** 独立使用真实服务器令牌切换触发 screenshot-only、export-only 401；前者清空认证、缓存，卸载普通截图 Modal 并 revoke 缩略图 blob URL，后者关闭导出 Modal 并退回登录。它们与父级 `modal.confirm` 的失败是不同的生命周期。
- **后端权限：** PG 测试覆盖 missing/invalid/join/注册后 Worker token 对管理员 worker-pool/runs/截图及 thumbnail 的拒绝、有效 admin 放行、query token 不授权、admin/Worker 不能注册、admin/join 不能 heartbeat、合法 Worker heartbeat 与错误 session 拒绝。截图 PG 回归验证真实 PNG/thumbnail、`private, no-store` 和父执行版本过期后的 404。真实 Chrome 与 HTTP 复跑还验证有权限图片 200、无权限 401、Blob URL 显示，没有图片 token URL。
- **缓存/秘密/API：** 持久化私有缓存只有 runs-cache，另有连接和 last-run key；全部已验证清理。模块 loadCache 清空，api identity WeakMap 仅存编号；没有新增其他私有存储或独立 fetch 绕过点。唯一未完整清理的是上述父级确认框。新增 URL 中的 token 只出现在明确的本地“query token 应被拒绝”负测试里，不是生产客户端路径；新增脚本用的是 fixture 凭据，服务/浏览器日志无这些凭据，未发现生产秘密。

### 非阻塞项与测试工具修正

1. 作者保存的 before JSON 有 10 条记录，当前提交的脚本独立运行产生 11 条（还记录浏览器异常/console 检查）；三个旧缺陷与构建摘要一致。历史记录条数差异不改变本次独立复现结论，不将“旧版通过”与“旧缺陷复现通过”混用。
2. 仍有既有大 chunk 构建警告；本机中文字体缺失，截图部分文字为方框。DOM 与可访问名称断言正常，这两项不作为本次功能阻塞。
3. 独立工具第一轮因 Ant Design 图标参与“导出”按钮的可访问名称，精确 locator 超时；修改为正则后重跑。第二轮的确认框文字 locator 命中两处，`.catch(() => false)` 误判了可见性；截图复核发现矛盾后，改为唯一 dialog locator，最终轮及单独最小反例都返回 1。保留 [attempt1](independent-attempt1/results.json)、[attempt2](independent-attempt2/results.json) 和对应日志，不把第二轮 exit 0 当作通过依据。未为了改变结论修改产品代码。

## 边界、集成触点与收尾

- 本平台仍是单管理员 `SCAN_ADMIN_TOKEN` + Bearer；没有引入服务器 session、TTL、refresh token、全局撤销或跨标签页登出。有效静态令牌及 `scan-platform-connection` 原格式兼容，`request<T>(path, RequestInit)` 和 `blob(path, signal?)` 的调用形状保持兼容。原有调用方 signal/超时语义保留。
- 浏览器取消只终止等待、回填和后续请求，不能撤回已经在服务器提交的操作。本审查没有执行扫描、真实云写操作或生产验证，也未重跑无关全仓测试。业务错误、并发和迟到响应部分采用明确的网络/响应交付注入；浏览器真实主链使用 Go/PG，注入范围在脚本可查。Aliyun 回归是 mock UI 验证，不代表真实云账号重新验证。
- 生产浏览器历史故障、其他浏览器版本、服务器令牌轮换历史不在此次实测结论内；作者引用的生产只读旁证未由本 reviewer 接触生产再次核验。
- 并行 service worker `dispatch:ctx_d71924a8861f` 的最终集成触点是 `web/src/api.ts` 的 **PortResult 两个可选字段**。本次未读取/合入其未完成分支；后续应确认合并结果只增加预期类型字段、不覆盖 ApiClient 的 lifetime/verify/401/body fence，并对集成 HEAD 重跑客户端测试和 TS build。不能把本固定提交结论推广到未审的集成树。
- 本 reviewer 的 PG、Go 服务、Chrome、Vite 已全部停止；`25483/18183/18184/18185/18186` 端口关闭。结束前数据库只有 1 条 cancelled run、2 条 completed task，见 [final-db-state.log](final-db-state.log)，无运行中的扫描。未删除其他 worker 证据。
- 没有 push、PR、merge、生产访问或修改作者工作区。剩余工作：作者修复 P2 确认框生命周期，提供新固定提交及对应回归，然后协调者重新收取审核结论并负责最终 GitHub 合并。
