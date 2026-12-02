# 工作项 28：第二轮审核 R2-1 / R2-2 定向修复

基线为 `7c28d156ccb6a770d742b288fdac27105c8a9fef`，本报告随新的本地提交交付，最终完整 HEAD 见交付消息。两项原 reviewer 探针均先在未改实现上失败，再在修复后通过；没有使用 reviewer 的 `browser-observer.go` 实现 overlay。**Chrome 仍为默认，Obscura 显式启用，无自动 fallback；未 push、开 PR、合并或部署。**

前轮作者报告完整保存在 [REPORT-shen2-before-round2.md](REPORT-shen2-before-round2.md)，正文逐字节未改；`revision-2/`、旧 shen.1 报告及性能样本也未改。此次只修 Go helper 的页面异常记录与 Control 心跳存储，不重建或修改 Rust。

## R2-1：当前页面未捕获异常进入 partial

在 `cmd/web-probe-worker/browser.go` 现有 `page.Context(eventCtx).EachEvent` 中消费 `Runtime.exceptionThrown`，将异常文本和 description 送入既有 `block`，沿用原因/URL/条数上限及 partial 汇总。监听绑定当前 page session，随观测结束注销；未新增全局事件缓存，未改 Fetch gate、取消、等待条件或任务选择。

[原失败日志](round2-fixes/helper-before.txt) 的退出码为 **1**：Obscura `/inline` 与 `/classic` 分别 Requests=1/2、匹配=0，却仍把 JS/DOM 和截图标为 complete；Chrome 同例为 partial。原 `ExecutionErrorLifecycle` 和扩展 `SynchronousExceptionNotification` 探针均逐字节复制，仅通过自有 overlay 注入测试文件，未注入观察用实现。

[修复后日志](round2-fixes/helper-after.txt) 退出 **0**，上述两个原探针与新增持久 `TestBrowserScriptExceptionLifecycle` 共用最终 native 产物通过；Go 测试包耗时 **36.165s**，其中持久回归 **18.13s**。持久回归为两引擎各 6 案例，每个案例后立即在同一 PID 的新隔离上下文执行正常页，共 **24/24** 子案例：

| 页面 | 每引擎 HTTP = permit = Requests | JS/DOM 与截图 | 初始化结果 |
|---|---:|---|---|
| 内联经典脚本 throw | 1 | partial，包含 `renderer_script_exception` 与 fixture 异常文本 | `ModuleReady` 匹配 0 |
| 外链经典脚本 throw | 2 | partial，包含同上诊断 | 匹配 0 |
| root module throw | 2 | partial，Obscura 沿用 unhandled rejection 诊断 | 匹配 0 |
| module dependency throw | 3 | partial，Obscura 沿用 unhandled rejection 诊断 | 匹配 0 |
| 未处理 rejection | 1 | partial，有脚本异常或 rejection 原因 | 匹配 0 |
| 已捕获 rejection | 1 | complete，Blocked=0 | 匹配 1，PNG 绿色 DOM 像素通过 |
| 每个案例后的恢复页 | 1 | complete，Blocked=0，无残留错误 | 匹配 1，PNG 绿色 DOM 像素通过 |

失败断言同时检查两个 stage、缺失的初始化匹配和错误原因；成功断言复用 `checkModuleReady` 验证 JS matcher、PNG 解码与实际 DOM 像素，不以 PNG 能解码代替初始化完成。每次请求验证 `shen-scan/3` UA 和实际目标/permit/Requests 计数，持续核对 PID 与引擎版本，无隐式更换 Chrome。

为验证 EachEvent 新订阅没有损坏原取消边界，只重跑 [4 个 static/dynamic × 两引擎取消探针](round2-fixes/helper-regression.txt)：取消返回后再观察 400ms，HTTP=permit=Requests=3、跨源计数 0，renderer 回收；重建后的正常模块初始化与像素通过。队列取消也通过。该段 Go 包耗时 **14.686s**，未重跑完整模块 44 矩阵。

## R2-2：心跳完整替换能力组

`internal/control/agent.go` 的既有 UPDATE 在 `browser_status` 非空时，先从 spec 删除 `browser_ready`、`browser_version`、`browser_unavailable_reason`、`js_dom_runtime`、`screenshot_runtime` 五键，再 merge 经过同一校验和汇总的新状态。这样 `omitempty` 省略的旧原因/版本不会残留；没有状态或显式 null 时保持原 spec。其他 spec、会话、指标、领取及执行许可逻辑不变，没有新增 API 字段或 UI 修改。

[原 PostgreSQL 反例](round2-fixes/control-before.txt) 退出 **1**，复现 ready 后残留旧 unavailable reason，以及无版本 legacy 心跳仍保留旧 version。[修复后 PostgreSQL 日志](round2-fixes/control-after.txt) 退出 **0**，原 `TestReviewRuntimeRecoveryClearsPersistedDiagnostics` 与扩展的持久 `TestPostgresRuntimeCapabilityHeartbeat` 均通过，Go 包耗时 **0.612s**：

- unavailable → 两引擎 ready：汇总原因清空，新版本正确。
- 带版本状态 → 无版本 legacy：旧 version 和两个嵌套 runtime 消失，保守 ready=false，保留本次 legacy 故障原因。
- 缺少或显式 null 的 browser_status：整个 spec 的 JSONB 内容不变。
- `worker_label` 等无关 spec 在注册及所有读取中保留；原嵌套长度/非法引擎拒绝、旧载荷、单引擎失效等断言继续通过。

两个验证阶段各创建独立 PostgreSQL 16.2 cluster、私有 Unix socket、端口 25483、测试 schema，TCP listener 关闭。两个自有 cluster 都已停止，postmaster PID 文件消失且 server 日志记录关闭；未操作其他数据库或机器配置。实际启动/清理命令见 [control-check.sh](round2-fixes/control-check.sh)，本机路径固定，跨机器需调整 project/pgbin/PATH。

## 相关回归、来源和构建

| 验证 | 结果 |
|---|---|
| helper 7 组合能力矩阵、队列取消 | 与 4 个模块取消探针同段通过；矩阵是注入 preflight 的语义测试，不是 root 安装证明 |
| [Agent 5 项能力回归](round2-fixes/agent-regression.txt) | 退出 0，包耗时 0.015s；单引擎失效/恢复、共享 Chrome、旧 helper、注册/心跳一致、配置透传 |
| [helper 构建](round2-fixes/helper-build.exit) | 退出 0；墙钟 4.978s，输出 `/tmp/shen-obscura-r2-fixes/build/web-probe-worker` |
| [server 构建](round2-fixes/server-build.exit) | 退出 0；墙钟 11.663s，输出 `/tmp/shen-obscura-r2-fixes/build/server` |

每段分别取得并释放 `/tmp/shen-scan-heavy-build.lock`，Go 1.26.0、`GOMAXPROCS=2`、`GOMEMLIMIT=1500MiB`、`-p=1`。命令墙钟包含排队/构建，不是引擎性能测量。完整命令、环境、退出码在 [commands.json](round2-fixes/commands.json)；[run-check.py](round2-fixes/run-check.py) 为实际记录脚本，日志未删除失败阶段。

沿用最终 **Obscura 0.2.8-shen.2**；本轮开始和结束两次核对均相同：

- native binary SHA256：`bf95dbbc3e102415b7441074cdbb888499c2861e3bed7d003e2f1847701034c5`。
- patch SHA256：`46b9681c44f5efdd4385110625915e155b44b2fe307db199f35f11ae2e2e489c`。
- runtime.json SHA256：`91b9f57f7763edc6d65c8d54ecc0330ab6eaf662eee2638560ac72938d7af759`。
- Chrome 对照：158.0.8127.107；固定 upstream v0.2.8 / `2a79d28c6cca58949a96f54c859be32d075ee3e2`，许可证/依赖/来源沿用原记录。

[provenance-final.json](round2-fixes/provenance-final.json) 保存 native、patch、manifest、launcher、改动源码、两个新 Go 产物、原探针及历史报告的摘要和 PG 停止证据。所有本轮浏览器探针均使用 `bin/obscura/launch.py` 与上述 native SHA，未使用中间版本或无补丁上游包。

## 最小复跑命令

从仓库根目录执行；本地 fixture 显式 opt-in 不代表生产隔离验收：

```sh
export PATH=/tmp/shen-tools/go/bin:$PATH
export GOMAXPROCS=2 GOMEMLIMIT=1500MiB
export OBSCURA_TEST_LAUNCHER="$PWD/bin/obscura/launch.py"
obscura_overlay_dir=$(mktemp -d /tmp/obscura-r2-overlays.XXXXXX)
python3 - "$PWD" "$obscura_overlay_dir" <<'PY'
import json, sys
from pathlib import Path
root, out = map(Path, sys.argv[1:])
evidence = root / 'docs/validation/obscura/round2-fixes'
for name, entries in {
    'helper': {
        'cmd/web-probe-worker/review_round2_test.go': 'helper-review_test.go.txt',
        'cmd/web-probe-worker/review_exception_test.go': 'exception-review_test.go.txt',
    },
    'control': {'internal/control/review_runtime_test.go': 'control-review_test.go.txt'},
}.items():
    (out / (name + '.json')).write_text(json.dumps({'Replace': {
        str(root / target): str(evidence / source) for target, source in entries.items()
    }}))
PY
flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker test -p=1 \
  -overlay="$obscura_overlay_dir/helper.json" \
  -run '^(TestReviewExecutionErrorLifecycle|TestReviewSynchronousExceptionNotification|TestBrowserScriptExceptionLifecycle)$' -count=1 -v
flock /tmp/shen-scan-heavy-build.lock bash docs/validation/obscura/round2-fixes/control-check.sh \
  -overlay="$obscura_overlay_dir/control.json" \
  -run '^(TestReviewRuntimeRecoveryClearsPersistedDiagnostics|TestPostgresRuntimeCapabilityHeartbeat)$' -count=1 -v
flock /tmp/shen-scan-heavy-build.lock go -C cmd/web-probe-worker test -p=1 \
  -overlay="$obscura_overlay_dir/helper.json" \
  -run '^(TestReviewCancelledModuleNoLateRequests|TestScreenshotQueuedCancellation|TestRendererCapabilityMatrix)$' -count=1 -v
```

原失败是在干净 `7c28d156` 上执行记录中的两个 before 命令取得，未改 reviewer 文件；复现旧失败应使用该 HEAD 的独立工作区及相同 native 产物，不回退当前工作区。其余 Agent/build 精确命令见 commands.json。

## 本轮边界与后续整合

此次产品触点仅 `cmd/web-probe-worker/browser.go`、`internal/control/agent.go`，持久测试为新增 `browser_exceptions_test.go` 和扩展 `browser_runtime_test.go`。没有改 native patch、runtime 版本、部署配置、任务选择、许可、HTTP/Nuclei 或 Workers.tsx；整合时须保留 main 登录 `88a8e843` 的完整逻辑，逐处合并共享 helper/Control 文件，不能整文件覆盖。

本轮验证仅覆盖上述异常观测窗口、状态持久化及少量相关回归。晚于既有采样窗口的页面更新、任意 Web API/框架等仍不承诺完整；没有重跑全模块矩阵、性能、全 Rust nextest、全库、前端或图片鉴权。前轮 30 条 shen.2 样本和旧 123 条 shen.1 样本分别保留历史含义，**没有本轮新的性能数据或加速结论**。

真实专用 UID/firewall 的 IPv4/IPv6 socket、DNS/TLS、规则计数、生产 wrapper/root 安装重启仍未验证，是 Obscura 生产启用条件；当前无 root 不是本轮新增代码合并审批要求。已有验收脚本及明确 not_run 证据保留，未降低隔离，也未把本地 direct harness 当作内核验收。新固定 HEAD 待同一 reviewer 定向复审，跨分支整包验证属于后续整合工作。
