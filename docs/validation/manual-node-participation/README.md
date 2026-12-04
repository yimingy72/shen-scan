# 手动节点独立参与扫描

基线：`bfc23c5688d3e61ff04a927b8d9010c13e9cbf5b` / tree `2745c0503a1f094abd95326dba5c326a86dba3b2`。
真实 turn_context：Codex `gpt-6.1-sol`，effort `max`。

原入口仅在 ready/busy 或 maintenance=true 时显示，因此池停止后的手动 draining 节点不能暂停参与。Workers → 节点列表现在显示“允许参与 / 已暂停扫描”和“暂停扫描 / 参与扫描”，池停止时仍可保存偏好；提示在途任务正常结束、服务持续运行以及允许参与不代表立即接单。

Worker 没有 provider 字段；沿用 Node 合并模型，以 `worker.instance_id` 关联成功加载的当前池云实例列表，不依据 hostname 或 manual 名字判断。仅无云关联、没有 termination_at，且 drain_reason 为空或 `worker pool disabled` 的 draining 节点扩展入口。云 draining/interruption/unknown/released 节点不显示恢复按钮；云 ready/busy 维护行为保留。云库存未加载或读取失败时不扩展入口。

只复用 `POST /workers/{id}/maintenance`、`enabled=!maintenance` 和 `expected_session_id`。不改数据库、Agent、claim、云规划或默认偏好。维护解除仅移除维护门禁，领取任务仍受池启停、节点状态及现有准入条件约束；不会复活处于终止流程的节点。

## 必要验证（2026-12-04，均通过）

- 一次 TypeScript 检查 + Vite 生产构建 + 预压缩，退出 0；仅有既有大 chunk 提示。
- 一次真实生产页面浏览器脚本，5 组检查通过：手动 draining + 停止池；双向 POST/session 与刷新保留；在途提示；节点归属及云 drain/released/终止/缺 session 边界与正常云维护；session 冲突重载及库存失败关闭扩展入口。
- 请求记录只有维护 POST，没有池 PATCH、云实例或任务变更；fixture 目标数量始终为 10，初次打开页面没有任何写入。
- 只核读 `internal/control/maintenance.go` 及既有 `TestWorkerMaintenanceAndConfirmedStopCompatibility`、`TestUnknownQuotaSurvivesRunDeletion`、`TestWorkerMaintenanceSerializesWithConcurrentClaim`：保存 maintenance、session CAS、串行 claim、在途 renew=continue、未知执行计数、池/容量不变均已有覆盖；本轮未重跑 Go/PG/race 或其他套件。

使用 Node 22.23.5、现有 Playwright/沙箱 Chrome。构建与浏览器均通过 `flock -n /tmp/shen-scan-heavy-build.lock`；只读复用 lockfile 完全相同的闲置依赖，Vite 使用 `--configLoader native` 避免向共享 node_modules 写临时配置。测试仅访问自有 loopback 服务，不连接生产。自有浏览器/fixture 已关闭，dist 和依赖链接已移除。

本地证据：`.cache/manual-node-participation/commands.jsonl`、`frontend-build.log`、`browser-v1/results.json`、`browser-v1/requests.json` 和两张页面截图。截图环境缺少中文字形，中文内容由真实 DOM 精确断言验证。原有历史证据未改写或复制。

复用已有依赖的复跑命令（需已有 `web/dist`；不要为了审核重复运行其他套件）：

```sh
WORKERS_TEST_PLAYWRIGHT=/path/to/existing/ui-check/package.json \
  flock -n /tmp/shen-scan-heavy-build.lock node \
  docs/validation/manual-node-participation/browser-check.mjs \
  --dist web/dist --out .cache/manual-node-participation/fresh-output
```

这里只验证前端请求、展示和刷新，维护的实际任务/容量语义依据上述现有后端实现与测试核读；未做生产操作。待协调者独立审核后发布。
