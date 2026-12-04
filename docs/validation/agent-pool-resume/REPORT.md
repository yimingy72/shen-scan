# Agent 池暂停后同进程恢复

基线 `bfc23c5688d3e61ff04a927b8d9010c13e9cbf5b` / tree `2745c0503a1f094abd95326dba5c326a86dba3b2`；独立分支 `yimingy72/agent-pool-resume-fix`。实际会话 [turn_context](evidence/identity.json) 为 **Codex / gpt-6.1-sol / max**，无 helper worker。

## 最小修复

唯一产品文件是 `internal/agent/agent.go`（27 行增加、6 行删除）：原子布尔值改为正常 / 池暂停 / 永久 drain 三态。仅精确 `drain + reason="worker pool disabled" + 无 stop_deadline` 可进入池暂停；明确 `continue + 无 deadline` 只以 CAS 解除池暂停，并非阻塞发送现有 `taskFinished` 唤醒 Run。重复 continue 不生成通知，已有完成通知也足够唤醒。

metadata、forced/未知原因、带 deadline、stop 均进入永久 drain；池暂停及 continue 的 CAS 无法覆盖并发永久 drain。Run、snapshot、普通/browser admission 共用该原子状态；deadline 与任务取消行为保留。Control、maintenance、云删除、quota/预算、安全校验及 claim 失败退避均未修改；前端候选文件未改动。

恢复后下一次正常心跳把 ready/running 写回 Control，原来仍是 draining 的数据库状态不会被绕过；测试将注册响应的心跳周期缩为 1 秒，产品周期未改。部署此修复仍需按正常发布替换旧二进制；测试证明的是新进程之后的停/启可自行恢复，不把手工重启当恢复功能。

## 必要验证

复用根 Go **1.25.3** 缓存及现有 PG 16.2，无新依赖、helper 重编、Control 产品构建、完整 HTTP 矩阵或历史性能套件。共同环境：`GOTOOLCHAIN=local GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB GOPROXY=off GOSUMDB=off`。

| 检查 | 退出码 / 实际命令墙钟 | 结果 |
| --- | --- | --- |
| 旧基线 overlay：`go test -overlay=<临时 overlay> ./internal/agent -run '^TestAgentPoolPause(Resume\|ControlResume)$' -count=1 -v -timeout=30s` | **1 / 16.730s** | 最小断言无法恢复；真实 PG 链开启池后连续 fresh 心跳仍 draining，等待 ready 超时（预期失败） |
| 候选：`go test ./internal/agent -run '^TestAgentPoolPause' -count=1 -v -timeout=30s` | **0 / 7.788s** | 测试 3.391s；所有定向用例通过、无 skip |
| 同范围 `go test -race ...` | **0 / 17.636s** | 测试 4.603s；含 Run/真实 Control/PG 及 32 轮暂停/continue/永久 drain 并发，无 race |
| `go build -o <自有临时目录>/agent ./cmd/agent` | **0 / 2.421s** | 仅根 Agent 构建，产物已删除 |

旧反例保留为持久测试：`TestAgentPoolPauseResume` 不依赖 PG；`TestAgentPoolPauseControlResume` 使用一次真实 Agent.Run、生产注册/心跳/领取 handler 及独立 PG schema。池 disabled → Agent draining → 池 enabled → continue → 同 worker/session ready；maintenance 仍阻止 claim，移除 maintenance 后 Run 发出真实 claim，Control 持久化 `pause-task/attempt=1/leased/active_quotas=1`。安全夹具仅含 loopback，领取响应在断言时 gated，随后取消退出；没有执行公网任务或目标请求。

窄反例覆盖 metadata 实际本地 HTTP 读取、forced/配额隔离原因、空/未知原因、近似暂停字符串、暂停附带 deadline、continue 附带 deadline、stop 取消任务和 Run；后续 pause/continue 均不复活，deadline 不丢失。另验证双 lane 暂停、重复 continue、满通知通道、活动任务 running、取消退出及暂停期间零 claim/零自造唤醒。

原始证据：[旧失败](evidence/old.txt)、[最终定向](evidence/final/focused.txt)、[race](evidence/final/race.txt)、[构建](evidence/final/build-agent.txt)、[首轮命令与时间](evidence/commands.jsonl)、[最终命令与时间](evidence/final/commands.jsonl)。首轮候选已恢复并领取，但配额断言误用不存在的 `held` 状态，失败原件保留在 [focused.txt](evidence/focused.txt)；按真实 schema 改为 `active` 后重跑候选。更早 runner 因 Orca 终端不继承 `CODEX_SESSION_ID` 在启动 PG/Go 前退出，记录在 [preflight.txt](evidence/preflight.txt)，身份采集已与可重放验证脚本分开。

两个 PG 分别只监听 `127.0.0.1:43563` / `127.0.0.1:40327`，均已停止，临时 data/socket/Go 输出均移除。非阻塞 `/tmp/shen-scan-heavy-build.lock` 仅验证期间持有，子 PG 不继承；[首轮清理](evidence/cleanup.json)、[最终清理](evidence/final/cleanup.json) 已确认释放。最后可用磁盘约 499MiB，无容量/锁冲突。未访问生产或任何实际节点，未 push/merge/deploy。

gofmt 与产品/测试/报告 diff-check 通过；原始 initdb 日志保留 EOF 空行，整份归档仅忽略该项 whitespace 检查后通过。[交回检查](evidence/handoff-check.json) 再次确认两个端口已关闭、临时目录不存在、锁可获取。

重放全部最小验证（需要上述现有本地 Go/PG 路径，使用新证据目录）：

```sh
POOL_RESUME_EVIDENCE=/tmp/pool-resume-review-evidence python3 docs/validation/agent-pool-resume/verify.py
```

## 建议 PR

**fix(agent): resume pool pauses without reviving permanent drains**

Pool disable previously latched Agent draining forever, even after Control returned continue. Track pool pauses separately from irreversible drains in one atomic state; continue only clears a deadline-free pool pause and wakes the existing claim loop. Metadata, forced/unknown drains, deadlines and stop remain irreversible; maintenance and quota checks remain under Control.

Validated against the old failing baseline and a real same-process Agent → Control → isolated PostgreSQL pause/enable/claim chain, plus focused permanent-drain/cancellation/race checks and the root Agent build. No production access or deployment; independent coordinator review and release remain.
