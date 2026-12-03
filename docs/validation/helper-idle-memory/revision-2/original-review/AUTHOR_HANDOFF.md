# 交协调者转作者：4582ed9 暂不放行

固定候选 `4582ed9c02609e9c9672912debdb72d1942ea474` / tree `5fecfa24ce31a38cf7ce043928277ee905ab38d1`。审核产品未修改；不要拿本目录 overlay 探针当产品补丁。完整结果见 [REPORT.md](REPORT.md)。

## 必须修复 R1（P2，持续推进合同阻塞）

`internal/agent/agent.go:317–320` 回收后返回 nil 并不能保证下一次领取已经有新采样，因为 `Run` 的 `agent.go:247` 可立即消费排队的 `taskFinished`，取消一秒 timer。若最近 MemAvailable 为 700，第二次 claim 看到空 helper 不再 yield，仍按旧样本拒绝 browser、立即领取普通 HTTP，重建刚回收的缓存。

确定性反例运行方式（在本 review 工作区；依赖已经构建）：

```sh
python3 review-evidence/run.py fresh-sample
```

当前 exit 1；4 轮分别在 1.326 / 0.864 / 0.783 / 0.698ms 重新领取 ordinary，回收后没有新采样。主动给新 1100 样本后 queued browser 立即被领取。探针源码 `review-evidence/independent_review_test.go` 中 `TestReviewFreshSampleFence`，输出 `fresh-sample.txt`。

该探针通过实际 claimAvailable + 原 Run 的 ready 通知分支调度证明“旧样本重填”；不是在 700 时要求越过 browser 门槛，不是宣称生产永久饥饿，也不是完整 Run/PG/Chrome 验收。为了满足要求的回收后采样机会，不能只依赖一次 nil 返回或清空一次通知。

建议最小修复：只有发生真实回收才建立等待“回收完成之后的一份新内存样本”的状态；用现有 sampler 代次/时间或可靠真实重采样解除。新一轮可被 taskFinished 唤醒检查，但未取得回收后样本前不得普通重填；ctx 仍须可取消。不可把 RSS 加到 MemAvailable。新样本仍 700 时普通任务应继续推进，browser 继续拒绝；低于 256 均拒绝；未知采样遵循既有策略并避免无限等待。不要扩大到旧 claim 错误退避问题。

请追加验证：完成通知在回收前、回收中、回收后都不能绕过新采样；等待期间取消能结束；新鲜 700/170/1100 分别保持普通可领/全拒/browser优先；重复三轮 HTTP→browser→HTTP 和 busy/idle race/清理不回归。源码修正后交新的精确 HEAD/tree 复审，不在本 review 工作区改产品。

## 顺手修正文档 R2（P2，非产品阻塞）

`docs/validation/helper-idle-memory/REPORT.md:89–94` 指示 PATH 为 Go 1.25.3，而 `validate.py:14` 禁止自动工具链切换，`cmd/web-probe-worker/go.mod:3` 要求 1.26.0。照抄 build 实际 exit 1。请记录准确的工具链选择和 build 命令/版本；作者现有 web 二进制为 Go 1.26.0、fingerprint 为 1.25.3，已分别独立重构建并匹配 SHA。无需改 go.mod 或下载/放宽依赖约束。

其余本轮结果：生命周期/取消/竞争边界通过；有效基线热态低采样失败、候选三轮 15 请求=15 许可、49 原争用请求、576 独立取消、72 独立并发及 race、稳定 700 下三轮真实全语料普通 HTTP 与逐任务许可对账通过；62/15/5 既有回归通过。生产仍交原运维验收真实 1.7GiB/Chrome/PG；没有生产放行结论。
