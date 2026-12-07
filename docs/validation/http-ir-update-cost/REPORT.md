# 五源离线增量导入：重复校验开销

基线为 main `74ea82842c240175d59a9d3b35b7479673900a41`，tree `d585cead3abfc90f1ebbb4ee163905cf0c767334`。分支 `yimingy72/http-ir-update-cost-fix` 的代码冻结提交为 `2aaef9c2b06d79417906eb0bd6ecea8748e017f2`，tree `0ef19d8a92df27d35fadd48b938e884b84199514`；本轮测试、发布构建和修后测量都使用该代码，随后只追加本文。

## 采样与修正

先在基线执行一次正常无变化导入的 CPU/allocs 采样；临时入口通过仓外 Go build overlay 加入标准库 pprof，未提交或保留任何产品 profiling 开关。CPU 样本总计 59.67 秒，`ValidateIncremental` 累计 28.95 秒（48.52%）；采样分配总计 10,153.75 MB，其中该方法累计 5,212.91 MB（51.34%）。累计值包含子调用，不能相加，也不是峰值存活内存。逐条来源 JSON/摘要、请求和 program 校验在 Decode、Import、Encode、CandidateStage 间重复执行。

最小修正只在共用增量实现中：

- 构造/严格解码成功的快照持有私有校验记忆。每次公开调用仍按完整可变内容重算 snapshot ID；只有与此前成功校验的内容相同，才复用语义校验结果。内容变化即使同步改写公开 ID，也必须重新完整校验；手工构造的快照没有该记忆。只读并发使用由 mutex 保护。
- 一次完整校验内，candidate 的来源只解析一次；last-good 的独立来源仍单独校验。
- 已严格解析的来源对象直接生成 canonical bytes；没有本地正文覆盖时，编译请求使用已经验证的 canonical SHA，避免再次解析。覆盖正文继续单独计算摘要。

没有修改严格 JSON 实现、IR/适配器/生成物版本、缓存键、统计语义或输出格式。所有公开入口保留可变输入校验，磁盘缓存仍逐项校验和重建，拒绝项仍重评。

## 本轮实际验证

构建、采样和测试均用协调方共用的系统 flock 串行执行，Go 1.25.0、GOMAXPROCS=2。两次定向 race 调用共覆盖 11 个顶层测试，全部 PASS、无 skip：可变快照修改及重算 ID、只读并发、身份歧义/正文/开关/删除、精确和规范化重排、缓存损坏、拒绝重试及 last-good、Wapp 依赖、两次正常 CLI、严格字段大小写、证据视图及旧版本拒绝。精确字段测试在第二条独立定向命令中运行。

随后仅执行一次无 profiling、无 race 的发布二进制无变化导入，沿用原 27,516 条输入、首次快照及暖应用缓存的独立复制件；开启 `--write-stage`，关闭 `--verify-full`。五源为 EHole 958、Hub 3,139、Fingers 8,727、Goby 7,085、Wapp 7,607，不含第六源文件清单。

| 指标 | 原独立测量（沿用） | 本轮修后实际测量 |
| --- | ---: | ---: |
| 墙钟秒 | 75.60 | 52.29 |
| 用户 CPU 秒 | 72.23 | 43.63 |
| 系统 CPU 秒 | 4.26 | 4.69 |
| 总 CPU 秒 | 76.49 | 48.32 |
| 峰值 RSS KiB | 1,059,240 | 1,134,392 |
| AdapterCalls / FullVerificationCalls | 0 / 0 | 0 / 0 |
| Reused / Converted / Retried / Rejected | 27,515 / 1 / 1 / 1 | 27,515 / 1 / 1 / 1 |

退出 0；Unchanged=27,516，Modified/Removed/Invalidated/Rebuilt=0。Goby 原有准入拒绝继续使快照 blocked；Converted=1 是该项重评，并非一次 adapter 调用。GNU time 包含正常完整输出，排除锁等待、构建和事后散列核对。修后发布二进制 SHA256 为 `4d8d3a858e3da774a674753068bcc2c33468dfe7de024df7aaa105257459178b`。

实际读取所有输出并逐文件核对：10 个文件、167,449,654 字节的文件集合、大小和 SHA256 全部与原无变化输出相同，包括完整逐项账本快照、Stage、summary 和原始 blobs。Stage 为 69,861,100 字节，SHA256 `88ce5e269547ea37a580cd9b3478fb0bd5fd25e4a84edd41630da178a008bf85`，与既有审定全量期望相同。本轮未重新生成全量期望，也未增加显式全量转换调用。

共享主机的单次结果不能证明稳定加速；峰值 RSS 高于旧测量，本补丁不声称改善内存峰值。未做修后 allocation profile，不能据此量化分配下降。完整内容散列、严格输入解码、磁盘缓存校验和完整输出仍有成本。未运行首次全库重建、大矩阵、完整根模块/独立模块 race、PG、浏览器、扫描基准或 bench/diff；未声称满足全平台性能发布门槛。

## 复验与集成

输入 bundle SHA256 为 `8a01e3b419b33a7c0350931d1c90d4a02a6defe7ecdfd6b508db4a523c765363`；Wapp v0.2.96 输入 SHA256 为 `349c5bd2daf5cb3cbdf96c814bfc8caa14af1ffd81aaaee4f4c6e9361409fdcc`。使用保留的首次 snapshot 和暖缓存复制件，输出选择新的仓外目录：

```sh
flock --exclusive "$HTTP_IR_VALIDATION_LOCK" \
  env GOMAXPROCS=2 /usr/bin/time -v -o "$HTTP_IR_TIME" \
  "$HTTP_IR_BINARY" --bundle "$HTTP_IR_BUNDLE" \
  --wapp "$HTTP_IR_WAPP" --wapp-revision v0.2.96 \
  --cache "$HTTP_IR_WARM_CACHE_COPY" --previous "$HTTP_IR_PREVIOUS" \
  --write-stage --out "$HTTP_IR_NEW_OUTPUT"
```

新测试的最小复验为同一锁内 `go test -race -p 1 -count=1 -run '^TestIncrementalValidationMemoChecksMutableInputs$' ./internal/httpfpir`；完整受影响测试选择和所有精确运行命令随仓外原始证据交付，包括 pprof 原件、两次 race 日志、GNU time、资源状态、全部输出和逐文件 SHA 清单。旧独立证据未修改。

新 main `461f1b58d1cbc5fe3d69a6743a05c5f59624de60` 相对起点修改 CLI、file_inventory 和专属文档/测试；本补丁修改 incremental.go、incremental_sources.go、incremental_test.go，文件交集为空。尚未在该新主线上整合或测量第六源；供后续 PR 集成及独立复审。未改生产入口、运行时引擎、发布状态或云资源，未推送或合并。
