# Prompt 4 Round-2 B2 退修

固定提交 `a3bc2e8ccd245fcdcd6006d4c11afbdcf22f02b4` 的独立复审确认 B1 已修复，并发现 B2：PoC 新获取的响应回写到来源 HTTP task/attempt 的缓存，随后另一 PoC task 或重试可在 15 s 内误用该响应。

本次删除这个网络响应写入点及其预读/重建 body。缓存 miss 直接交给原传输，响应仍由既有 scope proxy 限量读取、检查和记录；不会发布到其他 PoC 执行，也不会重新计算来源证据的 TTL。不增加执行内缓存，单次 CLI 聚类继续使用其既有执行范围。

`retainFingerprintObservation` 是来源缓存唯一的生产写入方，仍验证完整性、body SHA、原始请求、实际连接 IP、原始观察时间与无状态条件。`runPoC` 的缓存 scope 明确只表示来源 HTTP 证据身份。来源 task/attempt/run、worker/session、完整请求身份、TTL、目标守卫、取消检查及真实网络请求的 permit 路径均未放宽。

## 真实接线回归

`TestRealRunPoCFreshResponsesDoNotCrossExecutions` 调用实际 `runPoC`、真实 Nuclei CLI、scope proxy 与受控 HTTP 上游，覆盖单模板、普通批处理、聚类批处理三种入口：

- `P/1 → Q/1` 共享 `H/1`，相同 Agent/worker/session、IP、URL、Host、method 和 headers，必须先取到 `old`，再从上游取到 `new`；请求原文也必须完全相同。
- `P/1 → P/2` 同样必须获取新响应，整个场景必须在 15 s TTL 内完成；断言实际请求数为 2、第二次 matcher 为正例、缓存仍为空。
- 同两种执行身份关系提供经过 `retainFingerprintObservation` 验证的真实格式来源证据后，均应复用原始响应，实际请求数为 0；原始 body 和观察时间必须保持原样。

旧生产代码上的六个“新获取响应”场景均实证失败，第二次只发生累计 1 次上游请求并继承 `old`。修复后再加入六个来源证据复用场景，并连同既有身份、TTL、状态、容量、取消和控制面地址守卫测试通过；既有测试及断言没有改动。新测试不手工构造缓存 scope。

## 验证范围

通过环境变量提供真实 Nuclei、当前源码构建的 fingerprint helper/checker 和独立 PostgreSQL；Go 1.25.3，GOMAXPROCS=1、GOTOOLCHAIN=local、GOMEMLIMIT=512MiB、GOFLAGS=-p=1。

```sh
go test -race -p 1 -count=1 -json ./internal/agent -run '^Test(RealRunPoCFreshResponsesDoNotCrossExecutions|NucleiMicrocache|NucleiCache)'
go test -race -p 1 -count=1 -json ./internal/agent/... ./internal/control/...
```

最终完整命令退出 0，**653 通过 / 0 失败 / 26 skip**，无 race 报告；实际包级输出为：

```text
ok  scanplatform/internal/agent    94.528s
ok  scanplatform/internal/control 107.290s
```

JSON 包级 elapsed 分别为 94.529 / 107.290 s。新 B2 回归 12 个场景加 parent 共 **13 通过 / 0 失败 / 0 skip**；此前 B1 的真实 helper→PG→PoC 派生也在本轮实际执行，**19 / 0 / 0**。四项既有缓存身份、TTL、状态/容量、可信来源和取消/控制面守卫测试均通过，未改旧测试。

26 个 skip 涉及未提供的 web helper、额外导航/UI/浏览器证据、httpx/Nmap、外部档案及跨版本冻结材料，不代表通过。完整结果、实际命令与逐项 skip 原因在 [b2-validation.json](b2-validation.json)。本轮只作 B2 正确性退修，不提出新的性能宣称，不运行官方 benchmark、其他根包或独立 web/fingerprint race suite；完整独立 race 与官方安静窗口验收留给 Round-3。

修改文件为 `internal/agent/nuclei_response_cache.go`、`internal/agent/poc.go`、新增 `internal/agent/nuclei_response_cache_poc_test.go`，以及本报告、验证 JSON、实验 README 和 `IMPOSSIBLE.md` 的追加边界记录。AGENTS、bench、浏览器管线、permit DB 结构及既有测试守卫均未修改。
