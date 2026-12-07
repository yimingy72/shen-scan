# 实际验证记录

日期：2026-12-07；Linux amd64、共享 2 vCPU / 约 3.8 GiB RAM（非独占性能窗口）。根模块与 fingerprint-worker 使用 Go 1.25.0，web-probe module 使用 Go 1.26.0。所有命令的完整 argv/stdout/stderr/退出码保存在忽略目录；下列 `go` 由 PATH 发现。

| 检查 | 实际结果 | 共享宿主 wall 秒（不是基准） |
| --- | --- | ---: |
| `go test -race -p 1 -count=1 ./internal/httpfpir ./cmd/http-fp-offline` | exit 0；新增包通过，CLI 编译通过且无单独 test 文件；另完成真实六源 CLI 转换 | 4.017 |
| `go -C cmd/fingerprint-worker test -p 1 -count=1 -run '^TestHTTPIRPrepare$' -v .` | exit 0；旧 bundle 全部原始字节、19,909 条 HTTP 原条目、portable artifact round trip、旧 manifest 与覆盖账本通过 | 23.206 |
| `go run ./cmd/http-fp-offline ...` | exit 0；全六源、30,294 occurrence、19,089 binding、15,073 distinct program、30,294 source unit | 31.011 |
| fingerprint-worker 指定 suite 的 `go test -race -p 1 -count=1 -timeout 15m -run <pattern> -v .` | exit 0；9 个具名测试全部 PASS，无 testcase skip/data race | 310.228 |
| `go -C cmd/web-probe-worker test -race -p 1 -count=1 -v ./browserfp` | exit 0；两个测试全部 PASS，无 testcase skip/data race | 76.583 |
| 新增后补的 `go -C cmd/fingerprint-worker test -race -p 1 -count=1 -run '^TestHTTPIRNucleiMultiPathRemainsLegacy$' -v .` | exit 0，test 0.03 秒、package 1.147 秒；原引擎明确拒绝一份响应满足两个 URL | 未采集单独 wrapper wall |
| 最后确定化 unknown-field 诊断并校验逐 unit binding obligation 后的根定向 race 重跑 | exit 0；新增 source-unit 绑定交换拒绝回归通过，CLI 编译通过 | 未采集单独 wrapper wall |
| 最后读取完整 artifact 并重跑 Wapp 对拍 | exit 0；最终 validator 接受实际 30,294 单元产物，575 次判定、230 次正向、差异 0；package 11.023 秒 | 未采集单独 wrapper wall |

fingerprint suite 当次实际 pattern（在 worker module 工作目录运行）：

```text
^(TestHTTPIR(CorpusParity|NucleiParity|RegressionParity)|TestFullPublicHTTPBundle|TestPassivePreservesRequestScopeCaseAndNegative|TestEHoleRegexEscapeAndNativeIconPath|TestStrictSourceValidationReportsDroppedFields|TestGobyCandidatesPreserveBooleanSemantics|TestGobyEmbeddedRDPIsCandidateWithoutChangingMatches)$
```

后补 multi-path 确定性测试通过后已加入脚本未来的同一 suite，不把后补测试冒充当次原 pattern 的一部分。

通过的既有测试包括完整 bundle 原始总数/39 aliases/已知 Goby rejection/两个冻结 manifest、Goby 候选必要条件与嵌入 rdp candidate、passive 路径/case/negative、EHole regex escape/native favicon path、未知字段拒绝。browserfp 原 `TestBrowserRules` 还验证置信累加、版本、falsy/缺失值、同节点、截断/错误、预算/取消、8 个 ECMAScript fallback 的逐条正负样本；固定 Wapp 原 corpus 为 7,607 app、7,075 条 browser rule，其中 7,073 evaluated、2 unsupported。unsupported 是原 typed outcome，不是被静默视为通过或转换成功。

当前离线 artifact SHA256：`4004ce1d5bd384b00ecfb8638143cf42a67a65a24a0582d699f8e22ac95d5ce8`。本地 Nuclei archive digest：`sha256:3628bd2f12cae557a6c3acdc13ad2160ef743f1056956e896ae8dfd0905f41d6`；缺少可验证 upstream Git revision，未补造 commit。固定 manifest 与 alias SHA 见 artifacts.json。

最后的代码调整将未知字段诊断顺序确定化并强化逐 unit binding obligation 校验（根定向 race 已重跑），另补充多 path 的确定性失败回归；没有生产 Go 行为修改。独立代码审核及完整发布 Gate 仍需协调方接手；所有未跑 suite 与未测指标见 REPORT.md。由于未跑 bench/diff 与全模块 race，本报告不声称发布 Gate 全绿，不作任何性能提升或全量线上回放声明。
