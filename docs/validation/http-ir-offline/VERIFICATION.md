# 实际验证记录

以下原表记录 ac3dc49 的开发检查，供历史对照；独立审核后来以 B1–B5 反例推翻其无条件等价解释，尤其旧 Wapp 575 中只有 460 paired 加 115 单边断言。修复后的干净重建与原件保全复验见文末及 fixes-b1-b5.json，不能将旧检查冒充本轮新结果。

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

## B1–B5 修复复验

本轮准确起点为 ac3dc49、tree e903c4e8e850fd0eb2b80d85e615934334b1aa55，仍在原开发分支追加提交。原独立 REVIEW.md、Go overlay 测试、Python 审计和既有结果均保留；运行前冻结的 15 个原文件 SHA 见 review-original-sha256.json。原 Go 测试源码 SHA 为 `0266f26435a62d1373e66ff616305308ba214c94c6400cc6228d77873d3cbbe6`；原报告 SHA 为 `02021d4a8e136a535099ec15547647ae7986e01dbb5cb172e916dbe24205c8b8`。

独立同一份源码在修复前以当前分支 overlay 重跑：6 个具名测试中 2 PASS、4 FAIL、exit 1；B1–B4 各自复现，详见 before-independent.stdout。修复后仍用原 Go 文件、仅将 overlay 目标改到本工作区：6 PASS、0 FAIL、exit 0。完整前后命令/stdout/stderr/exit、原件 SHA 清单在 `verification/http-ir-b1-b5/`。后续 recheck 再以同一原件运行并验证原文件 SHA 未变，不覆盖原审核日志。

| 阻塞项 | 变更与定向验证 |
| --- | --- |
| B1 | 闭合 struct 精确 JSON key，递归到 Stage program/Expr/Atom 与 Evidence/Icon；拒绝 case/Unicode 折叠别名和覆盖。开放 map key 与原始 source payload 不被改作 struct 字段。 |
| B2 | 所有实际引用的必需响应 view 预检，缺失给 Unknown 与具体 view 名；空 bytes 需显式存在。OR/negative 不掩盖缺失；可选 Wapp header/icon miss 保留旧行为。 |
| B3 | Hub/Neutron regex 从全部 occurrence 选首个非空详情；与旧完整 Match 对照 empty-before-nonempty、全空匹配、普通正负 regex。Fingers 的首 capture 以固定版本输出回归保护。 |
| B4 | Nuclei 与 Hub 使用独立 view；Nuclei 精确保留旧 replay 的解码头清洗和 HTTP/1.1。6 个已准入模板 × 4 份固定响应作 24 次完整结果对拍；另用 unchanged ResponseMatchEvent 比较 24 个 body/header/all/raw/response/status view。未放宽原 template admission。 |
| B5 | Wapp missing-header 的旧端实际执行；Nuclei/Wapp 每个输入保存完整双方输出/outcome、输入 SHA 和所有 source/binding/program/result 标识。成对判定、metadata/confidence/version 字段比较、完整库 membership 辅助比较和单边断言分别计数。 |

本轮从先前不存在的 `verification/http-ir-b1-b5/rebuild-clean/` 生成全部 bundle、blobs、v2 stage 和新对拍结果，测试使用 `-count=1`；未清理全局 Go module/build cache，也未下载新 corpus。六源 occurrence/status/binding 数与原账本一致。当前 v2 artifact SHA 为 `941c3b224de806e941aba891cba2e270023922f3088f096c001b826f921401a7`；输入 Wapp、Nuclei archive、44 条摘要导出的 SHA 均未改变。

实际运行中的非通过记录也保留：首次 worker suite 使用原 15m 验证上限，在 TestHTTPIRNucleiParity 再次解析完整 stage 时到期，package 901.412 秒、wrapper wall 938.313 秒、exit 1；此前 TestFullPublicHTTPBundle、TestGobyEmbeddedRDPIsCandidateWithoutChangingMatches、TestHTTPIRCorpusParity 均已 PASS。该退出不能写成通过，也没有被覆盖。未完成的另外 9 个具名测试随后使用 45m 验证上限续跑，exit 0、package 839.322 秒、wrapper wall 854.875 秒；186 个 Nuclei 单元的 1,116 次 paired 判定有 313 次命中、差异 0。这里延长的是共享宿主上的测试运行时限，未改生产超时；未宣称整机独占。

复现原独立检查与逐输入 trace 审计：

```sh
python3 tools/http_ir_review_check.py \
  --review-dir "$HTTP_IR_REVIEW_DIR" --artifacts "$HTTP_IR_ARTIFACTS" \
  --out "$HTTP_IR_RECHECK_OUT" \
  --original-manifest docs/validation/http-ir-offline/review-original-sha256.json
python3 tools/http_ir_trace_audit.py "$HTTP_IR_ARTIFACTS" --out "$HTTP_IR_TRACE_AUDIT"
```

原 Go 测试不改；两个原 Python 审计仅在输出目录中创建 AST 副本，将各自输出路径指到新目录，并保留原/副本 SHA 与修改说明。重建产物作为只读输入通过 symlink 引用。最终实际退出码、原始切片/容器/blob 核算、逐输入 trace 核算与存放位置汇总于 fixes-b1-b5.json；大文件保留在忽略目录，提交的精简 parity 汇总以 SHA 绑定完整 trace。报告中的 shared-host wall 是实际检查耗时，不能当 CPU/吞吐或内存收益。

| 本轮最终检查 | 结果 |
| --- | --- |
| 根新增包/CLI 定向 race | exit 0，wrapper wall 29.783 秒；闭合字段名、Unicode/case 别名、缺失必需 view、空值/negative、旧 view 版本拒绝等通过 |
| 干净 prepare 与 convert | 分别 exit 0，293.785 / 365.211 秒；上述完整 v2 artifact 可重建 |
| worker race | 原 15m 整组 exit 1 保留；先完成的 3 个测试 PASS，余下 9 个测试在单独 45m 续跑命令全部 PASS、exit 0；无语义失败/数据 race 被忽略 |
| browserfp race | 两项全部 PASS、exit 0，189.657 秒；Wapp 575 paired / 230 positive，原 7,075 条 browser rule 的 typed 2 unsupported 保留，非 testcase skip |
| 同一原独立 Go 测试 | 最终再跑 6 PASS / 0 FAIL、exit 0；修复前的 4 FAIL / 2 PASS 与日志仍在 |
| 原 inventory 与 exact-slices Python 审计 | 两份 exit 0；30,294 item/unit、19,089 binding、15,073 program、2,783 container / 2,786 blob，无 trace/blob 错误；27,516 exact JSON slices 与 2,778 全 YAML 均一致 |
| 新逐输入 trace 审计 | exit 0；Nuclei 1,116 / 313 positive、Wapp 575 / 230 positive；每条输入 SHA、来源引用、old/new 完整结果和 equality 都核查，无错误 |

主语料合计 181,307 paired、0 单边语义断言；另有 99 + 24 次独立形状结果对拍与 24 次 view 属性对照。没有把后者、Wapp 辅助 membership、metadata/confidence/version 属性比较并入主分母，也没有把原超时改写为通过。未跑的完整 module/PG/实际浏览器/bench/生产启用 Gate 与原阶段一致，仍待协调方后续安排。
