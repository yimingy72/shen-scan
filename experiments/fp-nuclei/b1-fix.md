# Prompt 4 Round-1 B1 退修

固定提交 `cfc4adc7fe82044d92fee4e8bd4e85e4decf0939` 的独立审查发现 P1 漏报：Soft-404 body 相同不代表产品证据相同，真实路径独有的响应头被错误降为 Candidate 后不会派生产品 PoC。本次只修复该阻塞，不新增性能宣称，不运行官方 benchmark；新固定提交交由 Round-2 独立复验。

## 修复边界

两个缺失路径控制保留完整 status、原始响应头、decoded body 和 URL。body SHA 只作为可能碰撞的预筛，不能授权产品降级。

共享单响应模板使用与正常匹配完全相同的事件解析，再逐原始模板证明它读取的**全部完整相关字段**与两个控制响应相等。范围仅限静态 word/regex/binary/size/status matcher 的 body、header/all_headers、all、raw/response、status_code、content_length、title；AND、OR 未命中分支及 negative matcher 的输入也必须相等。完整字段等价使原有 matcher 和命中片段保持相同，不能用“控制响应通过另一条 OR 分支”替代真实证据。每个响应组缓存字段比较，避免按订阅模板反复扫描大 body。

动态变量、提取器、favicon 关联、TLS/时序/请求上下文、未知 operator/part 不能得到证明，保守保留命中。原始 matcher、产品名称、规则 ID、版本和 PoC Candidate 过滤规则均未放宽。

非共享/native/多请求链当前只返回 aggregate frame，缺少可靠的“哪一个具体响应产生该命中”绑定。因此删除 transport 的整链 `wildcard` 标记，不对这些结果进行 Soft-404 降级；不能让前一条弱通配符响应污染后续独立真实命中。共享单响应弱命中仍可降级，各自标记互不影响。未来若要给链式模板降级，必须先提供实际命中响应及完整 matcher/extractor 归因。本次明确接受这部分保守放行，优先保障不漏派真实产品 PoC。

真正的入口响应，包括非根 `/app` 入口，也不会被当作其他路径的通配符碰撞。控制失败、动态 body、单个控制缺少相关头和仅路径反射归一化相同均不能授权降级。

## 回归与真实派生

`soft404_regression_test.go` 在 fast-v1/exhaustive-v1 两种模式中验证响应头独有证据、header+body AND、header/body OR、header extractor、非根入口、动态/失败控制、第二个控制头不同、反射路径，以及 native/FPHub 多请求链中的弱/真实命中共存。断言产品身份、原始 RuleID/Source/Evidence 与 Candidate，而非仅数 match。

`TestPostgresSoft404ProductEvidenceToNuclei` 真实运行 helper 编译和加载冻结包、采集受控响应，再将实际 Match 转入真实 PostgreSQL，经 `nuclei_products.go` 派生 Nuclei PoC。18 个模式/场景组合同时检查产品身份、强命中派发、弱 Candidate 不派发、原始 PoC RuleID/模板 SHA、matched_products、http_technology 来源、源 task/attempt，以及非根入口 URL 保留。未更改 Candidate 不进入产品候选的保护。

## 本轮实际验证

Go 1.25.3，GOMAXPROCS=1、GOTOOLCHAIN=local、GOMEMLIMIT=512MiB、GOFLAGS=-p=1；真实独立 PG、构建后的指纹 helper/checker，以及既有 Agent 测试所需的 Nuclei 通过环境变量发现。

```sh
# 指纹独立模块，含新增证明逻辑所在的既有 SDK 包
go test -race -p 1 -count=1 -json ./... github.com/chainreactors/fingers/fingerprinthub

# 根模块，仅指定的受影响包
go test -race -p 1 -count=1 -json ./internal/control/... ./internal/agent/... ./bench/...

# 真实 helper→PG→Nuclei 派生独立复现
go test -race -p 1 -count=1 -json ./internal/control -run '^TestPostgresSoft404ProductEvidenceToNuclei$'
```

| 范围 | 通过事件 | 失败 | skip | 实际包级输出 |
| --- | ---: | ---: | ---: | --- |
| 指纹全量 + FPHub | 157 | 0 | 4 | fingerprintworker 218.566 s；fingerprinthub 7.061 s；PASS |
| 受影响根包全量 | 682 | 0 | 26 | control 122.070 s；agent 81.921 s；bench/harness 1.299 s；bench/judge 1.457 s；PASS |
| B1 独立真实派生 | 19 | 0 | 0 | control 3.104 s；PASS |

事件包含 parent/subtest；所有命令退出 0，未发现 race 报告。完整结果与逐项 skip 在 [b1-validation.json](b1-validation.json)。四个 FP skip 是已有 opt-in 语料/性能入口；根包 skip 涉及未提供的 web helper、浏览器/额外 UI 证据、Nmap、外部档案与冻结素材，不能称为通过。本轮新增 B1 测试在 targeted 和全包运行中均实际执行，无 skip；非根 URL 与原始模板 SHA 的额外断言由最终全包运行验证。

未运行根模块其他包、web 独立模块或 `bench/run_benchmark.sh`，未修改 AGENTS、bench、浏览器管线、DB permit 结构或既有守卫。既有官方性能与非特权宿主 web 失败记录仍属于 R1 固定提交，不能冒充本次新代码的完整 Kill Gate 结果；官方基准和全模块验证留给 Round-2 的独立安静窗口。
