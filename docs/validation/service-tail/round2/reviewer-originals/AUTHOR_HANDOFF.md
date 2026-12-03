工作项47固定候选 d4efd57456652e9b9df4e54f18961e9a30a6127e 的独立审核发现一项 P2 合并阻塞，报告为 /var/lib/orca/orca/workspaces/shen-scan/service-tail-review/review-evidence/SERVICE_TAIL_REVIEW.md。

internal/control/http_full.go:205-229、235-244 只验证第一次 HTTP→HTTPS 局部跳转及任意 attempt 出现最终 URL，没有验证从显式入口到主响应的连续链。真实创建/claim/permit/batch 的 PG 反例：原 http://192.0.2.199:8080/start → 302 到 https 同端口 /landing → 200，另附无跳转关联的 HTTPS /unlinked 200并作为主响应，返回200且assets=1；另一例原入口200无Location，插入另一HTTP路径302到HTTPS，也返回200且assets=1，均应422。合法连续链200、伪造InputURL假扮隐式任务422的正反对照通过，固定IP、原端口预算、身份与scan options全部保持。

可复现测试在同目录 reviewer_control_test.go 的 TestReviewExplicitUpgradeChainPG、control-overlay.json，原始日志 independent-control-final.log 和 merged-control-boundaries.log。请在协调者安排下一轮修复时仅补主导航链连续性/最终主响应归属验证，保留合法隐式TLS确认、资源请求证据、原端口许可和禁止降级，不要把所有辅助请求强制当连续主导航。reviewer没有修改实现；临时认证合并 tree 3a6f029739474a60c6637a279753e8770e58ee7d 的构建和9项ApiClient回归通过，但同一P2仍存在，最终整合树需要重新核对。
