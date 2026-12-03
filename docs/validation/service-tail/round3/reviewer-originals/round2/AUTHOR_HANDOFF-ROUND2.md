# 工作项47：定向复审作者交接

固定受审 HEAD `44ae2ac8334a41055c32fe014669e6b9c49d5b18`，tree `ba15b610636651551a87a2aabdf87d6d0b88a61c`。完整报告：[../SERVICE_TAIL_REVIEW-ROUND2.md](../SERVICE_TAIL_REVIEW-ROUND2.md)。请协调者转交；reviewer没有修改产品实现或作者文件。

原导航链两条P2反例已经关闭：在真实PG中，每条请求真正granted并在batch前查DB计数后，旧d4验证器仍200/assets1，新44为422/assets0。合法链与伪造InputURL对照正确，原probe只检查HTTP200的缺口已确认并用独立副本补足。143非共享来源路径、api.ts仅两个可选字段、ApiClient9/9、TS build和HTTP/鉴权PG均通过。

仍有两个需修复的产品P2，不能放行当前精确候选：

1. **新增回归：`cmd/web-probe-worker/full.go:162-164`（同类167-169）首次URL/status匹配可能选中中间导航。** 同端口HTTP升级HTTPS后，`/page`302→`/bounce`303→`/page`302（最后无Location，正常停止）是有限回访；earlier302与final302同URL同status。新helper把earlier的time/Location/Content-Length21与final105字节HTML混合；6requests=6hits=6local permits，实际Agent压缩观察被Control正确拒绝为`full HTTP primary response is not the navigation terminal`。相同fixture在仅换回d4 full.go的helper通过，且旧helper产物被新Control接受；最终200有限回访也通过。需要绑定实际主导航终点对应事务，不能全局取最早，也不能简单恢复全局取最后而破坏同URLfavicon修复。
2. **仍有缺陷：`cmd/web-probe-worker/full.go:189-200`图标重定向正文与元数据来源混合。** SDK `runner.go:2890`的FaviconURL是`clone.String()`请求起点，FaviconData却来自跟随链的终点。实际`/favicon.ico`302→`/actual-icon`200输出icon为起点URL/status302/Location/Content-Length0/time，却有终点8字节二进制与其SHA；不存在对应的实际事务。独立5requests/5permits夹具复现，Control接受该混合资源；作者已提交的多跳fixture raw也有同样问题。d4也存在，属于当前直接修改机制与“无混合来源”验收范围未闭环，不能当作新增回归。请绑定图标实际终点元数据，不增加请求，保留起点302于attempt/redirect中。

最小独立探针：[reviewer_navigation_test.go.txt](reviewer_navigation_test.go.txt)，使用实际SDK helper进程、真实loopback双协议服务和Agent admission，独立标记每次事务的headers/body并校验归属。Control桥接为 [reviewer_received_test.go.txt](reviewer_received_test.go.txt)。原始失败：[independent-real-helper.log](independent-real-helper.log)、[independent-real-received.log](independent-real-received.log)；旧对照：[old-helper-independent.log](old-helper-independent.log)、[old-helper-new-control.log](old-helper-new-control.log)。raw/压缩证据分别在`real-independent/`与`real-old-helper/`，简明字段对照见[independent-findings.json](independent-findings.json)。作者原两fixture未覆盖icon事务身份，不能仅重跑其数量断言宣称无混合来源。

原样复验本工作区已构建候选（不需要启动PG）：

```sh
cd /var/lib/orca/orca/workspaces/shen-scan/service-tail-review
flock /tmp/shen-scan-heavy-build.lock env GOTOOLCHAIN=local GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB \
  TEST_WEB_PROBE_BINARY="$PWD/review-evidence/round2/web-probe-worker" \
  TEST_REVIEW_NAV_DIR="$PWD/review-evidence/round2/replay-new-directory" \
  /tmp/shen-go-toolchain/go/bin/go test -overlay=review-evidence/round2/agent-overlay.json \
  ./internal/agent -run '^TestReviewNavigationResponseOwnership$' -count=1 -v
```

上例请使用新输出目录，保留本轮原件。作者修复后应把测试只读复制到自己的新证据目录，并调整overlay源/目标路径和helper二进制路径；不要在reviewer工作区修改产品或原证据。必要复验是两个缺陷及有限回访200、同URLfavicon正例、原PG导航/授权矩阵和受影响helper边界，不要求重跑Service/Nmap或认证全套。不得通过放松主链/原端口预算/身份栅栏让混合证据通过。

本轮自有PG25489已经停止，记录的fixture端口全部关闭，1063份首轮证据和87临时合并引用保留。Control/helper仍需配套交付；完整隔离Chrome需原受控环境验证，本机未绕过launcher。没有访问生产、操作两取消运行或10云+1主控，也不声称生产耗时改善。
