# Phase 6 报告脱敏退修

父提交：`a2f0abd5d1231bb4b458f8c765ab119ce83d54b7`。扫描基准：`f90eb11b0031f5c22e8baedeb00ec1c8d0a66356`。

本轮仅修复独立 Kill Gate Round-1 的报告脱敏 P2；Stage 2 仍待独立 Round-2 执行。没有改变生产/测试代码、模块文件、AGENTS、bench、IMPOSSIBLE 或归档补丁；没有重新运行 benchmark 或 race，也没有用静态检查替代独立运行验收。

`phase6-pprof-sprint-tests.json` 的 14 个测试名称字符串遗漏了 IPv6，共 8 个不同的非回环地址。沿用已有 `<guard-address-1>` 至 `<guard-address-12>`，新增稳定别名 13–20；大小写及 zone 形式按同一 canonical 地址归并，URI 方括号、zone、CIDR 长度和子测试重名后缀保留。新增别名的出现次数依次为 1、1、6、1、1、2、1、1；不发布反向地址表。测试计数、退出码、skip/失败边界、原始输出哈希和全部性能数字保持原样。

本轮修改文档仅两份：上述 JSON 与本记录。其余新增报告和两份归档 patch 已扫描，未发现需要改动的 IP 残留。

## 完整静态扫描

仓外 Python scanner 提取 IPv4 和完整/压缩/URI/zone/CIDR/mapped IPv6 候选，逐一交给 `ipaddress.ip_address`；唯一地址例外是 `is_loopback == true`，不豁免 global、reserved、private 或 unspecified。验证覆盖所有相对基准的新增行、所有变更 JSON 解码后的 key/value 字符串，并额外展开嵌套文本的 Unicode/slash escape；不会以转义 IP 字符串规避检查。scanner 自检包含两种地址族、IPv6 大小写/完整/压缩/URI/zone/CIDR/mapped 以及回环、TLS/HTTP 版本对照。

| 检查项 | 结果 |
| --- | ---: |
| 相对基准的变更/新增文件 | 42 |
| 全量新增行 | 64374 |
| 逐字段解码 JSON 文件 | 10 |
| 解码字符串 key/value 字段 | 56793 |
| 新增行非回环 IPv4/IPv6 | 0 |
| JSON 解码字符串非回环 IPv4/IPv6 | 0 |
| 本机绝对路径、常见凭据/私钥/云资源 ID 模式 | 0 |
| 新增二进制/NUL blob | 0 |
| `git diff --check` | 0 告警 |

本机路径检查保留独立审阅已确认的两个非文件路径片段：fixture HTTP URI 与非特权预检子测试名称；没有借此豁免任何真实文件路径。旧测试中的 IP 本身保留在原源码，本次只替换公开报告副本；脱敏范围不延伸到生产守卫。

冻结父提交至当前修正的下列命令输出严格为空，所有非文档文件逐字未变：

```sh
git diff a2f0abd5d1231bb4b458f8c765ab119ce83d54b7 -- '*.go' 'go.mod' 'go.sum' 'AGENTS.md' 'bench/'
```

原 CPU、关键链、双配置 benchmark 和三模块 race 的历史证据见 [Phase 6 验证报告](phase6-pprof-sprint.md)；本修正不新增运行时性能或安全宣称。仅本地提交，不 push、不创建 PR。
