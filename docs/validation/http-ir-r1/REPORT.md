# 联合审核 R1：错误回复仍校验被动证明

在原分支 `yimingy72/http-ir-passive-kernel` 的 `b4cbae32546896b99c17ee6c8701cdda387c2184`、tree `681f50178ca7cdb71d0dc2a438e678f4406c85f8` 追加。原候选、全部既有报告及独立审核原件保留；未改来源 worker 或联合集成分支。独立集成候选 `3ab48e613fc2cf70728964cf75f13f7a61ce2c86` 由原审核者接收此补丁后再复验 R1。

生产改动仅 `internal/agent/passive_ir.go` 的返回分支：成功和错误回复都先调用原 `acceptPassiveExecution`。缺失/坏证明会过滤 Matches/Active；有合法证明的部分结果保留。若原 helper/transport 已返回错误，仍返回该原错误；只有无原错误时才返回证明错误。历史空 profile 使用原准入规则和原部分结果语义，不改变 ownership、physical-close、网络准入或其他 stage。

在修前原提交上，用独立原 `review69_agent_test.go` 的原始字节重放，exit 1，复现未证明 match 穿过错误分支；修后同一断言 exit 0，原 helper 错误文本仍在，matches/active 为空。仅在自己的 overlay 中将虚拟目标路径改为当前工作区，值仍指向独立原文件，没有改写原 overlay、测试或失败记录。

新增一个永久的数据驱动实际 Agent→fingerprintProcess IPC 回归：错误+缺证明、错误+坏证明、错误+有效证明、成功+缺证明、历史显式空 profile、历史 nil options，共 6 子例。全部断言错误不变成功、原 helper 原因保留；合法部分 Match/Active 不丢，未证明项不进入结果。随后复用既有真实 helper 的 `TestAgentFrozenPassiveIRBridge`，没有重建该二进制。

必要命令均分组持协调方同一验证锁，在 ownership 根因组间取得短窗口；Go 1.25.0、GOMAXPROCS=2、GOPROXY=off：

```sh
go test -race -mod=readonly -overlay "$R1_LOCAL_OVERLAY" -p 1 -count=1 \
  -timeout=30s -run '^TestReview69ErroredReplyStillRequiresPassiveProof$' \
  -v ./internal/agent
# 修前 exit 1；修后 exit 0
go test -race -mod=readonly -p 1 -count=1 -timeout=90s \
  -run '^Test(PassiveErrorReplyProof|AgentFrozenPassiveIRBridge)$' -v ./internal/agent
# exit 0，2 个顶层测试、6 个相邻子例通过，无 skip
```

确切 cwd/argv、原件 SHA、修前/修后 stdout/stderr/退出码、路径适配 overlay 和复现脚本在自己的忽略目录 `verification/http-ir-r1/`。本次桥接产物也写入该新目录，没有覆盖既有 runtime 证据。原反例测试 SHA 为 `e34bdd6b0d723503e800c9b35cb3b97b76ee18eef11b70b69f7a5902e723fbf0`，原修前 stdout SHA 为 `83d67efcd0e32ee44cd75cacd52fa134f406eb8eb052af2eff6a26c4b0a8d1cc`，原 exit JSON SHA 为 `d100ee99cc87aee04ca2bdc20febf65e27033ed13e0c15efb2385df6035c0b18`（exit 1）；七份审核原件的前后 SHA 全部一致，完整映射见 `validation.json`。

复用原 helper SHA `4dcab2a6749b579e077fb543d90b7160278210d36206849605274f9f40eb8426`。未重跑 PG、全库构建、全模块 race、浏览器、基准或 59 项证据审计；未 push、部署或操作云。该新功能尚未上线，本补丁只修 R1，不是当时线上 ownership 故障或已取消云复扫的修复结果。剩余为原审核者把补丁并入干净联合分支后的小范围复验。
