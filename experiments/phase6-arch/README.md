# Phase 6 架构实验：KILL

基线：`f90eb11b0031f5c22e8baedeb00ec1c8d0a66356`，Tree `c862a46c8e629ac77d6d0cd435244ba9c2057754`。

`architecture-kill.patch` 保存批量 claim、初始 IP ownership/冷信用、原子结果完成/释放、完成合并、调度预留、browser 预热及全部实验测试。它未进入生产编译路径：性能目标未达成，且新增的确定性回归证明 release ACK 间隙可能丢失新领取 epoch 的本地跟踪。仅有基准安全计数零不能覆盖这个状态机缺口。

在基线的独立实验分支上复现：

```sh
python3 experiments/phase6-arch/materialize.py
git apply --unidiff-zero bench/.cache/phase6-architecture-kill.patch
GOMAXPROCS=1 GOFLAGS=-p=1 go test -race -p 1 -count=1 ./internal/agent \
  -run '^TestInitialGrantDuringReleaseAcknowledgementRemainsTracked$'
```

预期失败：`new committed epoch was discarded while old release acknowledgement was pending`。这是一项内存状态机交错回归，模拟数据库已提交释放、HTTP 确认递送延迟；不声称已经观察到实际 wire 重叠或云资源泄漏。

公开补丁模板不重复写入非回环拒绝地址；素材化工具只读取上述固定基线已经存在的 metadata 拒绝值，替换模板占位符后写入忽略目录，不改变守卫值或生产文件。

配置运行时 `SHEN_GO_BIN`、`SHEN_WEB_GO_BIN`、`SHEN_CHROME_BIN`、`SHEN_NUCLEI_BIN`、`SHEN_PG_BIN_DIR` 后，可运行完整官方默认与单核基准：

```sh
GOFLAGS=-p=1 bench/run_benchmark.sh
GOMAXPROCS=1 GOFLAGS=-p=1 bench/run_benchmark.sh
```

脚本自动执行独立 `diff_baseline.go`；不要使用 `--golden`。目标、延迟、内容、裁判和黄金文件均未修改。补丁中的 observer 仅给每项端口任务应用原有完整区间转换，并观察冷信用的实际 lease 时隙。

完整 race 还需真实私有 `CONTROL_TEST_DATABASE_URL`、已构建的 `TEST_WEB_PROBE_BINARY` / `TEST_FINGERPRINT_BINARY`、真实 `FINGERPRINT_CHECKER_BINARY`、Nuclei 测试变量，以及仓外构建的 race Fingerprint 测试程序 `TEST_FINGERPRINT_LIFETIME_BINARY`。根模块不递归运行两个独立 worker module。

`raw-syscall-kill.patch` 是单独淘汰的非阻塞 syscall 实验，可直接在基线上应用；不应与架构补丁重复修改同一 connect 文件。其微测收益未兑现全链路端口目标。失败、数据和重跑前提保留在根目录 `IMPOSSIBLE.md` 与 `docs/validation/phase6-arch-10x.md`。
