# 普通指纹库更新入口的增量整理

分支 `yimingy72/http-ir-source-update` 从 main `53ddbd04d4c371b414bfc254377dfab2a3d42e19`（tree `27a96be808ab0ddff205cabc27be8fba37aa0d33`）开始，已整合 main `47e4461509432ca26d2fdc1fc28dfb2d74984542`（tree `265f542bc6048897458ac42e7439cf33d771121d`）。最终代码冻结提交 `09cef596a96b1e0778c18b5b19b7081a25528eb8`，tree `8a0f0048b3eee6491394befc3e9feb19d7cf534a`；随后只补本文。

## 正常入口及产物

现有 `POST /api/library/sources/{id}/update` 的 Fingers、Wappalyzer、Nuclei 三个分支均接入整理；现有 `POST /api/library/fingerprint-bundles/import` 共用同一增量整理及事务发布路径。继续使用既有 source revision、原始文件/许可、catalog、原 package、bundle digest/manifest 和任务冻结协议。

新增两个附属表保存已有离线格式的压缩不可变账本及更新审计，不另建来源注册系统。整理结果仍是 `IncrementalSnapshot` 或 Nuclei `FileInventorySnapshot`；没有修改 IR/Stage/Program/Binding/Unit 的公开契约或离线生成物格式。旧来源首次接入时从可信原文件补建完整父账本，并与新账本一起登记，父快照也可下载。

- `GET /api/library/sources` 增加 generation、可用/候选整理引用、是否与本地状态一致，以及最近一次更新结果。
- `GET /api/library/sources/{id}/incremental` 返回最近 20 次更新的 revision、基线 generation、候选、结果和错误。
- `GET /api/library/sources/{id}/incremental/{snapshot}` 下载完整不可变 gzip 账本，含逐条新增/变更/退休/复用/拒绝原因、覆盖及 last-good。
- 现有来源面板显示相应计数、候选未生效状态和下载入口；Nuclei 明确标为目录/待审核。

可用整理指针、原 catalog/package 默认值和 source revision 在同一事务登记。计算前捕获 generation；事务内重锁 source 行并比较，来源发布和本地正文/启停/删除都会推进 generation，旧计算不能覆盖新状态。手工包导入也先占用现有来源更新状态并使用 token/CAS。失败保存原字节、候选及错误，可用指针和原执行库不变；冲突尝试只追加审计，不覆盖胜出的默认。

Wapp 的已有 `local_modified`、`enabled_override`、删除墓碑按原持有者映射到 IR 覆盖。启停覆盖不钉住上游正文；删除和本地正文仍保留。若用户把来源正文改成另一种引擎语法，返回具体规则冲突并保留原规则，不猜测转换，也不要求清空全部本地修改。Fingers 继续使用原 package 的既有管理/编辑边界。

Goby 仅接受已审定的 `rejected:unsupported` 与 canonical SHA `275b0ad4e0bdee7f13268a0a2bb77757e94f1c45f37d1f9dd51bfead44da2fb8` 这一固定例外；改变内容后的新拒绝会停止发布。它仍是拒绝项，不获得执行资格。

## helper 与冻结边界

IR 转换用固定 server 二进制的本地 helper 模式，在初始化数据库/云控制面之前进入。环境只允许 PATH、临时目录和 Go 资源参数，不继承控制凭据；Linux amd64/arm64 使用全线程 seccomp 禁止 socket/exec，CPU 上限 120 秒、地址空间上限 4 GiB、单文件上限 128 MiB、文件描述符 64、墙钟 3 分钟。GOMEMLIMIT=512MiB 是软限制，不是 RSS 硬上限；其他平台失败关闭。

普通更新和包导入共用数据库 advisory lock，跨进程串行重转换，取消/解锁出错会关闭连接释放锁。包导入在读大包前先做本进程准入。主控不展开 IR 全账本，只处理有界压缩结果（每份最多 32 MiB；首次迁移另有一份父账本），原 package 准入继续遵守原大小限制；没有新增永久全库内存缓存。临时编译缓存从已完整校验的前账本重建，仍通过既有缓存 envelope、digest、版本和 program 校验，拒绝项照常重评。

运行时仍消费原冻结 package/manifest，不依赖新账本，也不从候选读取执行规则。`source_ir_snapshots` 只作 run 的追溯引用；有尚未整理的本地变更时不将旧账本标成当前版本。

与运行时 worker 协调的公共提交 `7ca6ea8974012d7661f972d4370ed83ebe243f8f` 已接入：新 Passive run 冻结 `passive_matcher_profile=http-ir-passive-v1`，未知值拒绝；claim 的 run 选择、task 选择及幂等重放均要求相同能力。历史空字段序列化/选择摘要保持，旧任务不回填。**这部分须与 Agent/helper 桥接同批审核和部署，不能把本分支单独部署为新默认。** Nuclei 文件清单和漏洞 PoC 不因此获得执行资格。

## 必要实测

全部构建和定向验证使用协调方共用系统 flock；真实本地 PostgreSQL、实际 server IR helper、实际 fingerprint-worker 准入 helper，来源 fetch 客户端连接固定 loopback TLS 上游。没有扫描目标或访问云资源。

| 来源及场景 | 实际 IR AdapterCalls | 复用/拒绝及事务结果 |
| --- | ---: | --- |
| Wapp 4 条，首次 / 无变化 | 4 / 0 | 复用 0 / 4，两次 published |
| Wapp 正文/禁用/删除覆盖及上游撤回 | 4 | 新增 1、变更 3、删除 1、墓碑 1；原持有者及实际 program 内容正确 |
| Wapp 单条未知字段 / 同输入重试 | 1 / 1 | 每次复用 3、拒绝 1、last-good 1；可用 revision/快照保持旧值，错误和上版 program/revision 可读 |
| Wapp 单条恢复 | 1 | 复用 3，published，其他本地状态保留 |
| 同一基线两个完整候选 / 转换后本地编辑 | 各候选真实转换 | 后到发布发生 generation conflict；胜出快照、用户编辑和旧任务内容未被覆盖 |
| Fingers 1 条，首次 / 无变化 / 手工包导入 | 1 / 0 / 0 | 后两次均复用 1，共用原 bundle 与增量 publisher |
| Fingers 仅 alias 改变 | 1 | Invalidated=1，旧 bundle 原字节仍可下载 |
| 加入已知 Goby 拒绝 / 改成新拒绝 | 0 / 0 | 每次复用 native 1；已知项准入重评、例外计数 1，新拒绝例外计数 0 且阻止发布 |
| Nuclei 1 文件，首次 / 无变化 | 不调用 IR adapter | 元数据生成 1 / 0、复用 0 / 1；可执行 rule_library 新增 0 |
| Wapp 3 条旧数据迁移 | bootstrap 3 + 当前 3 | 正文、开关、墓碑保留；完整父账本与当前账本均可读取 |

Fingers 固定包初始只有 1 条 native 规则，Hub/EHole/Goby 为空，例外场景另加 1 条真实已审定 Goby 拒绝。Wapp 使用 4 条及迁移用 3 条，Nuclei 仅 1 个文件；没有把这些小样本称为 19,909 或 27,516 条全库验证。表内 AdapterCalls 只计 IR 适配器；Goby 准入重评没有调用 adapter。显式 FullVerificationCalls 均为 0，未新生成全量 oracle。

最终代码上的 3 个正常 API/事务测试定向 race 全部 PASS（含实际 program、覆盖、last-good、旧 run JSON 完整字节和不可变下载核对）。profile 冻结/能力/幂等重放的定向 race 已在 `0f51970` PASS，最终 head 的相关生产文件无差异；公共 profile 序列化测试亦 PASS。5 个原来源/发布关键回归先前通过，受 profile 影响的 Wapp 冻结/领取测试另已通过。helper 隔离检查（真实禁止 socket/exec）和状态面板 TypeScript 检查 PASS。

首轮 helper 因 amd64 syscall 编号写错失败，原错误及未发布状态保留，修正后隔离/API 检查通过。profile 测试曾因历史 hostname 展开多个 HTTP seed 的测试假设失败，修正隔离后通过，SQL 门控无需修正。旧 Node 环境检查失败也保留，最终用已有 Node 22 和锁定依赖完成类型检查。

## 复验及剩余范围

使用已构建的两个真实 helper、独立测试数据库和仓外证据目录：

```sh
flock --exclusive "$HTTP_IR_VALIDATION_LOCK" \
  env GOMAXPROCS=2 GOPROXY=off \
  go test -race -p 1 -count=1 -timeout=5m \
  -run '^(TestSourceIRNormalAPIAndPublication|TestSourceIRFingersAndNucleiAPI|TestSourceIRBootstrapExistingLocalRules)$' \
  -v ./internal/control
```

测试环境变量为 `CONTROL_TEST_DATABASE_URL`、`TEST_SOURCE_IR_BINARY`、`TEST_FINGERPRINT_BINARY`、`SOURCE_IR_TEST_EVIDENCE`；固定 Goby 例外可用保留的 `SOURCE_IR_GOBY_EXCEPTION_FIXTURE`。profile 的最小复验选择 `TestSourceIRPassiveProfileFreezingAndClaim`，使用同一数据库准入和锁。完整命令、逐源前后版本/计数、候选 gzip、SQL 结果及失败日志随仓外报告交付。

本版为重新校验候选、覆盖和依赖，不再仅凭 source revision 快捷返回；正常更新仍完整 fetch/legacy catalog 准入，再做可校验 IR 复用。没有宣称整体更新零开销、CPU/RSS/数据库体积收益或永久存储去重；完整账本按版本压缩保留，未做 GC。

未运行全库重建、大矩阵、完整模块 race、浏览器/PG 全套、benchmark 或公网扫描；既有大语料及格式证据仅沿用。剩余为与 Agent/helper 桥接整合后的必要合同核对、联合独立复审及协调方部署/真实端到端复扫。本工作区未操作云环境，未推送或创建/合并 PR。
