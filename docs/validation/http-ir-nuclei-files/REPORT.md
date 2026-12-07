# 第六源：保存的 HTTP 文件目录增量

起点为已合入 PR #34 的 main `74ea82842c240175d59a9d3b35b7479673900a41`，tree `d585cead3abfc90f1ebbb4ee163905cf0c767334`；起点工作区干净，新建本地分支 `yimingy72/http-ir-nuclei-file-inventory`。本轮没有推送、开 PR、发布或部署；最终 head/tree 随交接回报，可用 `git rev-parse HEAD HEAD^{tree}` 核实。代码/测试文件的实际验证 SHA 见 `validation.json`。

沿用 `cmd/http-fp-incremental`、`Container`、分域 `ID`、严格 JSON 和原子文件写入；新增 `shen-http-fp-file-inventory-v1` 旁路清单。固定范围与第一阶段相同：`http/technologies`、`http/exposed-panels` 的 `.yaml/.yml`，以及根 `LICENSE.md` 的摘要。只流式计算原字节 SHA，不解码模板，不提取请求、匹配器或载荷，不产生程序、绑定、任务单元或执行资格；原 `cmd/http-fp-offline` 及五源转换代码没有修改。

```sh
go build -o "$HTTP_IR_BINARY" ./cmd/http-fp-incremental
"$HTTP_IR_BINARY" --nuclei-root "$SAVED_NUCLEI_ROOT" \
  --nuclei-revision unverified-local-directory --out "$FIRST_OUTPUT"
"$HTTP_IR_BINARY" --nuclei-root "$SAVED_NUCLEI_ROOT" \
  --nuclei-revision unverified-local-directory \
  --previous-files "$FIRST_OUTPUT/file-inventory.json" --out "$NEXT_OUTPUT"
```

输出 `file-inventory.json` 和 `summary.json`。也可在原 `--bundle --cache [--wapp --wapp-revision]` 调用上附加上述 Nuclei 参数；文件统计单列 `file_inventory`，原 `snapshot.json`/Stage 与五源计数不混入 Nuclei。`--previous-files` 独立于五源 `--previous`；不提供 Nuclei 参数就保持原调用和输出。

目录身份包括来源、仓库、相对路径、原字节 SHA、显式来源版本和许可 SHA；路径 lineage 不随这些内容变化。修改/删除行保留完整旧记录，修改后指向新 ID，旧快照由 previous ID 关联且不覆写。所有文件目录记录均为 `catalog_only/pending_review`，这是文件清单状态，不改写第一阶段对模板的 equivalent/retained/catalog-only/rejected 分类。来源版本是调用者提供的标签，并非本工具验证过的上游 commit。许可摘要记录来源，不授予再分发许可。

每次仍读取并散列全部当前范围内文件和许可证；不信任 mtime 来跳过散列。未变化记录逐字段复用，只为新增/变更文件生成新目录记录；整个新清单及 change 行仍会序列化。`files_read/files_hashed/bytes_hashed` 只计模板文件内容，许可另计；目录遍历、stat、旧清单读取与快照写入不冒充节省。缺目录、缺许可、符号链接、超限或无效旧清单均返回错误，不生成候选清单；输出目录必须全新，没有自动切换的有效清单指针。

| 正常 CLI 合成场景 | 当前文件 | 新增/修改/删除/未变化 | 新建/复用记录 | 读并散列文件 |
| --- | ---: | --- | --- | ---: |
| 首次 | 3 | 3/0/0/0 | 3/0 | 3 |
| 相同输入 | 3 | 0/0/0/3 | 0/3 | 3 |
| 一个文件变化 | 3 | 0/1/0/2 | 1/2 | 3 |
| 增加 | 4 | 1/0/0/3 | 1/3 | 4 |
| 删除 | 3 | 0/0/1/3 | 0/3 | 3 |
| 来源版本变化 | 3 | 0/3/0/0 | 3/0 | 3 |
| 许可变化 | 3 | 0/3/0/0 | 3/0 | 3 |
| 失败恢复后重试 | 3 | 0/0/0/3 | 0/3 | 3 |

每次成功另读/散列一个许可文件。8 次合成导入 exit 0；缺许可、符号链接、覆盖已有输出 3 个负例均预期 exit 1，旧清单 SHA 不变。fixture 包含空文件和非 YAML 字节，证明文件模式不进行语义解析；不算真实模板转换或匹配样本。

对第一阶段保存资料只做了一次真实文件盘点：2,778 条，读取/散列 2,778 文件、14,837,156 字节，另有 LICENSE 1,079 字节；首次新建 2,778 目录记录。与原 Stage 的 2,778 条逐路径核对 SHA、来源版本和许可，增删及 provenance 差异均为 0。原 Stage SHA 为 `941c3b224de806e941aba891cba2e270023922f3088f096c001b826f921401a7`；原分类 186 equivalent、347 retained、2,244 catalog-only、1 rejected 保留在原 IR。新清单 SHA 为 `cf9283c020c18ba221349a20848fa37735598381a6242f67696284bcb452449c`，没有扩大到其他 Nuclei 目录。

必要验证均使用协调方同一 `flock --exclusive "$HTTP_IR_VALIDATION_LOCK"`，构建、定向测试、文件导入和五源兼容检查顺序执行，导入计量未叠加这些进程。Go 1.25.0、GOPROXY=off、GOMAXPROCS=2；该锁仅协调这些工作，不证明整机独占。定向命令 exit 0，无 skip，共 3 个顶层测试：

```sh
go test ./internal/httpfpir ./cmd/http-fp-incremental \
  -run 'TestNucleiFileInventory|TestTwoLocalImportsAndImmutableOutputs' -count=1 -v
```

一次普通五源 CLI 沿用已验证输入及复制到自己输出目录的缓存，使用 `--previous --write-stage`，不启用 `--verify-full`。27,516 条：adapter=0、复用=27,515、既有 Goby 拒绝的准入重评=1、FullVerificationCalls=0，仍 blocked_by_rejection=true。完整 Stage 与审定旧五源 Stage 逐字节相同（SHA `88ce5e269547ea37a580cd9b3478fb0bd5fd25e4a84edd41630da178a008bf85`）；只规范化此次未执行的全量 oracle 计数及其派生 snapshot ID 后，整个 snapshot 字节也相同。小型组合调用另外验证附加文件盘点时原 snapshot/Stage 字节不变。这不是本次重新跑了全量五源转换。

原始资料和工作区外证据只读；自己的完整命令、退出码、脚本、快照、摘要在忽略目录 `verification/http-ir-nuclei-files/`。五源 CLI exit 0 后，首份核对脚本因本机 Python 无 `hashlib.file_digest` 而 exit 1；原脚本/日志保留，改用分块 SHA 的只读核对 exit 0，没有重跑导入。精简汇总 `validation.json` 可核对所有分母和产物 SHA。

按本轮必要验证范围，未重跑全库转换/语义矩阵、全模块或定向 race、PG、浏览器、扫描工具、基准；没有速度、内存或在线召回收益声明。没有生产更新服务、调度、PoC、网络或模板执行；未知和变更目录项均待审核。仅交本地候选供独立代码复审；运行时导入、执行资格、来源版本真实性核验和持久化服务接入仍属后续工作。
