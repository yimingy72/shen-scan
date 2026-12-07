# HTTP 被动规则逐条增量导入（离线 shadow）

开发基线为 `ac3dc49a84a5fcdb1738065e97f9467b248b60bd`，tree 为 `e903c4e8e850fd0eb2b80d85e615934334b1aa55`；独立分支为 `yimingy72/http-ir-incremental-shadow`。该提交是离线格式候选，不代表已通过独立复核的最终契约。第一阶段来源绑定、证据视图、JSON 解析、匹配器和对拍的修复仍由原作者整合；本分支只新增文件，没有修改它们或任何线上更新入口。

本次实现可独立运行的本地导入、逐条转换缓存和审核账本。旧保存的 fingerprint bundle 可以直接生成第一份完整快照，无需数据库或已有 IR 快照。支持 bundle 的 Fingers HTTP、FPHub、EHole、Goby，以及显式提供版本与 license 的本地 Wapp 文件；主动能力只保留为来源元数据，未运行请求、主动模板、Nuclei、漏洞 PoC、扫描或云操作。没有生产执行、数据库发布、默认指针、CAS、回滚 API、在途任务迁移或运行时索引。

复现时 Go 必须已在 PATH，输入路径通过环境变量传入：

```sh
python3 tools/http_ir_incremental_validate.py \
  --bundle "$HTTP_FP_BUNDLE" \
  --wapp "$WAPP_CORPUS/fingerprints_data.json" \
  --wapp-revision v0.2.96 \
  --out verification/http-ir-incremental
```

bundle 复用现有保存的 `--prepare-bundle` 输出；若只有仓库旧资源，可以通过已有 `TestHTTPIRPrepare` 生成（该步骤包含全量旧准备及第一阶段转换，不属于增量成本）：

```sh
HTTP_IR_REPORT_DIR="$PWD/verification/http-ir-input" \
  go -C cmd/fingerprint-worker test -p 1 -count=1 \
  -run '^TestHTTPIRPrepare$' -v .
```

第二次运行验证脚本须选一个新的 `--out`，每个审核运行独占一个新目录。脚本串行运行小规模状态/CLI race 测试、真实保存的四源 corpus 矩阵（非 race）、构建，以及两次 CLI 导入。每次 CLI 都额外启用 `--verify-full`，逐条重新调用真实 `Convert`，要求缓存产物与全量产物（含状态、原因、完整 program 与依赖 key）逐字节相同；这些 oracle 调用单独记在 `FullVerificationCalls`，不混入增量路径的 `AdapterCalls`。四源首次快照还与现有 `ConvertBundle` 的完整 Stage 比较，包含 source item、program、binding、unit、exact bytes、输出计划与重复来源标注。

单独使用入口：

```sh
go run ./cmd/http-fp-incremental \
  --bundle "$HTTP_FP_BUNDLE" --cache verification/http-ir-cache \
  --out verification/http-ir-first
go run ./cmd/http-fp-incremental \
  --bundle "$HTTP_FP_BUNDLE" --cache verification/http-ir-cache \
  --previous verification/http-ir-first/snapshot.json \
  --out verification/http-ir-second --verify-full
```

`snapshot.json` 自含来源条目及内容寻址产物，`summary.json` 提供计数与边界，`blobs/` 保存本次 exact 容器及 Wapp license。需保留历史输出目录以保留旧容器与 notice；缓存目录可以删除重建。源码文件、缓存和快照均有读取上限；写入先完成临时文件再 rename，不暴露半份文件。输出目录不可复用，没有任何可切换的默认指针。

逐条查看去向（理由从候选产物解析，不把失败藏在总数里）：

```sh
jq -r '. as $s | .records[] |
  [.lineage_id, .input.item.container.source, .input.item.upstream_id,
   .input.item.selector, .change, .action, .disposition,
   ($s.artifacts[.candidate_artifact_sha256].status // "retired"),
   ($s.artifacts[.candidate_artifact_sha256].reason // "")] | @tsv' \
  verification/http-ir-second/snapshot.json
```

## 身份、依赖和本地状态

`lineage_id` 是离线连续导入的条目身份，按 source/repository/path/原来源名或 ID 分组；不替换历史 `SourceItem.ID`、`UnitKey` 或结果 ID。先匹配 exact raw，再匹配 canonical 内容，最后为同名的剩余成员配对；原文和数组位置都保留。重排只重建 occurrence、原来源 selector 与旧 namespace 的映射，转换结果可复用。相同内容的重复 occurrence 各有 lineage/selector/旧单元，不会被去重删除。上游没有真正的逐成员 ID 时，同名多条修改会标记 `ambiguous_edit`；不能宣称精确恢复上游未提供的身份。匿名内容修改按删除/新增处理，不能把数组下标当稳定 ID。

缓存 key 包含 source identity、源类型/路径、exact/canonical item hash、已有准入状态、schema/canonicalization/adapter/profile/evidence view/regex/safety 和 Go 工具链版本、别名 hash、转换器/policy/selection epoch 以及逐条 overlay。Wapp 的 cats/implies/excludes/requires/requiresCategory、成员存在性和本地开关单独投影为依赖图 digest；图变更保守失效整个 Wapp 来源，其他来源不受影响，普通 Wapp matcher 修改只失效该条。这里冻结和失效图依赖，不新增图求值器。别名变动保守失效所有输入，尚未追求最小依赖 closure。

缓存保存 portable IR 和已验证状态，不保存 Go regexp 对象或 AC 自动机；复用仍会验证 digest、版本、来源语义和 `ValidateProgram` 的上下限/正则。缓存缺失、截断、未知字段、请求 key 或 digest 不符会重新转换。同 key 还必须与上份不可变快照的已验证 artifact hash 一致，即使有人给损坏程序重新计算缓存自身的 checksum 也不能蒙混复用。`--verify-full` 还会识别可解析但与真实转换器不同的缓存内容，绝不信任它并继续输出快照。它不是整库 O(1) 更新承诺，也没有证明运行时冷编译或全局索引构建被省略。

本地覆盖用 `--overlays <JSON>` 的完整对象，key 为 `lineage_id`，value 为 `content`（原始替换对象的 base64，`null` 表示不改正文）、`enabled`（可省略）、`deleted`（可省略）。未提供 `--overlays` 时继承上份快照；显式 `{}` 清除覆盖。正文与开关分开：开关覆盖不钉住上游正文，正文 custom 保留其来源观察并单独记录有效内容；上游删除仍保留显式 custom，deleted tombstone 不被导入重新开启。`pinned_enabled` 与上游退休冲突会展示并保持关闭；它也不能越过 rejected/catalog-only 准入。不同来源独立保存开关，不共享启停状态。

新候选 rejected 时，原文、完整诊断和候选产物仍在账本中；如有先前有效产物，会保留 `last_known_good` 的原来源 revision、原文、overlay、依赖 stamp 和 artifact hash。失败结果不写入可命中的缓存，下次会重试，重复失败仍保留同一份 last-good。整个 snapshot 明示 `blocked_by_rejection`，last-good 混合只供审核，不冒充新上游 revision 的成功发布。原有 Goby 拒绝项没有自动豁免，仍使 shadow 阻断；其重新检查不调用 adapter，也不冒充缓存损坏。完整 Stage 投影只允许无 overlay、无新增失败的当前来源集合；overlay/last-good 的状态必须从显式账本审核。

`Stats` 中 Added/Modified/Unchanged/Removed 是来源差异，Reordered 是 selector 改变，可与前者同时发生；DuplicateOccurrences 是原始重复 occurrence。Converted/Reused 是逐条实际处理或复用的次数（Converted 含拒绝重评/retained/catalog-only，不等于成功转换数），AdapterCalls 才是增量路径实际调用 `Convert` 的次数；Invalidated 记录依赖 key 变化，Rebuilt 单列已有效条目的缓存损坏/缺失修复，Retried 单列先前失败重试。最终状态应同时看候选 status 与 disposition，不能只看 converted 总数。

## 验证边界与后续整合

真实四源输入固定为 19,909 条（Fingers 8,727、FPHub 3,139、EHole 958、Goby 7,085），另可加入保存的 Wapp v0.2.96 的 7,607 个 app。corpus 变更矩阵使用真实 EHole 保存条目重新封装 gzip，再经原 catalog 重建身份和单元；有意修改/失败的候选属于本地测试 revision。检查两次相同输入、单条修改/删除/新增重复、全数组反序、版本/别名/policy/selection 失效、本地修订、失败重试和坏缓存重建。每个场景均核对全量转换内容。运行产物在忽略目录；可提交计数在本目录汇总 JSON。

四源输入包 SHA256 为 `8a01e3b419b33a7c0350931d1c90d4a02a6defe7ecdfd6b508db4a523c765363`，首次完整 Stage 与原 `ConvertBundle` 无差异。实测计数如下，完整字段见 `corpus-scenarios.json`（每行均另有全量 oracle 调用，不计入下表的增量 adapter 调用）：

| 场景 | 输入条目 | 增量 adapter 调用 | 复用条目 | 依赖失效/重建/保留 |
| --- | ---: | ---: | ---: | --- |
| 四源旧数据首次导入 | 19,909 | 15,533 | 4,375 | 1 条旧 Goby 拒绝，仅重评准入 |
| 同输入第二次 | 19,909 | 0 | 19,908 | 同一拒绝重评 1 条；无有效项重建 |
| EHole 单条修改 | 958 | 1 | 957 | 失效 1 |
| EHole 删除首条 | 957 | 0 | 957 | 退休 1；957 个新 selector |
| EHole 反序 | 958 | 0 | 958 | 重排 958 |
| EHole 新增相同内容 occurrence | 959 | 0 | 959 | 新增 1，重复标注 1 |
| converter/alias/policy/selection 各自变更 | 每次 958 | 每次 958 | 0 | 每次失效 958 |
| 本地正文修改/同修改再次导入 | 每次 958 | 1 / 0 | 957 / 958 | 首次失效 1 |
| 新候选失败/重复失败 | 每次 958 | 每次 1 | 每次 957 | 每次保留 last-good 1 |
| 一个损坏缓存、一个缺失缓存 | 958 | 2 | 956 | 重建 2，产物内容不变 |

含 Wapp 的两次 CLI 均以最终实现通过：27,516 条输入，首次增量 adapter 调用 23,140、复用 4,375；第二次调用 0、复用 27,515、重评原 Goby 拒绝 1。每次另有 27,515 次全量 oracle 调用，两份原始快照与汇总均保留。canonical 原文重复共 4,376 个，其中一个 Wapp 相同对象有不同 app 身份，不将其输出绑定合并为同一条目。逐项状态、快照 digest 和编译 stamp 见 `validation.json`。

验证执行顺序单独说明：上述 15 个真实 corpus 场景先通过，随后补强了“缓存必须匹配上份已验证 artifact hash”和 Go 工具链 stamp；补强后的定向 race 与两次 CLI 全量核对均通过。冻结代码的 corpus 矩阵补跑已启动，但协调者为第一阶段格式修复对照安排独占窗口，要求保留结果并暂停重验证；该重复进程已明确终止退出，退出码 1 / `signal: terminated` 属于主动停止，不记作通过或发现的功能错误。当前未再启动重验证，完整日志保留在忽略目录；冻结代码矩阵及最终审定格式的重放待协调方安排。

已运行的精确命令和退出码以验证脚本输出的 `checks.json`、stdout/stderr 和对应汇总为准。小规模状态和 CLI 运行 race；真实 corpus 矩阵单独非 race。**未运行**根与两个独立 module 的完整 `go test -race ./...`、PG/数据库发布/事务并发、真实浏览器/Obscura/隔离、外部工具、主动模板、PoC、真实扫描、`bench/run_benchmark.sh` 和 `bench/diff_baseline.go`。没有独占性能窗口，没有吞吐、CPU 加速、RSS/PSS、峰值或数据库写入收益声明；计数只是正确性观察。离线路径没有 transport，本次目标请求为 0。

合入前必须以独立复核通过的第一阶段格式版本重放该矩阵和完整 Stage 核对，并继承其已修正的来源绑定/解析与语义契约。后续接数据库时还需 immutable raw/notice store、发布失败保持旧 active、expected-generation CAS、overlay 事务一致性、默认指针与历史任务冻结、旧 artifact 保留/回滚/GC。缓存 epoch 只用于强制失效，不是可选执行策略，也不授权新来源能力；不要把本次 shadow 快照接到线上加载入口。完整 race、PG 和独占 benchmark Gate 仍由协调方安排，本次交付不能替代那些 Gate。

最终格式修复必须提升真实 adapter/契约版本，或显式使用对应审定提交的 `--converter-epoch`，避免旧候选缓存跨未声明的转换器变化复用。全量解码失败会直接终止本次导入并保留旧快照，不能把解析失败当作空库或删除。当前自含 JSON 快照继承 96 MiB / 100,000 条（含退休历史）的上限；没有自动 GC 或持久化存储体积收益声明。
