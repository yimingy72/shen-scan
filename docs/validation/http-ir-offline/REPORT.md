# HTTP 指纹离线契约第一阶段

本分支交付第一阶段的离线暂存契约、来源适配、证据视图与新旧逻辑差分工具，并修正 ac3dc49 独立审核的 B1–B5。没有生产入口切换、数据库迁移、发布指针、请求调度接入或额外兼容执行授权；仍需原审核人复核及后续阶段 Gate。没有性能收益声明。

## 固定基线与复核入口

- 评审基线与实际分支起点均为 `9338281fc501eb1b3e0d796dcec04da0afcf3c85`，tree `a9b4236dc9eccaf8aadde96d5bdf90f899e92f43`；分支 `yimingy72/http-ir-offline-contract`，启动时工作区干净。没有把其他四路未合入修复当作基线。
- `internal/httpfpir/`：版本化离线数据、验证、六源适配和有限本地求值器；`cmd/http-fp-offline/`：只读取本地输入并输出暂存文件。Agent、Control、两个 helper 的生产代码均未引用新包。
- `tools/http_ir_validate.py`：串行保存实际命令、stdout、stderr、退出码、覆盖与差分；默认输出到忽略的 `verification/http-ir-offline/`。运行产物和原始外部导出不提交。
- 本目录 `coverage.json`、`worker-parity.json`、`nuclei-parity.json`、`wapp-parity.json`、`export-gaps.json` 为可提交的汇总证据；完整逐条状态、原始来源切片、program/binding/unit 映射和内容寻址 blobs 在 `stage.json` 及 `blobs/` 中，可按脚本重建。

复现（Go 必须在 PATH；三个输入路径通过标准环境变量传入）：

```sh
python3 tools/http_ir_validate.py \
  --wapp "$WAPP_CORPUS/fingerprints_data.json" \
  --nuclei-root "$NUCLEI_TEMPLATES" \
  --export "$HTTP_EXPORT"
```

`WAPP_CORPUS` 指 go.mod 锁定的 wappalyzergo v0.2.96 module 目录；`NUCLEI_TEMPLATES` 指本地完整 nuclei-templates 根目录；`HTTP_EXPORT` 为用户提供的真实结果导出。外部导出只做缺口统计，不进入 matcher。单独转换可运行 `go run ./cmd/http-fp-offline --help`，输入 bundle 是现有 `--prepare-bundle` 生成的完整包；脚本的 prepare 步骤复用同一准备逻辑。

## 契约与保持不变的身份

schema 为 `shen-http-fp-ir-v1`，canonicalization 为 `json-struct-framed-v1`，adapter 为 `offline-adapters-v2`，语义 profile 为 `offline-baseline-9338281-v2`，evidence view 为 `http-offline-views-v2`。旧 v1 暂存物保持在原提交和原审核目录，不能按修正后的视图静默重解释；须从原字节重建 v2。这些名称不能冒充 `web-full-v2` 的生产执行能力，既有运行期 manifest、规则版本输出与结果身份不变。

Program 只保存有序本地匹配、捕获和来源视图语义；Binding 保存独立来源 occurrence、显示名及原始输出计划，包括版本/focus/tags/vendor/product/confidence/依赖元数据。程序可被多个输出绑定引用；不把不同产品或近似规则合并。Program/Binding/SourceItem 使用各自 domain 加长度分帧的 SHA256；固定 struct 字段顺序、JSON map lexical 顺序、数组原顺序、显式缺省，二进制字段 base64。没有 regex/逻辑等价归一化。

SourceItem 同时保留压缩容器 SHA、解码容器 SHA、exact item bytes SHA、canonical SHA、repository/revision/path/selector；Wapp app key 用转义 JSON pointer，数组保留 occurrence。原字节通过 blobs 与 item.Raw 双向回溯；canonical hash 不冒充原字节 hash。相似项只复用既有目录标注。aliases 独立冻结 SHA，不新建产品归一化体系，也不读取 alias 的 PoC 字段开启任何执行。

Fingers/Hub/EHole/Goby 的 UnitKey、StableRecordID、两种 frozen manifest 保持现有投影；Nuclei 沿用现有来源 converter 的规则 ID 和 `nuclei:<id>:<sha>` 结果 ID。Wapp 原本没有 bundle checkpoint UnitKey，新增的 reference 标明 `offline-reference-no-legacy-checkpoint`，不会拿它替换历史结果或进度。未改 `CompletedRuleIDs`、旧单元、原版本输出或来源归属。

Stage 明确包含全部拒绝/保留条目，但仅 equivalent 条目可拥有 Program/Binding；校验检查版本、原字节/canonical/程序/绑定 digest、重复 key、未知字段、引用完整性及原输出元数据。StrictJSON 现按声明类型的精确 JSON key 递归校验，拒绝大小写/Unicode 折叠别名和字段覆盖；map 数据 key、原始 source RawMessage 保留自身开放语义，仍拒绝重复 key。它没有生产 publication API，失败项不能流入生产版本。仍有 active/browser 能力的源单元另列 retained_capabilities：本阶段只转换本地响应 matcher，不替换这些单元的主动或浏览器计划。

## 六源账本与分母

分母是 **30,294 个原始来源 occurrence**，不是产品数或去重程序数；另有原 bundle 的 39 条 aliases，独立冻结且不当作检测规则。实际产物保留 30,294 个 source unit、19,089 个 binding、15,073 个 distinct program，见 artifacts.json；这些数量不等于内存/吞吐收益。表中“等价”只指本阶段明确定义的本地匹配子集可表达、且已通过本报告有限语料对拍，不表示已上线迁移，也不表示任意未来上游版本受支持。

| 来源 | 原始条目 | equivalent | retained_legacy | catalog_only | rejected |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fingers HTTP | 8,727 | 7,614 | 1,113 | 0 | 0 |
| FPHub HTTP | 3,139 | 3,133 | 6 | 0 | 0 |
| EHole | 958 | 958 | 0 | 0 | 0 |
| Goby | 7,085 | 7,083 | 1 | 0 | 1 |
| Wappalyzer v0.2.96 | 7,607 | 115 | 6,855 | 637 | 0 |
| Nuclei 本地 HTTP 两目录 | 2,778 | 186 | 347 | 2,244 | 1 |
| 总计 | 30,294 | 19,089 | 8,322 | 2,881 | 2 |

既有可执行/可按配置选择的来源单元共 27,411 个，均有“本地 matcher 等价转换或保持旧执行”的明确去向；剩余 2,881 条仅目录、2 条拒绝。该能力账本不等于当前启用规则清单：例如来源 Nuclei 默认仍禁用，浏览器仍需显式配置。表中转换计数保留重复 occurrence；结果对拍另按旧 result ID 去重，两个分母不可互换。

- Fingers：无路径 payload、无 favicon/cert/独立版本 fallback/哈希等复杂策略的本地 word 与 RE2 regex，保留顺序和首个 rule 的捕获/输出；其余保留旧处理。没有为了 passive 补发 TLS 或图标请求。
- Hub：保留原 GET 路径作用域、matcher 间与内部默认 AND/OR、case、negative、status 集合 OR、word/RE2 regex/favicon；状态、多请求、输出 extractor、binary/encoding/DSL/兼容语义保留原实现。
- EHole：当前 keyword/regular/title/favicon 子集全部表达；regex 不 lower 源表达式，title 来自真实 HTML title，favicon OR 保留多个产品与逐 icon 输出次数。
- Goby：有效布尔逻辑、is_equal=false 与双重否定；保留 rdp-inside-word candidate 及独立同产品支持。原第 7,084 索引拒绝继续拒绝；一条超过 AST 深度限制的有效规则显式 retained，未删原单元。
- Wapp：只转换无额外字段信号、无 metadata/rewrite 的单 header 正则，默认 confidence 100、无版本；4,273 条含 JS/DOM 的 app 及其静态共信号全部保持原有通道。其余 tokenizer、多信号/版本/置信累加/implies 等保留；637 条在固定实现中没有可执行静态或浏览器信号（scripts/CSS/描述字段）仅目录，不把它们计为已迁移。
- Nuclei：目录范围仅 `http/technologies` 与 `http/exposed-panels`，不代表外部全库。使用已有 ConvertNuclei 的 CatalogOnly 标记、ClassifyNucleiPurpose 与 AnalyzeNucleiFingerprint；CatalogOnly 即使语法可表达也不能被提升。只转换单 request、单 path、可重用 GET、无额外执行选项/提取器的匹配；其余已准入者保留完整单元。该本地目录没有可核验的 Git 元数据，因此 upstream revision 明示 unverified，逐文件 SHA 与 archive digest 已冻结，不能宣称某个未验证 upstream commit。

Wapp exact 文件 SHA256 固定为 `349c5bd2daf5cb3cbdf96c814bfc8caa14af1ffd81aaaee4f4c6e9361409fdcc`，CLI 拒绝其他字节却自称该 profile 的输入。来源 notices 通过原来源引用或 license blob 保留，没有给独立数据库套一份 blanket MIT。

## 证据与对拍边界

Evidence 的各 part 是可保留任意字节的显式视图，缺 key 与存在但为空分开；必需 body/raw/header/title/status 视图缺失现返回 Unknown 和具体 view 名，不能通过 OR 短路或 negative 变成正常阴性/阳性。完整空字节必须显式提供；确认不存在的 Wapp header、无可用 icon 事件仍按旧可选 resolver miss 处理。full/partial 与版本错配返回 typed outcome。原响应包不是 wire packet：native 视图复用固定 SDK UTF8Convert 后整体 lower，EHole/Goby 使用既有 reconstructed raw，Hub 的 canonical headers 单独保留大小写和 CRLF，`all=body+headers` 不附加分隔符。Nuclei 另用 `nuclei.*` 视图及 `neutron-http-replay-v1` 语义，严格复现旧 fingerprintReplay 删除 Content-Encoding/Transfer-Encoding/Content-Length、固定 HTTP/1.1、规范 header block 的行为；Hub 保留原 header，不再共用投影。没有修改旧生产 replay，也没有放宽 source admission。

Hub passive 按“无 icon、逐个关联 icon”求值；外部填入的 aggregate hash 字符串不能冒充 passive icon 事件。主动聚合仍是旧能力。根回归比较逐个与显式集合语义、缺失/空值/负向、二进制序列化、regex escape、严格字段与共享 program 的两个来源绑定；worker 合成对拍还覆盖版本捕获、首个 matcher、focus/tags、title、alias 冲突、相同 favicon 多产品/重复 icon、Goby 双重否定与候选独立支持。

worker 使用已有完整 corpus 的真实旧匹配器作 oracle，复用其输出构造器与 alias 投影；新的 truth/捕获/首条选择/candidate 来自 IR。Hub/Neutron regex 现保留所有 occurrence 中的首个非空 snippet，Fingers 仍按第一个 submatch 的首 capture，未改变两者输出策略。输出计划元数据来自原字节，逐字段比较完整 `webevidence.Match`（含 evidence JSON），不只比产品集合。来源原始匹配器依旧是被对照方，不作为“新内核提速”的证据。

| 对拍 | 分母 | 正向/输出检查 | 差异 |
| --- | --- | --- | ---: |
| 四源完整 corpus | 12 份完整合成响应 × 14,968 个 distinct legacy result IDs = 179,616 次匹配判定 | 每份输入所有命中逐字段比对，未命中也计入判定分母 | 0 |
| Nuclei 转换子集 | 186 个原单元 × 6 份按原 path 展开的完整合成响应 = 1,116 次成对判定；其中 930 为原生成语料，186 为带编码/长度头的解码响应 | 双方完整 frame/Match、IR outcome 与来源视图逐输入保存，包括全部阴性；实际命中数见 nuclei-parity 汇总 | 0 |
| Wapp 转换子集 | 115 个原 app × 5 个 header 输入 = 575 次成对判定，missing-header 两边实际执行 | regex witness、大写、空值、缺失；完整旧 map、新 map/outcome、metadata、单信号 confidence/version 逐输入保存 | 0 |

四源每份样本的 distinct result 分母为 Fingers 3,795、Hub 3,132、EHole 958、Goby 7,083。固定 12 个输入实际只有 38 个命中输出、6 个 distinct result IDs（Fingers 2、Hub 1、Goby 3；EHole 0），179,578 个隐含阴性、0 个版本输出、5 个 candidate；不能把这个分母当作所有规则的正向覆盖或 primitive 调用次数。新单元账本仍保留全部 occurrence；结果发射仅保持旧实现原有 SourceHash 去重。新增独立形状回归的 99 次四源判定、24 次 Nuclei 判定、24 次响应 view 属性比较另计，不塞进上表分母。

计数更正：原 ac3dc49 所称 181,121 并非全部 paired，实际是 181,006 次成对结果判定加 115 次新侧 missing-header 单边断言；原 Nuclei/Wapp 汇总也没有逐输入完整输出，独立审核 B5 正确指出这些缺口。本次主表为 181,307 次成对判定、单边语义断言 0；Wapp 另有完整库 membership 辅助检查和四类 paired 字段检查，分别计数，不加进主分母。Wapp metadata 仅比较 cats IDs、description、website、icon、CPE；confidence 与固定 ParsePattern 的单 header confidence 比较，不声称观察了 SDK 不暴露的多信号 aggregate confidence API。

完整 Nuclei/Wapp trace 位于重建输出目录中的同名 parity JSON，逐条包含 source/binding/program/result ID、source raw SHA、输入及其 SHA、双方完整输出与 equality。提交的汇总记录 trace 文件 SHA 和 record_count；可据此重建核对，未把原外部导出放入 trace。所有 witness 仍属合成语料，非独立线上抓包。

上述均为可复现的完整**合成/本地测试响应**，不是生产抓包。未对所有正则生成正向 witness，也未证明全部规则所有输入空间等价。复杂 retained 分支没有被算成新内核覆盖；Wapp 的 multi-confidence/version 与 typed DOM/JS 继续由原 `TestBrowserRules` 验证旧路径。

真实导出经过实读：items=44，43 条带错误，完整响应=0，样本缺口=44，真实记录回放=0；唯一不带错误的记录也只有摘要。统计工具只输出 SHA 和数量，导出原文、目标 IP/URL、账户与资源身份均不提交。

## 验证与未完成的发布 Gate

执行命令和退出码见 `checks.json`（完整重建产物）及本目录验证记录。通过项是根新增 package/CLI 的定向 race、fingerprint-worker 的离线与指定原有回归 race、web-probe 独立 module 的整个 browserfp 单元包 race；不是三个模块的 `go test -race ./...` 全绿声明。

明确未运行：根与两个独立 module 的完整 race suites、修改外第三方 module 的完整 tests、PG 集成、实际 Chrome/Obscura 采集与生产隔离、外部扫描工具、主动 HTTP 调度/真实目标扫描、`bench/run_benchmark.sh` 与 `bench/diff_baseline.go`。没有 benchmark 基线/候选性能对比，故不作 10x、20%、RSS/PSS、操作系统或整链路收益声明。脚本记录的共享宿主 wall 仅用于复现核对；未采集的 heap/RSS/峰值/CPU/请求 permit 计数均不能冒充零。

离线 matcher 的接口没有 transport，Nuclei oracle 仅使用固定 `fingerprintReplay`（未提供 URL 必须报错），所有本阶段对拍真实目标请求数为 0；这不等于完整生产 collector 不请求 favicon/TLS/browser 资源。

初稿多 path 转换失败已按仓库约定追加 `IMPOSSIBLE.md` 的 `HTTP-IR-MULTIPATH-SINGLE-REPLAY`，并回退为原单元；有确定性回归可复核。本轮 B1–B4 原版本失败也追加保留，原独立测试/报告/产物未修改，复验链与具体输出位置见 VERIFICATION.md。回滚本阶段只需移除未接入的包/CLI/测试，不改变任何历史任务。
