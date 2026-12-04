# 工作项47：结果页 StrictMode 局部修订

本修订从精确 `961a0b88018a18ddf7c1bea452e6668b7d61e566` / tree `c22aa9f0de38408499354bb5db9165114e86e6b4` 建独立分支 `yimingy72/results-terminal-refresh-strictmode-fix`，未改写原候选。产品与持久回归提交为 `4116a8d20605e2f80ddac926c27ab587d81b2b6a` / tree `d9a6e20c91c5fdee65d654f3a63523be945e0bd7`；父提交仍为961。本报告后续作为独立文档提交，最终身份、父链、逐文件清单见本机交付清单。

HTTPS独立候选保持 `f87dfc0543dd8f9b4c4564e21d586c486f7f38bb` / tree `c8f5b6078e619a8e54e5804ecd494a4c25533c38`，已先行handoff，未与本UI分支合并。作者实际配置继续为 Codex / `gpt-6.1-sol` / `max`；没有子代理、push、PR、merge、部署、生产连接或公网扫描。

## 发现与最小修复

独立审核原件只读使用：`/var/lib/orca/orca/workspaces/shen-scan/results-terminal-refresh-review/review-evidence/results-terminal-refresh/REPORT.md` 及 `strict-page-probe.mjs`。本机首先在精确961、尚未改产品时重现同一P2：running先读父行，切目标视图卸载HTTP，在10秒新鲜缓存窗口内将summary改为completed，再进HTTP并等待11.5秒；最终仍为旧父行。相同交互的原生产构建对照通过，因此本报告只确认开发 StrictMode 缺口，不称为已经证实的生产回归。

仅修改 `web/src/Results.tsx` 的局部 `useResultLoad` effect。旧代码先把 `{path,polling}` 写入ref再reload，StrictMode清理通过既有 `useLoad` 取消该请求，第二次setup却被ref永久去重。现在将读/写标记和补读放入同一个微任务，并由该次effect cleanup取消未执行的微任务；被清理的setup不留下“已刷新”标记，存活的setup仍通过原reload执行一次补读。标记在开始reload时提交，不等待成功，因此503不会自动循环重试。

终态间隔仍为0；未更改共享 `useLoad`、AbortController、sequence、API缓存隔离、认证、父ID、历史原文、提示或截图逻辑。没有关闭StrictMode、导出私有hook、伪造effect，也没有新依赖或产品抽象。全部后端、第三方SDK与HTTPS产品改动均不在本分支差异内。

相邻 `strict-page-probe.mjs` 是持久真实页面回归，保留运行脚本快照及SHA，支持新鲜终态缓存重入和 `--initial-terminal` 未缓存终态初进；默认真实Vite/main.tsx，`--production` 使用实际构建产物。测试复用已有fixture和依赖，输出必须用新目录，不覆盖原件。

## 真实页面、构建和回归

本机完整原件目录：`/var/lib/orca/orca/workspaces/shen-scan/scan-strategy-tail-fix/.cache/results-terminal-refresh-strictmode/`。各场景保留 results、DOM、截图、请求及cleanup；`commands.jsonl` 记录精确命令、cwd、UTC、环境和退出码，同名stdout/stderr为原输出。

| 检查 | exit | 结果 |
| --- | ---: | --- |
| `strict-baseline-development` | 1 | 预期旧失败：父行1、子行0、完成标签0；终态请求被浏览器取消 |
| `strict-baseline-production` | 0 | 原961生产对照：父行0、子行1、完成标签1、最终读取1 |
| `strict-candidate-development` | 0 | 修订真实开发重入：父行0、子行1、终态服务端请求1、浏览器完成1 |
| `strict-candidate-development-repeat` | 0 | 独立重复同上，无pageerror，等待11.5秒无永久轮询 |
| `strict-candidate-initial` | 0 | 未缓存终态初进：子行1、浏览器有效完成1，无新增有效补读 |
| `ui-candidate-build` | 1 | 仅未取得共享锁，构建未执行；不计产品失败或通过 |
| `ui-candidate-build-verified` | 0 | 实际 `npm run build`，含 `tsc --noEmit`、Vite及压缩 |
| `api-client-tests` | 0 | 既有 `npm test`：9 passed、0 failed、0 skipped |
| `strict-candidate-production` | 0 | 新实际生产产物同交互通过：子行1、最终请求/完成均1 |
| `candidate-production-matrix` | 0 | 原14场景单轮14 passed、0 failed、无pageerror |
| `candidate-history-detail` | 0 | 父原ID/原文与历史提示保持，重开使用子ID，缩略图/详情真实解码 |

未缓存终态开发初进中，原共享 `useLoad` 的 StrictMode回放使服务端见到2次HTTP请求，其中一次为 `net::ERR_ABORTED`，浏览器 `requestfinished` 只有1次且DOM只显示最终子行。本报告没有把这两次服务端请求隐去或称作线上只有一次网络请求；生产矩阵的未缓存普通HTTP初进仍精确断言服务端只读1次。开发缓存重入的两次运行均只有1次终态服务端请求和1次完成，且超过10秒后不再补读。

14项生产矩阵包括：EOF并存、failed空结果、cancelled未完成、browser partial、终态旧在途响应、切run、查询/分页取消、新鲜缓存终态重入、503等待显式重试（11秒无自动循环）、未缓存终态普通HTTP、展开目标HTTP/端口补读、退出重登和401同令牌重登。旧响应取消与身份隔离断言未被删改；原失败/partial/EOF没有改报成功。

另使用既有真实页面主路径工具核查打开的历史父详情：原父ID/原阶段说明保持，完成后明确提示历史记录；关闭并重开才请求列表返回的子ID，缩略图和详情图必须 `complete && naturalWidth>0`。结果另在 `candidate-history/` 与同名命令记录中封存。

## 版本、产物与证据来源

使用现有 Node22.23.5、Chrome158.0.8127.107、Playwright Core1.56.1、React19.3.1，Chrome sandbox开启，没有 `--no-sandbox`。没有安装依赖、修改package/lock或更新SDK。构建与ApiClient测试以非阻塞 `flock --close /tmp/shen-scan-heavy-build.lock` 串行取得时段，遇占用立即退出；没有等待占用者或停止其他worker。环境保留 `GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB`。

旧生产对照复用已保全的精确961产物，先逐项核对原22个路径SHA，见 `baseline-dist-identity.json`；旧dist随后仅移入自有 `original-dist/`，未覆盖或清理。新产物由本工作区4116a8d源码实际构建，所有src、构建输入和22个产物摘要保存在 `candidate-build-identity.json`；没有把旧dist当新候选测试。原 `platform-auth-api/api.js` 编译产物另存备份，测试后SHA保持相同。

首次封存审计exit1：脚本错误地对所有cleanup字段断言true，把生产模式正确的 `vite_closed=false`（未创建Vite）当成未清理。旧脚本和失败说明保留于 `final-audit-v1.py`、`final-audit-v1-failure.txt`；仅修正元数据断言为检查实际创建的context/browser/fixture，并核对Vite标记与开发模式一致，没有重跑或改写页面结果。

Results.tsx新SHA256为 `58959564e7af0dcb37acb610703be01776be4f9479ba0179fdda30657b6ce500`，旧961为 `0f113b28b39af0252e23a9fbc29bcb7668a2aa9a3471a47107d8fd8e12f0f679`；main.tsx和ui.tsx摘要保持不变。第一个候选开发运行完成后只给持久探针补了自快照/版本元数据和注释，交互与产品源码未变；最后的开发重复、初进与生产对照均运行固定4116a8d探针，记录 `probe_sha256`。

原构建chunk大小提示仍在stdout/stderr中，没有改阈值或称构建无告警。截图已查看，本机CJK字体缺失仍可见方框；中文语义以真实DOM/locator证明，不声称验收中文字体视觉或真实生产截图内容。fixture的1×1 PNG只验证图像解码/ID合同。

## 保全、清理与边界

切分支前工作树干净，HTTPS固定提交与原961对象/tree核对一致。1855个既有HTTPS/旧UI缓存/独立reviewer文件逐SHA清单在 `preserved.json`，包括原失败及原报告；最终变化/丢失复核、受保护引用、源码/产物、进程/监听清理和两个候选身份在本机 `DELIVERY.json`。新工具/报告与输出独立另存，原reviewer目录只读。原service/HTTP分支与其调查材料继续保全。

开发与生产页面均为真实前端配自有loopback合成Control API和PNG；context只放行自己的origin。没有真实Control/PG、Agent/helper、扫描浏览器或目标网络，不能称生产E2E或全段性能验收。所有自有context/browser/fixture/Vite watcher均关闭，未停止别人进程；UI阶段没有再次启动Go构建或PG。没有恢复已回收旧地址、改变生产run/节点/guard/额度或处理调度公平性。

下一步由同一独立reviewer复核新的固定UI候选；本报告不授权发布。HTTPS报告和固定分支已先独立交接，本UI交付不延迟其审核，也不合并两个分支。
