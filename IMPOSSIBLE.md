# 失败边界登记本

初始状态：**无失败实验记录**。以下是记录规范和未执行的模板占位，不代表已发生的失败或性能实验。

| 编号 | 日期 | 分支 / 目标 | 背景与假设 | 失败用例、实测数据、复现命令 | 真实硬边界与 KILL 原因 | 重跑 / 推翻前提 | 状态 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| TEMPLATE（占位，未执行） | YYYY-MM-DD | branch / measurable goal | context and hypothesis | exact case; measured values; portable command | physical / protocol / engine / model boundary; why KILL | changed prerequisite and required evidence | NOT RUN |
| FP-NUCLEI-1A | 2026-12-06 | exp/10x-fp-nuclei：SDK worker 冷作用域收益至少 20% | 同工具链、冻结模板、每个 attempt 使用独立代理 | 受控 32 模板/2 端点：SDK 冷执行 387 ms、121 MiB，CLI 379 ms、104 MiB；数据与复现说明见 experiments/fp-nuclei/README.md | SDK 冷作用域未达 20% 收益，驻留内存更高；同代理暖态收益不能直接跨 attempt 复用；已删除 SDK worker | 代理及编译配置的隔离模型改变后，重新验证跨 attempt 状态围栏、冷/暖耗时及 RSS | KILL |
| FP-GOBY-DENSE | 2026-12-06 | exp/10x-fp-nuclei：Goby 全特征索引冷作用域收益至少 20% | HTTP-only 加 FPHub 索引后，为全部 Goby 特征构建稠密自动机 | 同 80 页受控剖析：初始化加匹配 3.069→2.679 s，收益 12.7%，堆采样 215→448 MiB；方法与剖析命令见 experiments/fp-nuclei/README.md | 长特征扩大自动机与 GC 成本；冷作用域收益不足且内存翻倍，已删除稠密实现 | 改用有界前缀必要条件过滤，或在不同自动机存储结构上重验召回、冷耗时与 RSS | KILL |
| FP-HTTP-REQUEST-FLOOR | 2026-12-06 | exp/10x-fp-nuclei：官方指纹请求下降至少 70% | 83 个独立入口，无同请求身份的已有响应可复用，保持逐入口验证 | 原样 bench/run_benchmark.sh 与 diff_baseline.go：指纹 210→210、核心召回 100%；70% 降幅要求至多 63 次，但逐入口最少 83 次 | 仅消除额外请求最多下降 60.48%；相似页面不证明不同目标相同，不能以省略未知入口或放宽缓存身份达标 | 上游能提供相同请求身份的可信响应，或由独立裁判改变用例/指标；保持全部召回与安全门槛后重测 | KILL |
| FP-SOFT404-BODY-ONLY | 2026-12-06 | exp/10x-fp-nuclei：Soft-404 降误报且真实产品 PoC 零漏派 | R1 仅比较 body SHA，并以执行链中任意弱响应标记整个结果 | 独立审查 B1：同 body 的独有产品头被误降为 Candidate；本次真实 helper→PG→PoC 派生 18 场景全通过；命令与完整数据见 experiments/fp-nuclei/b1-fix.md | body 相同不能证明 header/extractor 等价；aggregate frame 不提供真实命中响应归因，原降级策略已移除 | 仅逐模板完整相关字段在两个控制中等价时降级；未知/多请求结果保守保留，后续仍需独立复验 | KILL |
| FP-POC-SOURCE-WRITEBACK | 2026-12-06 | exp/10x-fp-nuclei：来源响应复用与 PoC task/attempt 隔离 | PoC miss 后将新响应写入来源 HTTP 证据域并重算 15 s TTL | B2 真实 runPoC：三种 CLI 执行入口的跨 task/重试六场景均继承 old，累计仅 1 次上游请求；复现命令及修复验证见 experiments/fp-nuclei/b2-fix.md | 来源身份不能约束新的 PoC 执行，已删除网络回写；来源缓存仅接收经过验证的原始 HTTP 观察 | 如需执行内缓存，必须绑定当前 task/attempt 及执行生命周期，重验来源只读与跨执行隔离 | KILL |
| FP-NUCLEI-RELATIVE-PROBE | 2026-12-06 | exp/10x-fp-nuclei：相对工具路径保持领取资格且凭据隔离 | LookPath 可返回含目录相对路径，随后 Cmd.Dir 切到私有目录 | B3 旧源码 overlay：绝对路径通过，./nuclei-probe 的 original/batch 均 false；复现与验证见 experiments/fp-nuclei/b3-fix.md | exec 相对路径依赖子进程工作目录，旧探测方式已删除；先 Abs 再切换目录，保留净化环境 | 相对与绝对路径、私有目录和凭据 sentinel 同时通过；错误仍保守返回 false | KILL |

## 单条记录模板（未执行）

```text
编号：
日期：
分支 / 目标（含事前加速阈值）：
尝试背景与假设：
失败的具体验证用例：
实测数据（含单位、对照、环境与执行边界）：
复现命令（工具通过 PATH 或环境变量发现）：
真实物理 / 协议 / 引擎 / 模型硬边界：
KILL 原因：
后续重跑 / 推翻前提条件：
后续证据（只追加，不覆盖原始失败）：
```

## RENDER-CSS-001 — JS/DOM 禁用样式实验（KILL）

- 日期：2026-12-06。
- 分支：exp/10x-render-screenshot；轨道 2 Stage A 受控实验。
- 总体事前目标：渲染与截图 10x、峰值 RSS 和单图字节下降至少 70%、
  DOM/指纹一致率至少 98%；本子实验验证 JS/DOM-only 禁用 CSS 能否在保真前提下
  比保留 CSS 更快。此条不是对所有网页的数学不可能性声明。
- 背景：已省去截图、图片和字体，假设继续 Abort 样式表可减少加载和布局成本。
  两组采用相同冻结的完整 JS 规则、同一 100 响应 D+C 样本和显式 Chrome。
  样本为 30 JSON、30 空 404、36 同构静态页、两张 CSS 页和两张 SPA 页；
  60 项短路、40 项实际渲染，完整 JS 规则阻止不安全的全局值复用。
- 执行边界：Linux、2 vCPU、约 3.8 GiB RAM、非 root、GOMAXPROCS=1、
  context 上限一、已启动的受控本地进程。只测 helper 内阶段，未含启动、
  Agent/Control 上传和落库；RSS 是 50 ms 采样的原生浏览器树，未含 IPC。
  既有本地测试入口不等于生产 UID/firewall 隔离验证。

| 实测 | 保留 CSS | 禁用 CSS |
| --- | ---: | ---: |
| 总耗时 s | 16.166706 | 17.660442 |
| 新渲染项 P95 ms | 673.254 | 684.643 |
| 峰值原生浏览器树 RSS bytes | 872,816,640 | 874,217,472 |
| 实际渲染数 / 图片 bytes | 40 / 0 | 40 / 0 |
| 正向 DOM/SPA/JS 检查 | 44/44 | 44/44 |
| 准入调用数 | 6 | 2 |
| 未准入请求 | 0 | 0 |

禁用 CSS 本次反而慢 **9.24%**，也未降低峰值 RSS。44/44 仅证明这些有限的
正向检查，不能证明任意 CSSOM、布局属性、innerText 或布局依赖脚本保持等价。
浏览器建页、双采样和 JS 执行仍然存在，减少四次 CSS 请求并未获得预期收益。
这既是该受控样本的反例，也是禁止把 CSS 删除推广为无损通用优化的语义边界；
未把一次跑测解释为普遍性能定律。

### 复现方法（所有工具经 PATH 或变量发现）

样本和冻结规则在 cmd/web-probe-worker/render_matrix_test.go，显式设置既有
OBSCURA_TEST_LAUNCHER 本地靶场入口，Chrome 在 PATH。该入口名称沿用旧测试，
本实验选择的真实引擎为 Chrome 158.0.8127.107，web Go 为 1.26.0。

保留 CSS 的现行路径：

    cd cmd/web-probe-worker
    GOMAXPROCS=1 WEB_BROWSER_CONTEXTS=1 WEB_SCREENSHOT_ENGINE=chrome \
      RENDER_MATRIX_FULL_JS=1 RENDER_MATRIX_DOM_ONLY=1 \
      RENDER_MATRIX_OUTPUT="$CSS_KEEP_REPORT" \
      go test -p 1 -count=1 -run '^TestRenderEngineMatrix$' -v .

失败选项已从生产路径和 Agent 环境 allowlist 删除，不能直接设置旧变量就声称
复现。只在忽略目录生成 browser.go 的实验副本，在 Stylesheet 分支加回下列
被删除的门控，并用 Go -overlay 的 Replace 映射指向该副本；不得改生产默认、
目标/准入守卫或 UID/firewall preflight：

    case proto.NetworkResourceTypeStylesheet:
        if !input.Screenshot && os.Getenv("WEB_DOM_DISABLE_STYLES") == "1" {
            _ = (proto.FetchFailRequest{RequestID: e.RequestID,
                ErrorReason: proto.NetworkErrorReasonBlockedByClient}).Call(page)
            return
        }

再运行显式实验覆盖：

    GOMAXPROCS=1 WEB_BROWSER_CONTEXTS=1 WEB_SCREENSHOT_ENGINE=chrome \
      WEB_DOM_DISABLE_STYLES=1 RENDER_MATRIX_FULL_JS=1 RENDER_MATRIX_DOM_ONLY=1 \
      RENDER_MATRIX_OUTPUT="$CSS_DROP_REPORT" \
      go test -overlay "$CSS_EXPERIMENT_OVERLAY" -p 1 -count=1 \
      -run '^TestRenderEngineMatrix$' -v .

输出目录和 overlay 文件由操作者在忽略目录准备；执行后清理。原测试二进制
SHA256 为 edff05b7a9b3c674bf396e7fe28dc9d4759184df163062f16dbd513dd688cd71，
测量早于移除门控。实际矩阵、P95、编码和官方裁判结果见
[Stage A](deploy/browser/10x-stage-a.md) 与 [Stage B](deploy/browser/10x-stage-b.md)。

**KILL 原因与动作：**本次无收益且增加语义风险，移除 CSS-disable 生产选项；
保留已验证的图片/字体分流、CSS 默认加载、池化、WebP/dHash 和显式引擎选择。
不因本子实验失败删除其他有效优化。

**重跑/推翻前提：**规则或目标确有可证明的 CSS 无关性，或新的显式轻量引擎
在真实生产隔离下保证相应 CSSOM/布局行为。需包含布局依赖的 DOM/JS、相同
冻结规则、实际准入请求和多次低干扰跑测，再通过官方至少 98% 一致性裁判。
仅有纯文本正向匹配、较少请求或更低空载 RSS 不能推翻本记录。

状态：KILL（仅此 CSS-disable 方案）；后续证据只追加，不覆盖本次失败。
