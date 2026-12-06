# 失败边界登记本

初始状态：**无失败实验记录**。以下是记录规范和未执行的模板占位，不代表已发生的失败或性能实验。

| 编号 | 日期 | 分支 / 目标 | 背景与假设 | 失败用例、实测数据、复现命令 | 真实硬边界与 KILL 原因 | 重跑 / 推翻前提 | 状态 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| TEMPLATE（占位，未执行） | YYYY-MM-DD | branch / measurable goal | context and hypothesis | exact case; measured values; portable command | physical / protocol / engine / model boundary; why KILL | changed prerequisite and required evidence | NOT RUN |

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
