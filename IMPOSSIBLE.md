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
