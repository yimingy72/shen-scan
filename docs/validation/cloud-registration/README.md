# 云 Worker 注册等待修复

基线：`e9600517bcfd304366076dd79e87bcb0e1dea407`。本轮只修改本地代码并验证，没有操作生产、推送、开 PR 或合并。

## 根因与证据

协调者的 2026-12-03 实机采样确认：10 台实例从 02:49Z 创建后共享控制面公网下载，03:00:24Z 抽样实例仍在 cloud-init 下载阶段；618 秒仅下载了 91,418,624 / 94,572,224 字节，Agent 尚未解包。原批次在 03:01:07Z 因固定 12 分钟注册期限被自动排空释放；不能把后续新实例称为旧节点恢复。

原包 SHA-256 为 `6853c114575544da7f434108606d6392323298ce5a03802bf914ec207112e567`，已在本机核验。包内 bootstrap/browser 脚本与基线相同；实际 `fingerprint-worker` 在 `env -i PATH=/usr/bin:/bin` 下执行 `--bundle` 成功，输出 `6f267d12bdb5e7f6fc64db8b44c71cdae78b70175dd93a346a9d05405867e84e`，没有复现 HOME/XDG_CACHE_HOME 故障。

协调者另用未修改的原包启动单台 canary：03:04:07 开始 cloud-init，03:06:21 已完整下载并通过 SHA 校验，03:09:16 已注册 ready；Chrome 158.0.8127.107、浏览器两条运行能力和 Masscan/Nmap 能力均正常。这是并发下载与固定窗口冲突的对照证据，不是本次新代码的生产验收。

执行链为 HTTPS/CA 下载 → SHA-256 校验 → 必需系统工具 → 可选 Chrome → fingerprint bundle / ECS 身份 → systemd → Agent 能力探测和实际注册请求。Chrome 原有签名 key 下载具有单次超时，但后续 APT 没有整体期限；它虽标记为可选，却会串行阻挡 Agent 启动。这是本次一并收紧的等待边界，并非已在 canary 复现的故障。

## 最小修改

- `SCAN_ALI_REGISTRATION_TIMEOUT`：空值维持 12m，合法范围 5m–60m，支持 Go duration；建议这次生产冷启动使用 30m。非法值在启动、恢复已保存云账号后的校验中都不能被忽略。
- 等待仍按 ECS 的真实创建时间计算；没有修改实例身份、镜像、绑定归属、数据库创建时间或注册协议。停池、缩容仍立即进入原有排空/释放流程。
- 必需工具、bundle 和 ECS 身份先完成验证，再给可选浏览器安装最多 5 分钟。GNU timeout 在期限杀掉整个安装进程组；外层清除 ready 标记并写 `bootstrap-timeout`，随后启动普通 Agent。普通失败保留安装器的阶段诊断。
- 使用硬期限是为了覆盖“父安装器收到 TERM 后先退出，但孙进程忽略 TERM”的情形；TERM 加 kill-after 可能因父进程提前退出而遗留后代。中断 APT/dpkg 后可能需要修复包状态再重试浏览器，不能据此宣称浏览器可用。
- TLS/CA、包 SHA、Google 签名源、secret 处理及 Nuclei 策略没有变更。没有加入 HOME 兜底、假注册或下载架构。

## 回归与复跑

隔离 PostgreSQL 下的真实 SDK/调度/数据库回归全部通过，外部云请求完全由测试 transport 截获。覆盖默认期限前后、30m 下保留慢启动和到期回收、停池、缩容，并断言 ECS 创建时间与删除实例身份不变；配置测试覆盖上下边界、空值、格式、负数、零和溢出，已有取消和凭据脱敏回归也通过。见 [cloud-tests.txt](cloud-tests.txt)。

四个无 root 的脚本回归使用真实 bootstrap、真实 GNU timeout 和临时目录：浏览器成功、普通失败、超时杀死三层进程且清除旧 ready、必需工具失败时不启动浏览器或 Agent。删掉 timeout 包装的临时变体会被同一回归在 6 秒时判失败。见 [bootstrap-tests.txt](bootstrap-tests.txt) 和 [mutation-check.txt](mutation-check.txt)。注册/心跳的浏览器能力缺失与恢复测试也通过，见 [agent-capability-tests.txt](agent-capability-tests.txt)。

```sh
# CONTROL_TEST_DATABASE_URL 指向可创建隔离 schema 的本地测试库，不能指向生产。
GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB \
  flock /tmp/shen-scan-heavy-build.lock /tmp/shen-tools/go/bin/go test ./internal/cloud -count=1 -v
GOMAXPROCS=2 GOFLAGS=-p=1 GOMEMLIMIT=1500MiB \
  flock /tmp/shen-scan-heavy-build.lock /tmp/shen-tools/go/bin/go test ./internal/agent \
  -run 'TestRuntimeCapabilityRegisterAndHeartbeatAgree|TestLegacyHelperDoesNotProveBothRuntimes' -count=1 -v
python3 deploy/test_agent_bootstrap.py -v
sh -n deploy/agent-bootstrap.sh deploy/browser/install.sh
git diff --check
```

协调者随后按用户最新要求保留健康 canary 并补开 9 台，目标已恢复为 10；这些实例仍运行原包，控制面仍是旧 12m 预算。剩余工作：独立审核后由协调者发布控制面及含新脚本的正式 Agent 包，更新真实包 URL/SHA，设置 30m；以实际注册、心跳、工具和浏览器能力验收全部 10 台。更长预算不会改善共享下载吞吐；持续超限仍需处理包服务带宽或同地域分发，不能继续无限延期。
