import { useEffect, useMemo, useRef, useState } from 'react'
import { Alert, App as AntApp, Button, Descriptions, Drawer, Form, Input, InputNumber, Segmented, Space, Table, Tabs, Tag, Tooltip, Typography } from 'antd'
import { CloudOutlined, CloudServerOutlined, PlayCircleOutlined, SearchOutlined, StopOutlined } from '@ant-design/icons'
import { ApiClient, type CloudConfig, type CloudInstance, type Pool, type Worker, formatTime } from './api'
import { LoadError, NoData, Refresh, Status, number, relativeTime, useLoad, usePageActive } from './ui'
import { SchedulerPanel } from './Scheduler'
import { StoragePanel } from './Storage'

type Node = { id: string; name: string; status: string; worker?: Worker; cloud?: CloudInstance; zone: string; type: string; cores: number; memory: number; reason: string }
function combineNodes(workers: Worker[], instances: CloudInstance[]) {
  const byID = new Map<string, Node>()
  const build = (id: string, w?: Worker, c?: CloudInstance): Node => {
    const reason = String(w?.spec?.drain_reason || c?.details.drain_reason || c?.details.reconcile_error || '')
    let status = c?.released ? 'released' : c?.state === 'Unknown' ? 'unknown' : w?.status || 'starting'
    if (!c?.released && (w?.status === 'draining' || c?.drain_started)) status = /interruption|recycling/i.test(reason) ? 'interruption' : 'draining'
    else if (status === 'running' || status === 'ready') status = w?.active_tasks?.length ? 'busy' : 'ready'
    return { id, name: w?.hostname || id, worker: w, cloud: c, status, zone: w?.az || String(c?.details.zone_id || ''), type: String(w?.spec?.instance_type || c?.details.instance_type || ''), cores: Number(w?.spec?.cpu_cores || c?.details.cpu_cores || 0), memory: Number(w?.spec?.memory_mib || c?.details.memory_mib || 0), reason }
  }
  for (const c of instances) byID.set(c.instance_id, build(c.instance_id, workers.find(w => w.instance_id === c.instance_id), c))
  for (const w of workers) if (!byID.has(w.instance_id)) byID.set(w.instance_id, build(w.instance_id, w))
  const rank = ['interruption', 'unknown', 'offline', 'draining', 'starting', 'busy', 'ready', 'released']
  return [...byID.values()].sort((a, b) => rank.indexOf(a.status) - rank.indexOf(b.status) || a.name.localeCompare(b.name))
}

function sourceTag(source?: string) {
  if (source === 'env') return <Tag color="purple">环境变量</Tag>
  if (source === 'saved') return <Tag color="blue">已覆盖</Tag>
  if (source === 'auto' || source === 'inline') return <Tag color="green">自动识别</Tag>
  if (source === 'missing') return <Tag color="orange">待检测</Tag>
  return null
}

function CloudSettings({ api, config, pool, active, tab, reload, onSwitchTab }: { api: ApiClient; config: CloudConfig; pool?: Pool; active: boolean; tab: string; reload: () => Promise<void>; onSwitchTab: (next: string) => void }) {
  const { message, modal } = AntApp.useApp()
  const [form] = Form.useForm()
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [verified, setVerified] = useState<{ verified_at: string; account_id: string }>()
  const verification = useRef<AbortController | null>(null)
  const pageActive = usePageActive()
  useEffect(() => {
    if (!pageActive) verification.current?.abort()
    return () => verification.current?.abort()
  }, [pageActive])
  const blocked = !!pool?.enabled || active
  const manualLocked = !!config.manual_locked
  const account = config.account
  const opts = config.options
  const rt = config.runtime
  const defaults = config.defaults
  const canRenew = tab === 'account' && !!account.account_id && !manualLocked
  const defaultRegion = account.region || defaults?.region || 'cn-beijing'
  const defaultZone = account.zone || defaults?.zone || 'cn-beijing-h'

  const initial = tab === 'account'
    ? { name: account.name || '阿里云账号', region: defaultRegion, zone: defaultZone }
    : {
        region: defaultRegion,
        zone: defaultZone,
        image_id: opts?.image_id || '',
        instance_types: opts?.instance_types?.join(', ') || '',
        min_memory_gib: opts?.min_memory_gib ?? defaults?.min_memory_gib ?? 2,
        public_bandwidth_mbit: opts?.public_bandwidth_mbit ?? defaults?.public_bandwidth_mbit ?? 10,
        price_limit: opts?.price_limit ?? undefined,
        registration_timeout: opts?.registration_timeout || defaults?.registration_timeout || '30m',
        pool_id: rt?.pool_id_source === 'saved' ? (rt.pool_id || '') : '',
        control_public_url: rt?.control_public_url_source === 'saved' ? (rt.control_public_url || '') : '',
        agent_package_url: rt?.agent_package_url_source === 'saved' ? (rt.agent_package_url || '') : '',
        agent_package_sha256: rt?.agent_package_sha256_source === 'saved' ? (rt.agent_package_sha256 || '') : '',
      }

  const buildPayload = (values: Record<string, unknown>) => {
    if (tab === 'account') {
      return {
        name: values.name ?? initial.name,
        access_key_id: values.access_key_id ?? '',
        access_key_secret: values.access_key_secret ?? '',
        security_token: values.security_token ?? '',
        region: values.region ?? defaultRegion,
        zone: values.zone ?? defaultZone,
        expected_revision: account.revision,
      }
    }
    const payload: Record<string, unknown> = {
      region: values.region ?? defaultRegion,
      zone: values.zone ?? defaultZone,
      expected_revision: account.revision,
      image_id: typeof values.image_id === 'string' ? values.image_id.trim() : '',
      instance_types: typeof values.instance_types === 'string' ? values.instance_types.trim() : '',
      min_memory_gib: values.min_memory_gib ?? null,
      public_bandwidth_mbit: values.public_bandwidth_mbit ?? null,
      price_limit: values.price_limit === undefined || values.price_limit === '' ? null : values.price_limit,
      registration_timeout: typeof values.registration_timeout === 'string' ? values.registration_timeout.trim() : '',
    }
    if (rt?.pool_id_source !== 'env' && typeof values.pool_id === 'string' && values.pool_id.trim() !== '') {
      payload.pool_id = values.pool_id.trim()
    }
    if (rt?.control_public_url_source !== 'env') {
      payload.control_public_url = typeof values.control_public_url === 'string' ? values.control_public_url.trim() : ''
    }
    if (rt?.agent_package_url_source !== 'env') {
      payload.agent_package_url = typeof values.agent_package_url === 'string' ? values.agent_package_url.trim() : ''
    }
    if (rt?.agent_package_sha256_source !== 'env') {
      payload.agent_package_sha256 = typeof values.agent_package_sha256 === 'string' ? values.agent_package_sha256.trim() : ''
    }
    return payload
  }

  const verify = async () => {
    if (!pageActive || verification.current || manualLocked) return
    const controller = new AbortController()
    verification.current = controller
    setBusy('verify'); setError(''); setVerified(undefined)
    try {
      const result = await api.request<{ verified_at: string; account_id: string }>('/cloud/aliyun/verify', {
        method: 'POST',
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(60000)]),
        body: JSON.stringify(buildPayload(form.getFieldsValue())),
      })
      if (controller.signal.aborted) return
      setVerified(result)
      message.success('账号身份及 ECS、VPC、系统事件查询验证通过')
    } catch (e) {
      if (!controller.signal.aborted) setError(e instanceof Error ? e.message : '连接验证失败')
    } finally {
      verification.current = null
      setBusy('')
    }
  }

  const save = async (values: Record<string, unknown>) => {
    setBusy('save'); setError(''); setVerified(undefined)
    try {
      const result = await api.request<{ network_reset: boolean; ready: boolean; error?: string }>('/cloud/aliyun', {
        method: 'PUT',
        body: JSON.stringify(buildPayload(values)),
      })
      form.resetFields(['access_key_id', 'access_key_secret', 'security_token'])
      setVerified(undefined)
      await reload()
      message.success(result.network_reset ? '配置已保存，请重新准备云网络' : result.ready ? '阿里云配置已验证并保存，节点池已就绪' : '阿里云配置已验证并保存')
    } catch (e) {
      setError(e instanceof Error ? e.message : '保存失败')
    } finally {
      setBusy('')
    }
  }

  const disableCloud = async () => {
    setBusy('disable'); setError('')
    try {
      await api.request('/cloud/aliyun', { method: 'DELETE' })
      await reload()
      message.success('已停用阿里云配置并切回手动节点模式')
    } catch (e) {
      setError(e instanceof Error ? e.message : '切回手动模式失败')
    } finally {
      setBusy('')
    }
  }

  const submit = (values: Record<string, unknown>) => {
    if (tab === 'resources' && config.has_credentials && (values.region !== account.region || values.zone !== account.zone)) {
      modal.confirm({
        title: '更换地域或可用区？',
        content: '当前网络绑定将重置，原云资源不会自动删除。保存后需要重新准备云网络。',
        okText: '验证并保存',
        cancelText: '返回',
        onOk: () => save(values),
      })
    } else {
      void save(values)
    }
  }

  const setup = async () => {
    setBusy('setup'); setError('')
    try {
      await api.request('/worker-pool/setup-cloud', { method: 'POST', signal: AbortSignal.timeout(150000) })
      await reload()
      message.success('VPC、交换机、安全组与 Worker 资源已就绪')
    } catch (e) {
      setError(e instanceof Error ? e.message : '准备网络失败')
    } finally {
      setBusy('')
    }
  }

  const effectiveBW = opts?.public_bandwidth_mbit ?? defaults?.public_bandwidth_mbit ?? 10
  const effectiveMem = opts?.min_memory_gib ?? defaults?.min_memory_gib ?? 2
  const effectiveTimeout = opts?.registration_timeout || defaults?.registration_timeout || '30m'
  const effectivePrice = opts?.price_limit ? `限价 ¥${opts.price_limit}/时` : '随市场价'

  return (
    <div className="settings-layout">
      <section className="settings-panel">
        <div className="settings-heading">
          <span className="cloud-mark"><CloudOutlined /></span>
          <div>
            <h2>{tab === 'account' ? '阿里云账号' : '地域与资源配置'}</h2>
            <span className="muted">{tab === 'account' ? (config.has_credentials ? config.access_key_masked : '支持平台直接 AK/SK 登录绑定') : account.name}</span>
          </div>
          <span className="bar-spacer" />
          <Status
            value={manualLocked ? 'stopped' : verified ? 'ready' : config.has_credentials ? 'ready' : 'unknown'}
            label={manualLocked ? '已锁定手动模式' : verified ? '已验证' : config.has_credentials ? '已绑定阿里云' : '未配置'}
          />
        </div>
        <LoadError error={error} />
        {manualLocked && (
          <Alert
            className="inline-alert"
            type="warning"
            showIcon
            title="当前已通过环境变量 SCAN_CLOUD_PROVIDER=manual 锁定为手动节点模式；移除该锁定或改为 auto 后即可直接在此配置阿里云。"
          />
        )}
        {!manualLocked && blocked && (
          <Alert
            className="inline-alert"
            type="info"
            showIcon
            title="Worker 池或实例仍在使用中：仅可更新已保存账号的凭据；切换账号、地域或资源池需先停止并等待释放。"
          />
        )}
        {!manualLocked && tab === 'account' && !config.has_credentials && (
          <Alert
            className="inline-alert"
            type="info"
            showIcon
            title="无需修改服务器环境变量：填写 AccessKey ID 与 Secret 并验证保存，即可直接启用阿里云弹性 Worker；镜像与规格均带默认值，可按需在「资源配置」中微调。"
          />
        )}
        {!manualLocked && tab === 'resources' && !config.has_credentials && (
          <Alert
            className="inline-alert"
            type="info"
            showIcon
            title="尚未绑定阿里云账号"
            description={<span>请先前往 <button type="button" className="text-link" onClick={() => onSwitchTab('account')}>阿里云账号</button> 页面完成 AccessKey 验证并保存。</span>}
          />
        )}
        <Form
          form={form}
          layout="vertical"
          initialValues={initial}
          requiredMark={false}
          onFinish={submit}
          onValuesChange={() => { setVerified(undefined); setError('') }}
        >
          {tab === 'account' ? (
            <>
              <Form.Item label="账号名称" name="name" rules={[{ required: true, whitespace: true, message: '请输入账号名称' }]}>
                <Input maxLength={60} disabled={manualLocked || blocked || !!busy} />
              </Form.Item>
              <Form.Item label="AccessKey ID" name="access_key_id" rules={[{ required: !config.has_credentials, message: '请输入 AccessKey ID' }]}>
                <Input autoComplete="off" placeholder={config.has_credentials ? `${config.access_key_masked} · 留空则不修改` : '输入阿里云 AccessKey ID'} disabled={manualLocked || (blocked && !canRenew) || !!busy} />
              </Form.Item>
              <Form.Item label="AccessKey Secret" name="access_key_secret" rules={[{ required: !config.has_credentials, message: '请输入 AccessKey Secret' }]}>
                <Input.Password autoComplete="new-password" placeholder={config.has_credentials ? '已加密保存，留空则不修改' : '输入阿里云 AccessKey Secret'} disabled={manualLocked || (blocked && !canRenew) || !!busy} />
              </Form.Item>
              <div className="two-fields">
                <Form.Item label="默认地域" name="region" rules={[{ required: true, message: '请输入地域 ID' }]} extra="支持直接修改，也可在资源配置页调整">
                  <Input placeholder={defaults?.region || 'cn-beijing'} disabled={manualLocked || blocked || !!busy} />
                </Form.Item>
                <Form.Item label="默认可用区" name="zone" rules={[{ required: true, message: '请输入可用区 ID' }]}>
                  <Input placeholder={defaults?.zone || 'cn-beijing-h'} disabled={manualLocked || blocked || !!busy} />
                </Form.Item>
              </div>
              <details className="advanced-settings">
                <summary>临时凭据（STS，可选）</summary>
                <Form.Item label="Security Token" name="security_token">
                  <Input.Password autoComplete="new-password" disabled={manualLocked || (blocked && !canRenew) || !!busy} placeholder="使用临时 AccessKey 时填写" />
                </Form.Item>
              </details>
              <div className="settings-security">密钥在服务端使用 AES-GCM 加密保存，永不回显到浏览器。</div>
            </>
          ) : (
            <>
              <div className="two-fields">
                <Form.Item label="地域" name="region" rules={[{ required: true, message: '请输入地域 ID' }]}>
                  <Input placeholder={defaults?.region || 'cn-beijing'} disabled={manualLocked || blocked || !!busy} />
                </Form.Item>
                <Form.Item label="可用区" name="zone" rules={[{ required: true, message: '请输入可用区 ID' }]}>
                  <Input placeholder={defaults?.zone || 'cn-beijing-h'} disabled={manualLocked || blocked || !!busy} />
                </Form.Item>
              </div>
              <Form.Item
                label="系统镜像 ID（可选）"
                name="image_id"
                extra={opts?.effective_image_id && !opts?.image_id ? `当前自动选择：${opts.effective_image_id}；留空在准备网络时自动筛选官方 Ubuntu 22.04 x86_64 镜像，填写自定义镜像 ID 后优先保留且不被覆盖。` : '留空在「一键准备网络」时自动选择官方 Ubuntu 22.04 x86_64 cloud-init 镜像；填写自定义镜像 ID 后优先保留且不被覆盖。'}
              >
                <Input allowClear placeholder="留空自动选择官方 Ubuntu 22.04 x86_64 镜像" disabled={manualLocked || blocked || !!busy} />
              </Form.Item>
              <Form.Item
                label="候选实例规格（可选）"
                name="instance_types"
                extra="多个规格用逗号分隔（如 ecs.c6.large, ecs.g6.large）；留空自动筛选满足最小内存的 2核+ 非突发抢占式规格。"
              >
                <Input allowClear placeholder="留空自动筛选兼容抢占式规格，如 ecs.c6.large, ecs.g6.large" disabled={manualLocked || blocked || !!busy} />
              </Form.Item>
              <div className="two-fields">
                <Form.Item label="最小内存 (GiB)" name="min_memory_gib" extra="默认 2 GiB（范围 1–64）">
                  <InputNumber min={1} max={64} step={0.5} style={{ width: '100%' }} placeholder="2" disabled={manualLocked || blocked || !!busy} />
                </Form.Item>
                <Form.Item label="公网出带宽 (Mbps)" name="public_bandwidth_mbit" extra="默认 10 Mbps（范围 1–100，按流量计费）">
                  <InputNumber min={1} max={100} precision={0} style={{ width: '100%' }} placeholder="10" disabled={manualLocked || blocked || !!busy} />
                </Form.Item>
              </div>
              <div className="two-fields">
                <Form.Item label="抢占出价上限（元/时，可选）" name="price_limit" extra="留空随市场价自动出价 (SpotAsPriceGo)">
                  <InputNumber min={0.001} max={1000} step={0.01} style={{ width: '100%' }} placeholder="留空随市场价" disabled={manualLocked || blocked || !!busy} />
                </Form.Item>
                <Form.Item label="节点注册超时（可选）" name="registration_timeout" extra="默认 30m，支持 5m–60m（如 20m、30m）">
                  <Input placeholder="30m" disabled={manualLocked || blocked || !!busy} />
                </Form.Item>
              </div>
              <details className="advanced-settings advanced-runtime">
                <summary>高级运行与安装包设置（自动探测，通常无需填写）</summary>
                <div className="runtime-hints">
                  <div>
                    <span className="muted">公开 CA：</span>
                    <span className="mono">{rt?.control_ca_ready ? (rt.control_ca_file || '已就绪') : '未检测到公开 CA'}</span>{' '}
                    {sourceTag(rt?.control_ca_source)}
                  </div>
                  <div>
                    <span className="muted">本地安装包：</span>
                    <span className="mono">{rt?.agent_package_detected ? `${rt.download_dir || 'downloads'}/${rt.agent_package_file}` : `未在 ${rt?.download_dir || 'downloads'} 发现 scan-agent-*.tar.gz`}</span>
                  </div>
                </div>
                <Form.Item
                  label={<Space size={6}><span>控制面公网地址</span>{sourceTag(rt?.control_public_url_source)}</Space>}
                  name="control_public_url"
                  extra={rt?.control_public_url_source === 'env' ? `已由环境变量指定：${rt.control_public_url}` : rt?.detected_control_public_url ? `自动探测到：${rt.detected_control_public_url}（保存或准备网络时自动持久化）` : '通过公网 HTTPS 访问本平台时自动识别，也可手动填写如 https://47.x.x.x:8443'}
                >
                  <Input allowClear placeholder={rt?.control_public_url || rt?.detected_control_public_url || '留空自动从 HTTPS 访问地址推导'} disabled={manualLocked || blocked || !!busy || rt?.control_public_url_source === 'env'} />
                </Form.Item>
                <Form.Item
                  label={<Space size={6}><span>资源池标识 (Pool ID)</span>{sourceTag(rt?.pool_id_source)}</Space>}
                  name="pool_id"
                  extra={rt?.pool_id_source === 'env' ? `已由环境变量指定：${rt.pool_id}` : `当前生效：${rt?.pool_id || '首次自动生成'}；用于区分同账号下多套部署的云资源`}
                >
                  <Input allowClear placeholder={rt?.pool_id || '留空自动生成并持久化'} disabled={manualLocked || blocked || !!busy || rt?.pool_id_source === 'env'} />
                </Form.Item>
                <Form.Item
                  label={<Space size={6}><span>Agent 发布包 URL（可选覆盖）</span>{sourceTag(rt?.agent_package_url_source)}</Space>}
                  name="agent_package_url"
                  extra={rt?.agent_package_url_source === 'env' ? `已由环境变量指定：${rt.agent_package_url}` : '留空则自动扫描控制面 downloads/ 目录并拼接控制面公网地址；升级时直接替换目录内压缩包即可。'}
                >
                  <Input allowClear placeholder={rt?.agent_package_url || '留空自动使用 downloads/scan-agent-linux-amd64.tar.gz'} disabled={manualLocked || blocked || !!busy || rt?.agent_package_url_source === 'env'} />
                </Form.Item>
                <Form.Item
                  label={<Space size={6}><span>Agent 发布包 SHA-256（可选覆盖）</span>{sourceTag(rt?.agent_package_sha256_source)}</Space>}
                  name="agent_package_sha256"
                  extra={rt?.agent_package_sha256_source === 'env' ? '已由环境变量指定' : '留空则自动流式计算并缓存本地发布包哈希；仅在使用外部自定义包 URL 时需要填写。'}
                >
                  <Input allowClear placeholder={rt?.agent_package_sha256 ? `自动计算：${rt.agent_package_sha256.slice(0, 20)}...` : '留空自动计算 64 位 SHA-256'} disabled={manualLocked || blocked || !!busy || rt?.agent_package_sha256_source === 'env'} />
                </Form.Item>
              </details>
            </>
          )}
          <div className="settings-actions">
            <span className="muted">
              {verified?.verified_at || account.verified_at
                ? `${verified ? '本次验证于' : '保存时验证于'} ${formatTime(verified?.verified_at || account.verified_at)}`
                : '尚未验证'}
            </span>
            <span className="bar-spacer" />
            {busy === 'verify' && <Button onClick={() => { verification.current?.abort(); setVerified(undefined) }}>取消测试</Button>}
            {tab === 'account' && config.provider === 'aliyun' && config.has_credentials && config.provider_mode === 'auto' && !manualLocked && (
              <Button
                danger
                type="text"
                disabled={blocked || !!busy}
                loading={busy === 'disable'}
                onClick={() => modal.confirm({
                  title: '停用阿里云并切回手动节点模式？',
                  content: '将清除已保存的阿里云凭据并切回手动节点模式；已创建的 VPC 网络资源不会被删除，随时可重新绑定。',
                  okText: '确认停用',
                  cancelText: '取消',
                  okButtonProps: { danger: true },
                  onOk: () => disableCloud(),
                })}
              >
                切回手动模式
              </Button>
            )}
            {tab === 'account' && (
              <Button onClick={() => void verify()} loading={busy === 'verify'} disabled={manualLocked || !!busy}>
                测试连接
              </Button>
            )}
            <Button
              type="primary"
              htmlType="submit"
              loading={busy === 'save'}
              disabled={manualLocked || (blocked && !canRenew) || (tab === 'resources' && !config.has_credentials) || !!busy}
            >
              验证并保存
            </Button>
          </div>
        </Form>
      </section>
      {tab === 'resources' ? (
        <section className="settings-panel network-panel">
          <div className="settings-heading">
            <h2>Worker 资源状态</h2>
            <span className="bar-spacer" />
            <Status value={config.ready ? 'ready' : 'pending'} label={config.ready ? '已就绪' : '待准备'} />
          </div>
          <Descriptions
            size="small"
            column={1}
            items={[
              { key: 'vpc', label: 'VPC', children: <Typography.Text copyable={!!config.resources.vpc_id} className="mono">{config.resources.vpc_id || '—'}</Typography.Text> },
              { key: 'vsw', label: '交换机', children: config.resources.vswitch_ids?.length ? config.resources.vswitch_ids.map(id => <div key={id}><Typography.Text copyable className="mono">{id}</Typography.Text></div>) : '—' },
              { key: 'sg', label: '安全组', children: <Typography.Text copyable={!!config.resources.security_group_id} className="mono">{config.resources.security_group_id || '—'}</Typography.Text> },
              {
                key: 'image',
                label: '系统镜像',
                children: config.resources.image_id
                  ? <Space size={6} wrap><span className="mono break-text">{config.resources.image_id}</span><Tag color={opts?.image_id ? 'blue' : 'default'}>{opts?.image_id ? '自定义' : '自动'}</Tag></Space>
                  : '待准备（默认 Ubuntu 22.04）',
              },
              {
                key: 'types',
                label: '候选规格',
                children: config.resources.instance_types?.length
                  ? <div className="spec-list">{config.resources.instance_types.map(type => <span className="mono" key={type}>{type}</span>)}</div>
                  : '待准备（默认自动筛选）',
              },
              { key: 'model', label: '实例策略', children: `抢占式 · ${effectiveBW} Mbps · ≥${effectiveMem} GiB · 超时 ${effectiveTimeout} · ${effectivePrice}` },
              {
                key: 'bootstrap',
                label: '引导状态',
                children: (
                  <Space size={4} wrap>
                    <Tag color={rt?.control_public_url ? 'green' : 'orange'}>{rt?.control_public_url ? '公网地址就绪' : '缺公网地址'}</Tag>
                    <Tag color={rt?.control_ca_ready ? 'green' : 'orange'}>{rt?.control_ca_ready ? 'CA 就绪' : '缺公开 CA'}</Tag>
                    <Tag color={rt?.agent_package_url && rt?.agent_package_sha256 ? 'green' : 'orange'}>{rt?.agent_package_url && rt?.agent_package_sha256 ? 'Agent 包就绪' : '缺 Agent 包'}</Tag>
                  </Space>
                ),
              },
            ]}
          />
          {config.error && (
            <details className="config-error" open={!config.ready}>
              <summary>控制面配置需要检查</summary>
              <pre>{config.error}</pre>
            </details>
          )}
          <div className="settings-actions">
            <span className="muted">仅准备网络与镜像，不启动实例</span>
            <span className="bar-spacer" />
            <Button type="primary" ghost onClick={() => void setup()} loading={busy === 'setup'} disabled={manualLocked || blocked || !!busy || !config.has_credentials}>
              一键准备网络
            </Button>
          </div>
        </section>
      ) : (
        <aside className="account-summary">
          <h3>当前连接</h3>
          <dl>
            <dt>调度模式</dt>
            <dd>{config.provider === 'aliyun' ? '阿里云自动弹性调度' : manualLocked ? '手动节点（环境变量锁定）' : '手动节点（可直接绑定阿里云）'}</dd>
            <dt>云账号 ID</dt>
            <dd className="mono">{verified?.account_id || account.account_id || '验证后显示'}</dd>
            <dt>地域 / 可用区</dt>
            <dd>{defaultRegion} / {defaultZone}</dd>
            <dt>网络资源</dt>
            <dd><Status value={config.ready ? 'ready' : 'pending'} label={config.ready ? '已就绪' : '待准备'} /></dd>
            <dt>控制面公网地址</dt>
            <dd className="mono">{rt?.control_public_url || rt?.detected_control_public_url || 'HTTPS 访问后自动识别'}</dd>
            <dt>Agent 发布包</dt>
            <dd className="mono">{rt?.agent_package_detected ? rt.agent_package_file : rt?.agent_package_url ? '自定义 URL' : '未检测到发布包'}</dd>
            <dt>公开 CA</dt>
            <dd className="mono">{rt?.control_ca_ready ? (rt.control_ca_file || '已就绪') : '未检测到'}</dd>
          </dl>
        </aside>
      )}
    </div>
  )
}

function ToolResources({ node }: { node: Node }) {
  const m = node.worker?.metrics
  if (m?.tools_processes === undefined) return null
  const historical = ['offline', 'released', 'unknown'].includes(node.status)
  const tools = [
    { key: 'masscan', name: 'Masscan' }, { key: 'nmap', name: 'Nmap' },
    { key: 'web_probe', name: 'Web 采集' }, { key: 'fingerprint', name: '指纹引擎' },
    { key: 'httpx', name: 'HTTPx CLI' }, { key: 'nuclei', name: 'Nuclei' },
    ...(m.browser_processes !== undefined ? [{ key: 'browser', name: '浏览器 / 页面采集' }] : []),
  ]
  return <>
    <div className="filter-bar">
      <strong>{historical ? '工具占用 · 最后记录' : '工具占用'}</strong>
      <span className="muted">{m.tools_processes} 个进程</span>
      <span className="bar-spacer" />
      {!historical && m.admission_paused !== undefined && <Tag color={m.admission_paused ? 'orange' : 'green'}>{m.admission_paused ? '暂停接单' : '可接单'}</Tag>}
    </div>
    <Table size="small" rowKey="key" pagination={false} dataSource={tools} columns={[
      { title: '工具', dataIndex: 'name' },
      { title: '进程', key: 'processes', width: 75, render: (_: unknown, t: { key: string }) => m[`${t.key}_processes`] ?? '—' },
      { title: <Tooltip title="工具 RSS 合计，浏览器包含子进程；共享页可能重复计入。">RSS 内存</Tooltip>, key: 'rss', width: 120, render: (_: unknown, t: { key: string }) => m[`${t.key}_rss_mib`] !== undefined ? `${m[`${t.key}_rss_mib`].toFixed(1)} MiB` : '—' },
    ]} />
    <Descriptions size="small" column={2} className="metric-caption" items={[
      { key: 'connections', label: <Tooltip title="工具执行的连接准入估算，不是实际网络连接计数。">连接预算</Tooltip>, children: m.connection_slots_used !== undefined ? `${m.connection_slots_used} / ${m.connection_slots_limit}` : '—' },
      { key: 'upload', label: '待上传', children: m.upload_queued_bytes !== undefined ? `${(m.upload_queued_bytes / 1024).toFixed(1)} KiB` : '—' },
      { key: 'agent', label: 'Agent RSS', children: m.agent_rss_mib !== undefined ? `${m.agent_rss_mib.toFixed(1)} MiB` : '—' },
      { key: 'peak', label: '工具 RSS 峰值', children: m.peak_tools_rss_mib !== undefined ? `${m.peak_tools_rss_mib.toFixed(1)} MiB` : '—' },
    ]} />
  </>
}

function NodeDrawer({ node, close, openRun }: { node?: Node; close: () => void; openRun: (id: string) => void }) {
  const w = node?.worker
  const m = w?.metrics
  return <Drawer open={!!node} onClose={close} title="Worker 详情" size={620} destroyOnHidden>{node && <><div className="node-detail-heading"><CloudServerOutlined /><h2>{node.name}</h2><Status value={node.status} /></div><Typography.Text copyable className="mono muted">{node.id}</Typography.Text><div className="node-metrics"><div><span>CPU</span><b>{m?.cpu_percent !== undefined ? `${m.cpu_percent.toFixed(1)}%` : '—'}</b></div><div><span>可用内存</span><b>{m?.mem_available_mib !== undefined ? `${Math.round(m.mem_available_mib)} MiB` : '—'}</b></div><div><span>工具 RSS</span><b>{m?.tools_rss_mib !== undefined ? `${m.tools_rss_mib.toFixed(1)} MiB` : '—'}</b></div></div><div className="muted metric-caption">最后采样：{formatTime(w?.last_heartbeat)}</div><Descriptions size="small" column={2} items={[{ key: 'zone', label: '可用区', children: node.zone || '—' }, { key: 'spec', label: '规格', children: node.cores ? `${node.cores} 核 / ${(node.memory / 1024).toFixed(0)} GB` : node.status === 'released' ? '未记录' : '待同步' }, { key: 'type', label: '实例型号', children: <span className="mono">{node.type || '—'}</span>, span: 2 }, { key: 'agent', label: 'Agent', children: w?.agent_version || '尚未注册' }, { key: 'cloud', label: '云状态', children: node.cloud?.state || '—' }, ...(w?.spec?.browser_ready !== undefined ? [{ key: 'browser', label: '页面渲染器', span: 2, children: <Tooltip title={String(w.spec.browser_unavailable_reason || '')}><span><Tag color={w.spec.browser_ready ? 'success' : 'warning'}>{w.spec.browser_ready ? '可用' : '不可用'}</Tag>{String(w.spec.browser_version || '')}</span></Tooltip> }] : []), { key: 'created', label: '创建时间', children: formatTime(node.cloud?.created_at) }, { key: 'updated', label: '同步时间', children: formatTime(node.cloud?.updated_at) }]} />{node.reason && <Alert className="inline-alert" type={node.status === 'unknown' ? 'warning' : 'info'} showIcon title="节点状态信息" description={node.reason} />}<ToolResources node={node} /><h3 className="section-caption">当前执行（{w?.active_tasks?.length || 0}）</h3>{w?.active_tasks?.length ? <div className="node-task-list">{w.active_tasks.map(task => <div key={task.id}><button className="text-link" onClick={() => { close(); openRun(task.run_id) }}>{task.run_name}</button><span className="mono task-targets">{(task.targets?.length ? task.targets : [task.target]).join(" · ")}</span><Tag>{task.type === 'port' ? '端口扫描' : task.type === 'service' ? '服务指纹' : task.type === 'poc' ? 'PoC 检查' : 'HTTP 指纹'}</Tag></div>)}</div> : <div className="compact-note">{node.status === 'released' ? '实例已释放' : node.status === 'starting' ? '等待 Agent 注册并领取任务' : '没有正在执行的任务'}</div>}</>}</Drawer>
}

export function WorkersPage({ api, openRun, active = true }: { api: ApiClient; openRun: (id: string) => void; active?: boolean }) {
  const { message, modal } = AntApp.useApp()
  const [tab, setTab] = useState('nodes')
  const [filter, setFilter] = useState('current')
  const [search, setSearch] = useState('')
  const [desired, setDesired] = useState(0)
  const [dirty, setDirty] = useState(false)
  const [saving, setSaving] = useState(false)
  const [maintaining, setMaintaining] = useState('')
  const [selected, setSelected] = useState<string>()
  useEffect(() => { if (!active) setSelected(undefined) }, [active])
  const poolData = useLoad<Pool>(api, '/worker-pool', 10000)
  const workerData = useLoad<{ items: Worker[] }>(api, '/workers', 10000)
  const cloudNodes = useLoad<{ items: CloudInstance[] }>(api, '/cloud/aliyun/instances', 10000)
  const cloud = useLoad<CloudConfig>(api, '/cloud/aliyun')
  const pool = poolData.data
  useEffect(() => { if (pool && !dirty) setDesired(pool.desired_workers) }, [pool, dirty])
  const nodes = useMemo(() => combineNodes(workerData.data?.items || [], cloudNodes.data?.items || []), [workerData.data, cloudNodes.data])
  const live = nodes.filter(n => n.status !== 'released')
  const attention = live.filter(n => ['unknown', 'offline', 'interruption'].includes(n.status))
  const shown = nodes.filter(n => (filter === 'history' ? n.status === 'released' : filter === 'attention' ? attention.includes(n) : filter === 'busy' ? n.status === 'busy' : n.status !== 'released') && `${n.name} ${n.id} ${n.zone}`.toLowerCase().includes(search.toLowerCase()))
  // Cloud ownership comes from the instance_id join, never the display name.
  // Wait for a successful inventory read before extending controls to manual nodes.
  const isManualNode = (node: Node) => !!node.worker && !!cloudNodes.data && !cloudNodes.error && !node.cloud
  const canSetMaintenance = (node: Node) => {
    if (!node.worker?.session_id) return false
    if (['ready', 'busy'].includes(node.status)) return true
    if (['released', 'interruption', 'unknown'].includes(node.status)) return false
    if (node.status === 'draining') {
      return isManualNode(node) && !node.worker.spec?.termination_at && (!node.reason || node.reason === 'worker pool disabled')
    }
    return !!node.worker.maintenance
  }
  const reload = async () => { await Promise.all([poolData.reload(), workerData.reload(), cloudNodes.reload(), cloud.reload()]) }
  const update = async (enabled: boolean, amount: number) => {
    if (!pool) return
    setSaving(true)
    try { await api.request('/worker-pool', { method: 'PATCH', body: JSON.stringify({ desired_workers: amount, enabled, expected_generation: pool.generation }) }); setDirty(false); await reload(); message.success(pool.provider === 'manual' ? (enabled ? '已启用手动节点调度' : '正在停止派发并排空手动节点') : enabled ? `目标数量已设为 ${amount} 台` : '正在排空并释放 Worker') }
    catch (e) { message.error(e instanceof Error ? e.message : '更新失败'); await poolData.reload() } finally { setSaving(false) }
  }
  const setMaintenance = async (node: Node) => {
    const worker = node.worker
    if (!worker) return
    if (!worker.session_id) return
    setMaintaining(worker.id)
    try {
      const result = await api.request<{ maintenance: boolean; active_tasks: number }>(`/workers/${encodeURIComponent(worker.id)}/maintenance`, { method: 'POST', body: JSON.stringify({ enabled: !worker.maintenance, expected_session_id: worker.session_id }) })
      await reload()
      message.success(isManualNode(node)
        ? result.maintenance
          ? `已暂停领取新任务${result.active_tasks ? `，${result.active_tasks} 项在途任务将正常结束` : ''}`
          : '已允许参与扫描；节点池运行且节点就绪后可领取新任务'
        : result.maintenance ? (result.active_tasks ? `维护已开启，等待 ${result.active_tasks} 项执行结束` : '维护已开启，节点已空闲') : '已恢复领取任务')
    } catch (e) { message.error(e instanceof Error ? e.message : '更新维护状态失败'); await workerData.reload() }
    finally { setMaintaining('') }
  }
  const apply = () => {
    if (pool?.enabled && desired < pool.desired_workers) modal.confirm({ title: `将目标数量缩减到 ${desired} 台？`, content: '多余节点会先回传结果，再释放实例。', okText: '缩减数量', cancelText: '返回', onOk: () => update(true, desired) })
    else void update(true, desired)
  }
  const columns = [
    { title: '节点', key: 'node', width: 260, render: (_: unknown, n: Node) => <div className="node-name"><span className="node-icon"><CloudServerOutlined /></span><div className="name-cell"><button className="text-link mono" onClick={() => setSelected(n.id)}>{n.name}</button>{n.name !== n.id && <span className="cell-secondary mono">{n.id}</span>}</div></div> },
    { title: '状态', key: 'status', width: 130, render: (_: unknown, n: Node) => <Space size={4} wrap><Status value={n.status} />{isManualNode(n) ? <Tooltip title="参与偏好独立保存；领取新任务仍需节点池运行且节点就绪。"><Tag color={n.worker?.maintenance ? 'blue' : 'green'}>{n.worker?.maintenance ? '已暂停扫描' : '允许参与'}</Tag></Tooltip> : n.worker?.maintenance && <Tag color="blue">维护</Tag>}</Space> },
    { title: '当前任务', key: 'task', width: 220, render: (_: unknown, n: Node) => n.worker?.active_tasks?.length ? <div className="name-cell"><button className="text-link" onClick={() => openRun(n.worker!.active_tasks![0].run_id)}>{n.worker.active_tasks[0].run_name}</button><span className="cell-secondary">{n.worker.active_tasks.length} 个执行步骤 · {n.worker.active_tasks.map(t => t.type).filter((v, i, a) => a.indexOf(v) === i).map(t => t === 'port' ? '端口' : t === 'service' ? '服务' : t === 'poc' ? 'PoC' : 'HTTP').join(' / ')}</span></div> : <span className="muted">{n.status === 'starting' ? '等待注册' : n.status === 'draining' || n.status === 'interruption' ? '停止领取任务' : '—'}</span> },
    { title: '规格 / 可用区', key: 'spec', width: 165, render: (_: unknown, n: Node) => <div>{n.cores ? `${n.cores} 核 / ${(n.memory / 1024).toFixed(0)} GB` : n.status === 'released' ? '未记录' : '待同步'}<div className="cell-secondary mono">{n.zone || '—'}</div></div> },
    { title: 'CPU / 可用内存', key: 'metrics', width: 155, render: (_: unknown, n: Node) => {
      const m = n.worker?.metrics
      const stale = ['offline', 'released', 'unknown'].includes(n.status)
      return m?.mem_total_mib && !stale ? <div><div className="metric-mini"><span>{m.cpu_percent?.toFixed(1) ?? '—'}%</span><span className="progress-track"><i style={{ width: `${Math.min(100, m.cpu_percent || 0)}%` }} /></span></div><span className="cell-secondary">可用 {Math.round(m.mem_available_mib || 0)} / {Math.round(m.mem_total_mib)} MiB</span></div> : <span className="muted">{stale ? '—' : '待采样'}</span>
    } },
    { title: '最后心跳', key: 'time', width: 100, render: (_: unknown, n: Node) => <Tooltip title={formatTime(n.worker?.last_heartbeat)}><span className="muted">{relativeTime(n.worker?.last_heartbeat)}</span></Tooltip> },
    { title: '', key: 'more', width: 155, render: (_: unknown, n: Node) => <Space size={0}><Button type="link" size="small" onClick={() => setSelected(n.id)}>详情</Button>{canSetMaintenance(n) && <Tooltip title={n.worker!.maintenance ? '允许参与扫描；仍需节点池运行且节点就绪后才能领取新任务。' : '暂停只停止领取新任务，在途任务正常结束，不关闭服务器或释放实例。'}><Button type="link" size="small" loading={maintaining === n.worker!.id} disabled={!!maintaining && maintaining !== n.worker!.id} onClick={() => void setMaintenance(n)}>{isManualNode(n) ? n.worker!.maintenance ? '参与扫描' : '暂停扫描' : n.worker!.maintenance ? '恢复调度' : '维护'}</Button></Tooltip>}</Space> },
  ]
  return <><div className="page-bar worker-page-bar"><h1>Workers</h1><div className="page-tabs" role="tablist" aria-label="Worker 页面">{[['nodes', '节点'], ['account', '阿里云账号'], ['resources', '资源配置'], ['scheduler', '调度策略'], ['storage', '数据存储']].map(([key, label]) => <button key={key} role="tab" aria-selected={tab === key} onClick={() => setTab(key)}>{label}</button>)}</div><span className="bar-spacer" />{!['scheduler', 'storage'].includes(tab) && <Refresh onClick={() => void reload()} loading={poolData.loading && !pool} />}</div><LoadError error={poolData.error || workerData.error || cloudNodes.error || cloud.error} retry={() => void reload()} />{tab === 'nodes' ? <><div className="pool-toolbar"><Status value={pool?.enabled ? 'running' : 'stopped'} label={pool?.enabled ? '节点池运行中' : '节点池已停止'} />{pool?.provider === 'manual' && <Space size={4}><Tooltip title="当前为手动节点模式；若需自动申请阿里云实例，可直接前往阿里云账号页填写 AK/SK"><Tag>手动节点</Tag></Tooltip>{!cloud.data?.manual_locked && !cloud.data?.has_credentials && <Button size="small" type="link" onClick={() => setTab('account')}>配置阿里云</Button>}</Space>}<div className="pool-counts"><span>在线 <b>{number(pool?.healthy_workers)}</b></span><span>启动中 <b>{number(pool?.starting_workers)}</b></span><span>排空 <b>{number(pool?.draining_workers)}</b></span>{attention.length > 0 && <button className="text-link amber" onClick={() => setFilter('attention')}>需关注 {attention.length}</button>}</div><span className="bar-spacer" /><label htmlFor="worker-count">目标数量</label><InputNumber id="worker-count" aria-label="目标 Worker 数量" min={0} max={1000} precision={0} value={desired} onChange={v => { setDesired(v || 0); setDirty(true) }} /><Button type="primary" icon={pool?.enabled ? undefined : <PlayCircleOutlined />} disabled={!pool || !pool.configured || saving || (!pool.enabled && desired === 0) || (pool.enabled && desired === pool.desired_workers)} loading={saving} onClick={apply}>{pool?.enabled ? '应用数量' : pool?.provider === 'manual' ? '启用调度' : `启动 ${desired} 台`}</Button>{pool?.enabled && <Button danger icon={<StopOutlined />} disabled={saving} onClick={() => modal.confirm({ title: '停止 Worker 池？', content: pool.provider === 'manual' ? '停止派发任务，回传已有结果后排空手动节点。扫描结果会保留。' : '停止领取新任务，回传已有结果后释放全部实例。扫描结果会保留。', okText: pool.provider === 'manual' ? '停止调度' : '停止并释放', cancelText: '返回', okButtonProps: { danger: true }, onOk: () => update(false, pool.desired_workers) })}>停止</Button>}</div>{pool?.error && <Alert className="inline-alert" type="warning" showIcon title="云调度异常" description={pool.error} />}{pool && !pool.configured && <div className="prerequisite"><span>{cloud.data?.has_credentials ? '云网络尚未就绪' : '尚未配置阿里云账号'}</span><Button size="small" type="link" onClick={() => setTab(cloud.data?.has_credentials ? 'resources' : 'account')}>前往配置</Button></div>}
    {nodes.some(isManualNode) && <div className="compact-note">手动节点（含主控本机）可独立设置是否参与扫描。暂停只停止领取新任务，在途任务正常结束，不关闭服务器或释放实例。节点池停止时仍可预设参与状态，允许参与不代表立即接单。</div>}
    <section className="table-panel"><div className="filter-bar"><Segmented value={filter} onChange={setFilter} options={[{ label: `当前 ${live.length}`, value: 'current' }, { label: `需关注 ${attention.length}`, value: 'attention' }, { label: '扫描中', value: 'busy' }, { label: `已释放 ${nodes.length - live.length}`, value: 'history' }]} /><Input className="search-input" prefix={<SearchOutlined />} aria-label="搜索节点" placeholder="搜索节点 / 实例 ID" allowClear value={search} onChange={e => setSearch(e.target.value)} /></div><Table rowKey="id" size="small" columns={columns} dataSource={shown} loading={workerData.loading && !workerData.data} scroll={{ x: 1060 }} pagination={{ defaultPageSize: 50, showSizeChanger: true, pageSizeOptions: [20, 50, 100], showTotal: n => `${n} 台节点` }} locale={{ emptyText: <NoData text={filter === 'current' ? pool?.enabled ? '等待实例申请和 Agent 注册' : '节点池已停止，设置数量后启动' : '没有符合条件的节点'} /> }} /></section></> : tab === 'scheduler' ? <SchedulerPanel api={api} /> : tab === 'storage' ? <StoragePanel api={api} /> : cloud.data && <CloudSettings key={`${tab}-${cloud.data.account.revision}-${cloud.data.provider || ''}`} api={api} config={cloud.data} pool={pool} active={cloudNodes.data?.items.some(n => !n.released) || false} tab={tab} reload={reload} onSwitchTab={setTab} />}<NodeDrawer node={nodes.find(n => n.id === selected)} close={() => setSelected(undefined)} openRun={openRun} /></>
}
