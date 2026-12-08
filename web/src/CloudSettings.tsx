import { useEffect, useRef, useState } from 'react'
import { Alert, App as AntApp, Button, Descriptions, Form, Input, InputNumber, Space, Tag, Typography } from 'antd'
import { CloudOutlined } from '@ant-design/icons'
import { ApiClient, type CloudConfig, type Pool, formatTime } from './api'
import { LoadError, Status, usePageActive } from './ui'

function sourceTag(source?: string) {
  if (source === 'env') return <Tag color="purple">环境变量</Tag>
  if (source === 'saved') return <Tag color="blue">已覆盖</Tag>
  if (source === 'auto' || source === 'inline') return <Tag color="green">自动识别</Tag>
  if (source === 'missing') return <Tag color="orange">待检测</Tag>
  return null
}

export function CloudSettings({ api, config, pool, active, tab, reload, onSwitchTab }: { api: ApiClient; config: CloudConfig; pool?: Pool; active: boolean; tab: string; reload: () => Promise<void>; onSwitchTab: (next: string) => void }) {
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
