import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  App as AntApp,
  Button,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Segmented,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
} from 'antd'
import type { TableProps } from 'antd'
import {
  CloudDownloadOutlined,
  DeleteOutlined,
  EditOutlined,
  KeyOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SettingOutlined,
  WalletOutlined,
} from '@ant-design/icons'
import { CopyValue, LoadError, NoData, Status, number } from '../../ui'
import { formatIcwDate, formatIcwShortTime } from '../icwFormatters'
import {
  IcwInfraClient,
  formatRefreshInterval,
  infraErrorText,
  proxyRunReasonSummary,
  proxySourceLabel,
  proxySourceReasonSummary,
  proxySourceStatusMeta,
} from './infraApi'
import type {
  HunterBalance,
  HunterEgressMode,
  HunterQuery,
  HunterQueryValues,
  ProxyInventoryResult,
  ProxyInventoryStatus,
  ProxyPoolSettings,
  ProxySource,
  ProxySourceRun,
} from './infraTypes'

export type ProxySettingsSection = 'channels' | 'hunter' | 'policy' | 'inventory'

const HUNTER_DAILY_PRESETS = [
  { label: '关闭 0', value: 0 },
  { label: '50', value: 50 },
  { label: '100', value: 100 },
  { label: '200', value: 200 },
]

const HUNTER_EGRESS_OPTIONS: Array<{ label: string; value: HunterEgressMode }> = [
  { label: '服务器直连', value: 'direct' },
  { label: '仅走国内代理', value: 'proxy' },
]

const PHASE_LABELS: Record<string, string> = {
  done: '完成',
  probing: '测活中',
  fetching: '拉取中',
  starting: '启动中',
  queued: '排队中',
  publishing: '写库中',
  inventory_add: '新增授权清单节点',
  inventory_recheck: '复查授权清单节点',
}

function ChannelsSection({
  infra,
  onChanged,
}: {
  infra: IcwInfraClient
  onChanged: () => void
}) {
  const { message } = AntApp.useApp()
  const [sources, setSources] = useState<ProxySource[]>([])
  const [runs, setRuns] = useState<ProxySourceRun[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [busyId, setBusyId] = useState('')
  const [editing, setEditing] = useState<ProxySource | null>(null)
  const [intervalForm] = Form.useForm()
  const [allowBootstrap, setAllowBootstrap] = useState(true)
  const [hunterDailyLimit, setHunterDailyLimit] = useState(0)
  const [hunterEgress, setHunterEgress] = useState<HunterEgressMode>('proxy')
  const [savingOpts, setSavingOpts] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [srcRes, runsRes, settingsRes] = await Promise.all([
        infra.listProxySources(),
        infra.listProxySourceRuns(10),
        infra.getProxyPoolSettings().catch(() => undefined),
      ])
      setSources(srcRes.items)
      setRuns(runsRes.items)
      if (settingsRes) {
        setAllowBootstrap(settingsRes.allow_direct_bootstrap ?? true)
        setHunterDailyLimit(settingsRes.hunter_source_daily_max_points ?? 0)
        setHunterEgress(settingsRes.hunter_egress_mode ?? 'proxy')
      }
      setError('')
    } catch (err) {
      setError(infraErrorText(err))
    } finally {
      setLoading(false)
    }
  }, [infra])

  useEffect(() => {
    void load()
  }, [load])

  const saveRuntimeOptions = async () => {
    setSavingOpts(true)
    try {
      const updated = await infra.saveProxyPoolSettings({
        allow_direct_bootstrap: allowBootstrap,
        hunter_source_daily_max_points: Math.max(0, Math.min(500, Number(hunterDailyLimit) || 0)),
        hunter_egress_mode: hunterEgress,
      })
      setAllowBootstrap(updated.allow_direct_bootstrap ?? allowBootstrap)
      setHunterDailyLimit(updated.hunter_source_daily_max_points ?? hunterDailyLimit)
      setHunterEgress(updated.hunter_egress_mode ?? hunterEgress)
      message.success('采集入口与预算配置已保存')
      await load()
      onChanged()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setSavingOpts(false)
    }
  }

  const handleToggle = async (source: ProxySource, enabled: boolean) => {
    setBusyId(source.id)
    try {
      await infra.patchProxySource(source.id, { enabled })
      message.success(`${proxySourceLabel(source.id)}已${enabled ? '启用' : '停用'}`)
      await load()
      onChanged()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBusyId('')
    }
  }

  const handleRefresh = async (sourceId?: string) => {
    setBusyId(sourceId || '__all__')
    try {
      const res = await infra.refreshProxySources(sourceId)
      message.success(res.message || '已启动后台采集任务')
      await load()
      onChanged()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBusyId('')
    }
  }

  const saveInterval = async () => {
    if (!editing) return
    const values = await intervalForm.validateFields()
    setBusyId(editing.id)
    try {
      await infra.patchProxySource(editing.id, {
        refresh_seconds: Number(values.refresh_seconds),
      })
      message.success('来源刷新间隔已更新')
      setEditing(null)
      await load()
      onChanged?.()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBusyId('')
    }
  }

  const columns: TableProps<ProxySource>['columns'] = [
    {
      title: '代理渠道',
      key: 'label',
      render: (_, source) => (
        <div className="name-cell">
          <strong>{proxySourceLabel(source.id) || source.label}</strong>
          <span className="cell-secondary">
            {source.kind === 'hunter' ? 'Hunter API' : '免费公开聚合'} ·{' '}
            {source.protocols.join(' / ')}
          </span>
          {source.status_note && <span className="cell-secondary">{source.status_note}</span>}
        </div>
      ),
    },
    {
      title: '状态与开关',
      key: 'enabled',
      width: 170,
      render: (_, source) => (
        <Space size={8}>
          <Switch
            size="small"
            checked={source.enabled}
            disabled={!!busyId || source.running}
            aria-label={`${source.enabled ? '停用' : '启用'}渠道 ${source.label}`}
            onChange={(checked) => void handleToggle(source, checked)}
          />
          <Tag color={source.configured ? 'success' : 'warning'}>
            {source.configured ? '已配置' : '缺 Hunter Key'}
          </Tag>
        </Space>
      ),
    },
    {
      title: '最近采集',
      key: 'stats',
      render: (_, source) => {
        const st = source.running ? 'running' : source.stats?.status
        const meta = st ? proxySourceStatusMeta(st) : undefined
        const reason = proxySourceReasonSummary(source)
        return (
          <div className="name-cell">
            <Space size={6} wrap>
              {meta ? <Tag color={meta.color}>{meta.label}</Tag> : <span className="muted">暂无记录</span>}
              {source.stats?.egress_used === 'direct_bootstrap' && (
                <Tag color="blue">冷启动直连</Tag>
              )}
              <span className="muted">
                新增 {number(source.stats?.added ?? 0)} · 全局可用 {number(source.stats?.global_ok ?? 0)}
              </span>
            </Space>
            <span className="cell-secondary">
              {formatIcwShortTime(source.last_run_at)}
              {reason ? ` · ${reason}` : ''}
            </span>
          </div>
        )
      },
    },
    {
      title: '刷新调度',
      key: 'schedule',
      width: 145,
      render: (_, source) => (
        <div className="name-cell">
          <span>每 {formatRefreshInterval(source.refresh_seconds)}</span>
          <span className="cell-secondary">下次 {formatIcwShortTime(source.next_due_at)}</span>
        </div>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 140,
      render: (_, source) => (
        <Space size={4}>
          <Button
            size="small"
            icon={<EditOutlined />}
            disabled={!!busyId || source.running}
            onClick={() => {
              intervalForm.setFieldsValue({ refresh_seconds: source.refresh_seconds })
              setEditing(source)
            }}
          >
            调度
          </Button>
          <Button
            size="small"
            icon={<PlayCircleOutlined />}
            loading={busyId === source.id}
            disabled={!!busyId || source.running || !source.configured}
            onClick={() => void handleRefresh(source.id)}
          >
            采集
          </Button>
        </Space>
      ),
    },
  ]

  const runColumns: TableProps<ProxySourceRun>['columns'] = [
    {
      title: '范围与时间',
      key: 'scope',
      render: (_, run) => (
        <div className="name-cell">
          <span>
            {run.phase?.startsWith('inventory_')
              ? PHASE_LABELS[run.phase] || run.phase
              : run.source_ids?.length
                ? run.source_ids.map((id) => proxySourceLabel(id)).join(' / ')
                : '代理来源采集'}
          </span>
          <span className="cell-secondary">{formatIcwDate(run.started_at)}</span>
        </div>
      ),
    },
    {
      title: '状态',
      key: 'status',
      width: 120,
      render: (_, run) => <Status value={run.status === 'done' ? 'succeeded' : run.status} />,
    },
    {
      title: '结果统计',
      key: 'result',
      render: (_, run) => {
        const reason = proxyRunReasonSummary(run)
        if (run.phase?.startsWith('inventory_')) {
          return (
            <div className="name-cell">
              <span className="muted">
                清单 {number(run.summary?.unique)} · 新增 {number(run.summary?.added)} · 检测{' '}
                {number(run.summary?.checked)} · 失败 {number(run.summary?.failed)}
              </span>
              {reason && <span className="cell-secondary">{reason}</span>}
            </div>
          )
        }
        return (
          <div className="name-cell">
            <Space size={6} wrap>
              <span className="muted">
                拉取 {number(run.fetched ?? 0)} · 新增 {number(run.added ?? 0)} · 可用{' '}
                {number(run.global_ok ?? 0)}
              </span>
              {(run.egress_used || run.summary?.egress_used) === 'direct_bootstrap' && (
                <Tag color="blue">冷启动直连</Tag>
              )}
            </Space>
            {reason && (
              <span className={run.status === 'failed' ? 'error-text' : 'cell-secondary'}>
                {reason}
              </span>
            )}
          </div>
        )
      },
    },
  ]

  return (
    <div className="infra-drawer-section">
      <div className="infra-section-head">
        <h3>代理来源渠道</h3>
        <Space>
          <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
            刷新状态
          </Button>
          <Button
            type="primary"
            icon={<CloudDownloadOutlined />}
            loading={busyId === '__all__'}
            disabled={!!busyId}
            onClick={() => void handleRefresh()}
          >
            全部立即采集
          </Button>
        </Space>
      </div>
      <div className="infra-card-box infra-runtime-bar">
        <div className="infra-runtime-grid">
          <div className="infra-runtime-field">
            <span className="infra-runtime-label">空池冷启动直连</span>
            <Space size={8}>
              <Switch
                size="small"
                checked={allowBootstrap}
                aria-label="空池冷启动直连"
                onChange={setAllowBootstrap}
              />
              <span className="cell-secondary">池空时直连拉取公开代理列表</span>
            </Space>
          </div>
          <div className="infra-runtime-field">
            <span className="infra-runtime-label">Hunter 出口方式</span>
            <Segmented
              size="small"
              value={hunterEgress}
              options={HUNTER_EGRESS_OPTIONS}
              onChange={(val) => setHunterEgress(val as HunterEgressMode)}
            />
          </div>
          <div className="infra-runtime-field infra-runtime-budget">
            <span className="infra-runtime-label">Hunter 每日采集积分上限</span>
            <Space size={6} wrap>
              <InputNumber
                size="small"
                min={0}
                max={500}
                precision={0}
                value={hunterDailyLimit}
                aria-label="Hunter 每日采集积分上限"
                onChange={(val) => setHunterDailyLimit(Number(val ?? 0))}
                style={{ width: 92 }}
              />
              {HUNTER_DAILY_PRESETS.map((preset) => (
                <Button
                  key={preset.value}
                  size="small"
                  type={hunterDailyLimit === preset.value ? 'primary' : 'default'}
                  ghost={hunterDailyLimit === preset.value}
                  onClick={() => setHunterDailyLimit(preset.value)}
                >
                  {preset.label}
                </Button>
              ))}
            </Space>
          </div>
        </div>
        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
          <Button size="small" type="primary" loading={savingOpts} onClick={() => void saveRuntimeOptions()}>
            保存采集配置
          </Button>
        </div>
      </div>
      <LoadError error={error} retry={() => void load()} />
      <Table<ProxySource>
        rowKey="id"
        size="small"
        columns={columns}
        dataSource={sources}
        loading={loading && !sources.length}
        pagination={false}
        scroll={{ x: 700 }}
      />
      <div className="infra-section-head" style={{ marginTop: 8 }}>
        <h3>近期采集记录</h3>
      </div>
      <Table<ProxySourceRun>
        rowKey={(run) => run.run_id || run.id || `${run.started_at}-${run.status}`}
        size="small"
        columns={runColumns}
        dataSource={runs}
        loading={loading && !runs.length}
        pagination={false}
        locale={{ emptyText: <NoData text="暂无渠道采集记录" /> }}
      />
      <Modal
        title={`调整刷新间隔 · ${editing ? proxySourceLabel(editing.id) : ''}`}
        open={!!editing}
        onCancel={() => setEditing(null)}
        onOk={() => void saveInterval()}
        okText="保存间隔"
        cancelText="取消"
        confirmLoading={!!editing && busyId === editing.id}
        destroyOnHidden
      >
        <Form form={intervalForm} layout="vertical">
          <Form.Item
            name="refresh_seconds"
            label="刷新间隔（秒）"
            extra="允许范围 300–604800 秒（5 分钟至 7 天）。"
            rules={[
              { required: true, message: '请输入刷新间隔' },
              { type: 'number', min: 300, max: 604800, message: '须在 300–604800 秒之间' },
            ]}
          >
            <InputNumber min={300} max={604800} precision={0} style={{ width: '100%' }} suffix="秒" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}

function HunterSection({
  infra,
  onChanged,
}: {
  infra: IcwInfraClient
  onChanged: () => void
}) {
  const { message } = AntApp.useApp()
  const [queries, setQueries] = useState<HunterQuery[]>([])
  const [poolSettings, setPoolSettings] = useState<ProxyPoolSettings>()
  const [balance, setBalance] = useState<HunterBalance>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')
  const [hunterKeyInput, setHunterKeyInput] = useState('')
  const [editor, setEditor] = useState<HunterQuery | 'new' | null>(null)
  const [queryForm] = Form.useForm<HunterQueryValues>()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [qRes, sRes] = await Promise.all([
        infra.listHunterQueries(),
        infra.getProxyPoolSettings(),
      ])
      setQueries(qRes.items)
      setPoolSettings(sRes)
      setError('')
    } catch (err) {
      setError(infraErrorText(err))
    } finally {
      setLoading(false)
    }
  }, [infra])

  useEffect(() => {
    void load()
  }, [load])

  const saveHunterKey = async (value: string) => {
    setBusy('key')
    try {
      const updated = await infra.saveProxyPoolSettings({ hunter_key: value })
      setPoolSettings(updated)
      setHunterKeyInput('')
      message.success(value ? 'Hunter API Key 已安全更新' : 'Hunter API Key 已清空')
      onChanged()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBusy('')
    }
  }

  const queryBalance = async () => {
    setBusy('balance')
    try {
      const data = await infra.getHunterBalance()
      setBalance(data)
      if (!data.configured) {
        message.warning('尚未配置 Hunter API Key')
      }
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBusy('')
    }
  }

  const toggleQuery = async (row: HunterQuery, enabled: boolean) => {
    setBusy(row.id)
    try {
      await infra.updateHunterQuery(row.id, {
        syntax: row.syntax,
        label: row.label,
        page_size: row.page_size,
        pages: row.pages,
        enabled,
      })
      message.success(enabled ? '规则已启用' : '规则已停用')
      await load()
      onChanged()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBusy('')
    }
  }

  const runQueryNow = async (row: HunterQuery) => {
    setBusy(`run:${row.id}`)
    try {
      const res = await infra.runHunterQuery(row.id)
      message.success(res.message || `新增 ${res.added} 个节点`)
      await load()
      onChanged()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBusy('')
    }
  }

  const deleteQuery = async (row: HunterQuery) => {
    setBusy(`del:${row.id}`)
    try {
      await infra.deleteHunterQuery(row.id)
      message.success('Hunter 规则已删除')
      await load()
      onChanged()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBusy('')
    }
  }

  const openEditor = (target: HunterQuery | 'new') => {
    setEditor(target)
    if (target === 'new') {
      queryForm.setFieldsValue({
        label: '',
        syntax: '',
        pages: 1,
        page_size: 10,
        enabled: true,
      })
    } else {
      queryForm.setFieldsValue({
        label: target.label,
        syntax: target.syntax,
        pages: target.pages,
        page_size: target.page_size,
        enabled: target.enabled,
      })
    }
  }

  const submitQuery = async () => {
    const values = await queryForm.validateFields()
    setBusy('save-query')
    try {
      const payload: HunterQueryValues = {
        syntax: values.syntax.trim(),
        label: (values.label || '').trim(),
        pages: Number(values.pages),
        page_size: Number(values.page_size),
        enabled: Boolean(values.enabled),
      }
      if (editor === 'new') {
        await infra.createHunterQuery(payload)
        message.success('Hunter 规则已创建')
      } else if (editor) {
        await infra.updateHunterQuery(editor.id, payload)
        message.success('Hunter 规则已更新')
      }
      setEditor(null)
      await load()
      onChanged()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBusy('')
    }
  }

  const columns: TableProps<HunterQuery>['columns'] = [
    {
      title: '名称 / Hunter 语法',
      key: 'syntax',
      render: (_, row) => (
        <div className="name-cell">
          <strong>{row.label || '未命名规则'}</strong>
          <CopyValue value={row.syntax} label={row.syntax} />
          {row.last_error && <span className="error-text">{row.last_error}</span>}
        </div>
      ),
    },
    {
      title: '分页配额',
      key: 'pages',
      width: 96,
      render: (_, row) => (
        <span className="mono">
          {row.pages} × {row.page_size}
        </span>
      ),
    },
    {
      title: '最近命中',
      key: 'hit',
      width: 110,
      render: (_, row) => (
        <div className="name-cell">
          <span className="mono">
            {number(row.last_hit_count)} / {number(row.last_total)}
          </span>
          <span className="cell-secondary">{formatIcwShortTime(row.last_run_at)}</span>
        </div>
      ),
    },
    {
      title: '启用',
      key: 'enabled',
      width: 68,
      render: (_, row) => (
        <Switch
          size="small"
          checked={row.enabled}
          disabled={!!busy}
          aria-label={`${row.enabled ? '停用' : '启用'}规则 ${row.label || row.id}`}
          onChange={(checked) => void toggleQuery(row, checked)}
        />
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 140,
      render: (_, row) => (
        <Space size={4}>
          <Tooltip title="立即执行此规则拉取并测活">
            <Button
              size="small"
              type="link"
              icon={<PlayCircleOutlined />}
              loading={busy === `run:${row.id}`}
              disabled={!!busy || row.running}
              onClick={() => void runQueryNow(row)}
            >
              执行
            </Button>
          </Tooltip>
          <Button
            size="small"
            type="text"
            icon={<EditOutlined />}
            aria-label={`编辑规则 ${row.label || row.id}`}
            onClick={() => openEditor(row)}
          />
          <Popconfirm title="删除这条 Hunter 语法？" onConfirm={() => void deleteQuery(row)}>
            <Button
              size="small"
              type="text"
              danger
              icon={<DeleteOutlined />}
              aria-label={`删除规则 ${row.label || row.id}`}
              disabled={!!busy}
            />
          </Popconfirm>
        </Space>
      ),
    },
  ]

  return (
    <div className="infra-drawer-section">
      <div className="infra-card-box">
        <div className="infra-section-head">
          <Space size={8}>
            <KeyOutlined />
            <strong>Hunter API Key 与积分预算</strong>
            <Tag color={poolSettings?.has_hunter_key ? 'success' : 'warning'}>
              {poolSettings?.has_hunter_key ? '已配置密钥' : '未配置 Key'}
            </Tag>
          </Space>
          <Button
            size="small"
            icon={<WalletOutlined />}
            loading={busy === 'balance'}
            disabled={!!busy}
            onClick={() => void queryBalance()}
          >
            查询账户积分
          </Button>
        </div>
        <Space.Compact style={{ width: '100%' }}>
          <Input.Password
            value={hunterKeyInput}
            autoComplete="new-password"
            placeholder={
              poolSettings?.has_hunter_key
                ? '已加密保存（与子域名源共用）· 输入新 Key 覆盖'
                : '输入 Hunter API Key'
            }
            onChange={(e) => setHunterKeyInput(e.target.value)}
          />
          <Button
            type="primary"
            loading={busy === 'key'}
            disabled={!hunterKeyInput.trim() || !!busy}
            onClick={() => void saveHunterKey(hunterKeyInput.trim())}
          >
            保存 Key
          </Button>
          {poolSettings?.has_hunter_key && (
            <Popconfirm title="确认清空已保存的 Hunter Key？" onConfirm={() => void saveHunterKey('')}>
              <Button danger disabled={!!busy}>
                清空
              </Button>
            </Popconfirm>
          )}
        </Space.Compact>
        {balance && (
          <div className="infra-balance-strip">
            <Tag color={balance.configured ? 'success' : 'warning'}>
              {balance.configured ? 'Key 有效' : '未配置'}
            </Tag>
            <span>
              出口：<b>{balance.egress === 'direct' ? '本机直连' : '代理池'}</b>
            </span>
            <span>
              免费剩余：<b>{number(balance.rest_free_point ?? 0)}</b>
            </span>
            <span>
              当日免费额度：<b>{number(balance.day_free_point ?? 0)}</b>
            </span>
            <span>
              权益剩余：<b>{number(balance.rest_equity_point ?? 0)}</b>
            </span>
          </div>
        )}
      </div>

      <div className="infra-section-head">
        <h3>Hunter 检索规则（{queries.length}）</h3>
        <Space>
          <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
            刷新
          </Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={() => openEditor('new')}>
            新增语法
          </Button>
        </Space>
      </div>

      <LoadError error={error} retry={() => void load()} />

      <Table<HunterQuery>
        rowKey="id"
        size="small"
        columns={columns}
        dataSource={queries}
        loading={loading && !queries.length}
        pagination={{ pageSize: 10 }}
        locale={{ emptyText: <NoData text="暂无 Hunter 检索语法" /> }}
      />

      <Modal
        title={editor === 'new' ? '新增 Hunter 语法' : '编辑 Hunter 语法'}
        open={!!editor}
        onCancel={() => setEditor(null)}
        onOk={() => void submitQuery()}
        okText="保存语法"
        cancelText="取消"
        confirmLoading={busy === 'save-query'}
        destroyOnHidden
      >
        <Form form={queryForm} layout="vertical">
          <Form.Item name="label" label="规则名称" rules={[{ max: 120 }]}>
            <Input placeholder="例如：国内 SOCKS5 出口节点" />
          </Form.Item>
          <Form.Item
            name="syntax"
            label="Hunter 查询语法"
            rules={[
              { required: true, whitespace: true, message: '请输入 Hunter 语法' },
              { max: 4000 },
            ]}
          >
            <Input.TextArea
              rows={4}
              className="mono"
              placeholder={'protocol="socks5" && ip.country="CN"'}
            />
          </Form.Item>
          <div className="infra-form-grid">
            <Form.Item name="pages" label="拉取页数（1–5）" rules={[{ required: true }]}>
              <InputNumber min={1} max={5} precision={0} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item name="page_size" label="每页条数（1–50）" rules={[{ required: true }]}>
              <InputNumber min={1} max={50} precision={0} style={{ width: '100%' }} />
            </Form.Item>
          </div>
          <Form.Item name="enabled" label="启用自动调度" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}

function PolicySection({
  infra,
  onChanged,
}: {
  infra: IcwInfraClient
  onChanged: () => void
}) {
  const { message } = AntApp.useApp()
  const [settings, setSettings] = useState<ProxyPoolSettings>()
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [form] = Form.useForm()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const data = await infra.getProxyPoolSettings()
      setSettings(data)
      form.setFieldsValue({
        fetch_hours: Number((data.fetch_interval_seconds / 3600).toFixed(2)),
        probe_minutes: Number((data.probe_interval_seconds / 60).toFixed(2)),
        probe_concurrency: data.probe_concurrency,
        failure_threshold: data.failure_threshold,
        cleanup_days: data.cleanup_days,
        allow_direct_bootstrap: data.allow_direct_bootstrap ?? true,
        hunter_source_daily_max_points: data.hunter_source_daily_max_points ?? 0,
        hunter_egress_mode: data.hunter_egress_mode ?? 'proxy',
      })
      setError('')
    } catch (err) {
      setError(infraErrorText(err))
    } finally {
      setLoading(false)
    }
  }, [infra, form])

  useEffect(() => {
    void load()
  }, [load])

  const watchedDailyPoints = Form.useWatch('hunter_source_daily_max_points', form)

  const onFinish = async (values: {
    fetch_hours: number
    probe_minutes: number
    probe_concurrency: number
    failure_threshold: number
    cleanup_days: number
    allow_direct_bootstrap: boolean
    hunter_source_daily_max_points: number
    hunter_egress_mode: HunterEgressMode
  }) => {
    setSaving(true)
    setError('')
    try {
      const updated = await infra.saveProxyPoolSettings({
        fetch_interval_seconds: Math.round(values.fetch_hours * 3600),
        probe_interval_seconds: Math.round(values.probe_minutes * 60),
        probe_concurrency: values.probe_concurrency,
        failure_threshold: values.failure_threshold,
        cleanup_days: values.cleanup_days,
        allow_direct_bootstrap: Boolean(values.allow_direct_bootstrap),
        hunter_source_daily_max_points: Number(values.hunter_source_daily_max_points ?? 0),
        hunter_egress_mode: values.hunter_egress_mode,
      })
      setSettings(updated)
      message.success('探测与调度策略已保存')
      onChanged()
    } catch (err) {
      setError(infraErrorText(err))
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="infra-drawer-section">
      <div className="infra-section-head">
        <h3>探测与调度策略</h3>
        <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
          刷新
        </Button>
      </div>
      <LoadError error={error} retry={() => void load()} />
      <Form form={form} layout="vertical" requiredMark={false} onFinish={(v) => void onFinish(v)}>
        <div className="infra-form-grid">
          <Form.Item
            name="fetch_hours"
            label="Hunter 拉取间隔"
            extra="1–168 小时"
            rules={[{ required: true, message: '请输入拉取间隔' }]}
          >
            <InputNumber min={1} max={168} precision={2} style={{ width: '100%' }} suffix="小时" />
          </Form.Item>
          <Form.Item
            name="probe_minutes"
            label="后台探活间隔"
            extra="5–43200 分钟"
            rules={[{ required: true, message: '请输入探活间隔' }]}
          >
            <InputNumber min={5} max={43200} precision={2} style={{ width: '100%' }} suffix="分钟" />
          </Form.Item>
          <Form.Item
            name="probe_concurrency"
            label="探活并发上限"
            extra="受 2 vCPU 宿主保护上限 20"
            rules={[{ required: true }]}
          >
            <InputNumber min={1} max={20} precision={0} style={{ width: '100%' }} suffix="个" />
          </Form.Item>
          <Form.Item
            name="failure_threshold"
            label="连续失败隔离阈值"
            extra="1–20 次"
            rules={[{ required: true }]}
          >
            <InputNumber min={1} max={20} precision={0} style={{ width: '100%' }} suffix="次" />
          </Form.Item>
          <Form.Item
            name="cleanup_days"
            label="失效节点保留天数"
            extra="1–365 天"
            rules={[{ required: true }]}
          >
            <InputNumber min={1} max={365} precision={0} style={{ width: '100%' }} suffix="天" />
          </Form.Item>
          <Form.Item
            name="allow_direct_bootstrap"
            label="空池冷启动直连"
            extra="池空时直连拉取公开代理列表"
            valuePropName="checked"
          >
            <Switch />
          </Form.Item>
          <Form.Item
            name="hunter_egress_mode"
            label="Hunter 出口方式"
            extra="选择由服务器直连或经国内可用代理访问 Hunter"
            rules={[{ required: true }]}
          >
            <Segmented options={HUNTER_EGRESS_OPTIONS} />
          </Form.Item>
          <Form.Item
            label="Hunter 每日采集积分上限"
            extra="0–500，设为 0 时跳过渠道预算"
            style={{ gridColumn: '1 / -1' }}
          >
            <Space size={8} wrap>
              <Form.Item name="hunter_source_daily_max_points" noStyle rules={[{ required: true }]}>
                <InputNumber min={0} max={500} precision={0} style={{ width: 120 }} suffix="分" />
              </Form.Item>
              {HUNTER_DAILY_PRESETS.map((preset) => (
                <Button
                  key={preset.value}
                  size="small"
                  type={watchedDailyPoints === preset.value ? 'primary' : 'default'}
                  ghost={watchedDailyPoints === preset.value}
                  onClick={() => form.setFieldValue('hunter_source_daily_max_points', preset.value)}
                >
                  {preset.label}
                </Button>
              ))}
            </Space>
          </Form.Item>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
          <span className="muted">
            最近拉取 {formatIcwShortTime(settings?.last_fetch_at)} · 最近探活{' '}
            {formatIcwShortTime(settings?.last_probe_at)} · 最近保存{' '}
            {formatIcwShortTime(settings?.updated_at)}
          </span>
          <Button type="primary" htmlType="submit" loading={saving} disabled={loading || !settings}>
            保存调度策略
          </Button>
        </div>
      </Form>
      {settings?.last_error && (
        <Alert type="warning" showIcon title="最近调度异常" description={settings.last_error} />
      )}
    </div>
  )
}

function InventorySection({
  infra,
  onChanged,
}: {
  infra: IcwInfraClient
  onChanged: () => void
}) {
  const [status, setStatus] = useState<ProxyInventoryStatus>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [syncing, setSyncing] = useState<'' | 'add' | 'recheck'>('')
  const [syncResult, setSyncResult] = useState<ProxyInventoryResult>()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const data = await infra.getProxyInventoryStatus()
      setStatus(data)
      setError('')
    } catch (err) {
      setError(infraErrorText(err))
    } finally {
      setLoading(false)
    }
  }, [infra])

  useEffect(() => {
    void load()
  }, [load])

  const triggerSync = async (mode: 'add' | 'recheck') => {
    setSyncing(mode)
    setError('')
    try {
      const result = await infra.syncProxyInventory(mode)
      setSyncResult(result)
      onChanged()
    } catch (err) {
      setError(infraErrorText(err))
    } finally {
      setSyncing('')
    }
  }

  return (
    <div className="infra-drawer-section">
      <div className="infra-section-head">
        <h3>只读授权清单状态</h3>
        <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
          刷新状态
        </Button>
      </div>
      <LoadError error={error} retry={() => void load()} />
      {status && (
        <Alert
          type={status.enabled ? 'success' : 'info'}
          showIcon
          icon={<SafetyCertificateOutlined />}
          title={
            status.enabled
              ? `服务端授权清单已就绪（${number(status.count ?? 0)} 个节点）`
              : '授权清单同步仅限本地 UDS 管理通道'
          }
          description={status.message}
        />
      )}
      <div className="infra-card-box">
        <strong>安全边界说明</strong>
        <p className="muted">
          授权代理清单文件与凭证由运维人员在宿主机配置；Web 控制面仅展示只读状态，不向浏览器回传清单节点或密码。
        </p>
        <code className="mono">python3 scripts/sync_proxy_inventory.py --mode add</code>
        <code className="mono">python3 scripts/sync_proxy_inventory.py --mode recheck</code>
      </div>
      {status?.enabled && (
        <Space>
          <Button
            type="primary"
            loading={syncing === 'add'}
            disabled={!!syncing}
            onClick={() => void triggerSync('add')}
          >
            新增清单节点
          </Button>
          <Button
            loading={syncing === 'recheck'}
            disabled={!!syncing}
            onClick={() => void triggerSync('recheck')}
          >
            复查已有节点
          </Button>
        </Space>
      )}
      {syncResult && (
        <div className="infra-card-box" role="status">
          <Space>
            <Status value={syncResult.status} />
            <span>{syncResult.message}</span>
          </Space>
          <span className="muted">
            清单 {syncResult.unique} · 新增 {syncResult.added} · 检测 {syncResult.checked} · 通过{' '}
            {syncResult.ok} · 失败 {syncResult.failed} · 跳过 {syncResult.skipped}
          </span>
        </div>
      )}
    </div>
  )
}

const SECTION_TITLES: Record<ProxySettingsSection, string> = {
  channels: '代理来源渠道',
  hunter: 'Hunter 规则与积分',
  policy: '探测与调度策略',
  inventory: '只读授权清单状态',
}

export function ProxySettingsModal({
  infra,
  section,
  onChangeSection,
  onClose,
  onChanged,
}: {
  infra: IcwInfraClient
  section: ProxySettingsSection | null
  onChangeSection: (next: ProxySettingsSection) => void
  onClose: () => void
  onChanged: () => void
}) {
  return (
    <Modal
      title={
        <Space size={8}>
          <SettingOutlined />
          <span>{section ? SECTION_TITLES[section] : '代理池设置'}</span>
        </Space>
      }
      centered
      width={840}
      footer={null}
      open={!!section}
      onCancel={onClose}
      destroyOnHidden
    >
      {section && (
        <div className="wb-modal-body-scroll">
          <div className="infra-drawer-nav">
            <Segmented
              value={section}
              onChange={(val) => onChangeSection(val as ProxySettingsSection)}
              options={[
                { label: '代理来源渠道', value: 'channels' },
                { label: 'Hunter 规则与积分', value: 'hunter' },
                { label: '探测与调度策略', value: 'policy' },
                { label: '只读授权清单状态', value: 'inventory' },
              ]}
            />
          </div>
          {section === 'channels' && <ChannelsSection infra={infra} onChanged={onChanged} />}
          {section === 'hunter' && <HunterSection infra={infra} onChanged={onChanged} />}
          {section === 'policy' && <PolicySection infra={infra} onChanged={onChanged} />}
          {section === 'inventory' && <InventorySection infra={infra} onChanged={onChanged} />}
        </div>
      )}
    </Modal>
  )
}
