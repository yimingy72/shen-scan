import { useCallback, useEffect, useMemo, useState, type Key } from 'react'
import {
  Alert,
  App as AntApp,
  Button,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Radio,
  Segmented,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
} from 'antd'
import type { TableProps } from 'antd'
import {
  ApiOutlined,
  ClearOutlined,
  DeleteOutlined,
  EditOutlined,
  ExperimentOutlined,
  ImportOutlined,
  KeyOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SearchOutlined,
  SettingOutlined,
} from '@ant-design/icons'
import { CopyValue, LoadError, NoData, Status, number } from '../../ui'
import { useDebouncedValue } from '../../useLoad'
import type { OverviewResponse } from '../icwTypes'
import { formatIcwShortTime } from '../icwFormatters'
import {
  IcwInfraClient,
  InfraApiError,
  classifyProbeOutcome,
  cooldownSecondsFromMessage,
  formatManualProxyDisplayUrl,
  hostForUrl,
  infraErrorText,
  maskProxyUrlCredentials,
  parseProxyBatchInput,
  planManualProxyEdit,
  proxySourceLabel,
  regionLabel,
  summarizeProxyImport,
} from './infraApi'
import { ProxySettingsDrawers, type ProxyDrawerSection } from './ProxySettingsDrawers'
import type {
  HunterQuery,
  InfraSettingsResponse,
  ManualProxy,
  ManualProxyImportResponse,
  ProxyPoolNode,
  ProxyPoolNodeList,
  ProxyPoolSettings,
  ProxyRegion,
  ProxySource,
} from './infraTypes'

type PoolOrigin = 'pool' | 'manual'

type ProbeBanner = {
  scope: string
  ok: number
  cooling: number
  failed: number
  message: string
}

const MANUAL_STATUS_OPTIONS = [
  { value: '', label: '全部状态' },
  { value: 'ok', label: '健康' },
  { value: 'testing', label: '检测中' },
  { value: 'configured', label: '待检测' },
  { value: 'error', label: '异常' },
  { value: 'dead', label: '失效' },
  { value: 'cooling', label: '冷却中' },
]

function manualStatusInfo(status: string): { value: string; label: string } {
  if (status === 'ok' || status === 'ready') return { value: 'ready', label: '健康' }
  if (status === 'testing') return { value: 'running', label: '检测中' }
  if (status === 'configured') return { value: 'unknown', label: '待检测' }
  if (status === 'error') return { value: 'failed', label: '异常' }
  if (status === 'dead') return { value: 'offline', label: '失效' }
  return { value: status, label: status }
}

function poolStatusInfo(status: ProxyPoolNode['status']): { value: string; label: string } {
  if (status === 'active') return { value: 'ready', label: '健康' }
  if (status === 'probing') return { value: 'running', label: '探测中' }
  return { value: 'offline', label: '失效' }
}

function ManualProxyEditorModal({
  infra,
  node,
  onClose,
  onSaved,
}: {
  infra: IcwInfraClient
  node: ManualProxy | 'new'
  onClose: () => void
  onSaved: () => void
}) {
  const { message, modal } = AntApp.useApp()
  const [form] = Form.useForm()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const isNew = node === 'new'
  const [pwdMode, setPwdMode] = useState<'keep' | 'replace'>(
    !isNew && node.has_password ? 'keep' : 'replace',
  )

  const submit = async (values: {
    proxy_url?: string
    scheme?: ManualProxy['scheme']
    host?: string
    port?: number
    region_hint?: ProxyRegion
    username?: string
    password?: string
    enabled: boolean
  }) => {
    setError('')
    if (isNew) {
      setBusy(true)
      try {
        await infra.createManualProxy({
          proxy_url: (values.proxy_url || '').trim(),
          enabled: Boolean(values.enabled),
          region_hint: values.region_hint || 'unknown',
        })
        message.success('手动代理已添加，工信部测活通过后将参与选路')
        onSaved()
        onClose()
      } catch (err) {
        setError(infraErrorText(err))
      } finally {
        setBusy(false)
      }
      return
    }

    const plan = planManualProxyEdit(node, {
      scheme: values.scheme!,
      host: values.host!,
      port: Number(values.port),
      region_hint: values.region_hint || 'unknown',
      username: values.username ?? '',
      password: values.password ?? '',
      enabled: Boolean(values.enabled),
      mode: pwdMode,
    })

    if (plan.action === 'update' && plan.clearsPassword) {
      const confirmed = await new Promise<boolean>((resolve) => {
        modal.confirm({
          title: '确认清空已保存密码？',
          content: '密码留空将移除此入口的认证信息；若上游代理需要认证则会测活失败。',
          okText: '清空并保存',
          okButtonProps: { danger: true },
          cancelText: '返回修改',
          onOk: () => resolve(true),
          onCancel: () => resolve(false),
        })
      })
      if (!confirmed) return
    }

    setBusy(true)
    try {
      if (plan.action === 'toggle') {
        await infra.toggleManualProxy(node.id)
        message.success('启用意图已更新，已保存密码保持不变')
      } else {
        await infra.updateManualProxy(node.id, plan.body)
        message.success(
          plan.body.keep_password
            ? '手动代理已更新，原密码保留；请重新测活'
            : '手动代理已更新，请重新测活',
        )
      }
      onSaved()
      onClose()
    } catch (err) {
      setError(infraErrorText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      title={isNew ? '新增手动代理节点' : `编辑手动代理 · ${hostForUrl(node.host)}:${node.port}`}
      open
      onCancel={onClose}
      onOk={() => form.submit()}
      okText="保存节点"
      cancelText="取消"
      confirmLoading={busy}
      destroyOnHidden
      width={540}
    >
      {!isNew && (
        <div className="infra-modal-meta">
          <span className="mono">{formatManualProxyDisplayUrl(node)}</span>
          <Tag color={node.has_password ? 'success' : 'default'}>
            {node.has_password ? '已保存加密密码（不回显）' : '无认证密码'}
          </Tag>
        </div>
      )}
      <Form
        form={form}
        layout="vertical"
        requiredMark={false}
        onFinish={(vals) => void submit(vals)}
        initialValues={
          isNew
            ? { proxy_url: '', region_hint: 'unknown', enabled: true }
            : {
                scheme: node.scheme,
                host: node.host,
                port: node.port,
                region_hint: node.region_hint || 'unknown',
                username: node.username || '',
                password: '',
                enabled: node.enabled,
              }
        }
      >
        {isNew ? (
          <>
            <Form.Item
              name="proxy_url"
              label="代理地址"
              extra="支持 http / https / socks5 / socks5h，如 http://user:pass@198.51.100.2:8080"
              rules={[
                { required: true, message: '请输入代理地址' },
                {
                  validator: (_, value) => {
                    const parsed = parseProxyBatchInput(value || '')
                    if (!value || (parsed.valid === 1 && parsed.invalid === 0 && !parsed.hasSocks4)) {
                      return Promise.resolve()
                    }
                    if (parsed.hasSocks4) {
                      return Promise.reject(new Error('手动代理不支持 SOCKS4，请添加到自动代理池'))
                    }
                    return Promise.reject(new Error('请输入有效的 HTTP / HTTPS / SOCKS5 代理地址'))
                  },
                },
              ]}
            >
              <Input.Password
                autoComplete="new-password"
                placeholder="http://198.51.100.2:8080"
              />
            </Form.Item>
            <Form.Item name="region_hint" label="地区提示">
              <Select
                options={[
                  { value: 'unknown', label: '自动 / 未知' },
                  { value: 'cn', label: '中国大陆 (CN)' },
                  { value: 'overseas', label: '海外' },
                ]}
              />
            </Form.Item>
          </>
        ) : (
          <>
            <div className="infra-form-grid">
              <Form.Item name="scheme" label="协议" rules={[{ required: true }]}>
                <Select
                  options={['http', 'https', 'socks5', 'socks5h'].map((s) => ({
                    value: s,
                    label: s.toUpperCase(),
                  }))}
                />
              </Form.Item>
              <Form.Item name="region_hint" label="地区提示">
                <Select
                  options={[
                    { value: 'unknown', label: '未知地区' },
                    { value: 'cn', label: '中国大陆 (CN)' },
                    { value: 'overseas', label: '海外' },
                  ]}
                />
              </Form.Item>
              <Form.Item
                name="host"
                label="主机 / IP"
                rules={[
                  { required: true, message: '请输入主机' },
                  { pattern: /^[^\s/@]+$/, message: '主机不能包含协议或凭证' },
                ]}
              >
                <Input placeholder="proxy.example.com" />
              </Form.Item>
              <Form.Item name="port" label="端口" rules={[{ required: true, message: '请输入端口' }]}>
                <InputNumber min={1} max={65535} precision={0} style={{ width: '100%' }} />
              </Form.Item>
            </div>
            {node.has_password && (
              <Form.Item label="密码策略">
                <Radio.Group
                  value={pwdMode}
                  onChange={(e) => setPwdMode(e.target.value)}
                  options={[
                    { value: 'keep', label: '保留已保存密码' },
                    { value: 'replace', label: '修改或清空密码' },
                  ]}
                />
              </Form.Item>
            )}
            <div className="infra-form-grid">
              <Form.Item name="username" label="用户名">
                <Input
                  autoComplete="off"
                  disabled={pwdMode === 'keep' && node.has_password}
                  placeholder="无认证可留空"
                />
              </Form.Item>
              <Form.Item name="password" label="密码">
                <Input.Password
                  autoComplete="new-password"
                  disabled={pwdMode === 'keep' && node.has_password}
                  placeholder={
                    pwdMode === 'keep' && node.has_password
                      ? '保留原密码不变'
                      : '输入新密码（留空将清空）'
                  }
                />
              </Form.Item>
            </div>
          </>
        )}
        <Form.Item name="enabled" label="启用此代理" valuePropName="checked">
          <Switch />
        </Form.Item>
        {error && <Alert type="error" showIcon title={error} />}
      </Form>
    </Modal>
  )
}

function BatchImportModal({
  infra,
  target,
  onClose,
  onImported,
}: {
  infra: IcwInfraClient
  target: PoolOrigin
  onClose: () => void
  onImported: () => void
}) {
  const [content, setContent] = useState('')
  const [enabled, setEnabled] = useState(true)
  const [onlyHealthy, setOnlyHealthy] = useState(false)
  const [probeOnAdd, setProbeOnAdd] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [manualResult, setManualResult] = useState<ManualProxyImportResponse>()
  const [poolResult, setPoolResult] = useState<{
    added: number
    duplicates: number
    invalid: number
    probing: number
    failed?: number
    errors: { line: number; detail: string }[]
  }>()

  const preview = useMemo(() => parseProxyBatchInput(content), [content])
  const isManual = target === 'manual'

  const submit = async () => {
    setBusy(true)
    setError('')
    setManualResult(undefined)
    setPoolResult(undefined)
    try {
      if (isManual) {
        const res = await infra.importManualProxies(content, {
          enabled,
          only_healthy: onlyHealthy,
        })
        setManualResult(res)
      } else {
        const res = await infra.addManualProxyPoolNodes(content, probeOnAdd, onlyHealthy)
        setPoolResult(res)
      }
      setContent('')
      onImported()
    } catch (err) {
      setError(infraErrorText(err))
    } finally {
      setBusy(false)
    }
  }

  const manualSummary = manualResult ? summarizeProxyImport(manualResult, onlyHealthy) : null

  return (
    <Modal
      title={isManual ? '批量导入手动代理（TXT / JSON）' : '手动加入自动代理池（TXT / JSON）'}
      open
      onCancel={onClose}
      width={600}
      footer={
        <Space>
          <Button onClick={onClose}>关闭</Button>
          <Button
            type="primary"
            loading={busy}
            disabled={
              !preview.valid ||
              (isManual && preview.hasSocks4) ||
              preview.valid + preview.invalid + preview.duplicates > 1000
            }
            onClick={() => void submit()}
          >
            {isManual ? '导入到手动代理' : '加入到自动代理池'}
          </Button>
        </Space>
      }
    >
      <p className="muted" style={{ marginBottom: 10 }}>
        每行一条代理地址，或粘贴 JSON 数组 / <code>{'{"proxies": [...]}'}</code>（单次最多 1,000 条，重复节点不会覆盖已有凭证）。
      </p>
      <div style={{ marginBottom: 8 }}>
        <label style={{ cursor: 'pointer', color: 'var(--accent)', fontSize: 12 }}>
          <ImportOutlined /> 选择本地 .txt / .json 文件
          <input
            type="file"
            accept=".txt,.json"
            style={{ display: 'none' }}
            onChange={async (e) => {
              const file = e.target.files?.[0]
              if (!file) return
              if (file.size > 1_000_000) {
                setError('文件大小超过 1 MB 上限')
                return
              }
              try {
                setContent(await file.text())
                setError('')
              } catch {
                setError('读取文件内容失败')
              }
            }}
          />
        </label>
      </div>
      <Input.TextArea
        rows={8}
        className="mono"
        value={content}
        maxLength={1_000_000}
        onChange={(e) => setContent(e.target.value)}
        placeholder={'http://198.51.100.10:8080\nsocks5://user:pass@198.51.100.11:1080\n或 ["http://198.51.100.12:3128"]'}
      />
      <div className="infra-import-preview">
        <Tag color="success">格式有效 {preview.valid}</Tag>
        <Tag>重复 {preview.duplicates}</Tag>
        <Tag color={preview.invalid ? 'warning' : 'default'}>无效 {preview.invalid}</Tag>
        {isManual && preview.hasSocks4 && (
          <Tag color="error">包含 SOCKS4（手动池仅支持 HTTP/HTTPS/SOCKS5）</Tag>
        )}
      </div>
      {preview.error && <Alert type="warning" showIcon title={preview.error} style={{ marginBottom: 10 }} />}
      {isManual ? (
        <>
          <div className="infra-import-switch-row">
            <div>
              <strong>导入后立即启用</strong>
              <small>关闭则先保留为停用状态</small>
            </div>
            <Switch checked={enabled} onChange={setEnabled} />
          </div>
          <div className="infra-import-switch-row">
            <div>
              <strong>导入后执行工信部测活（仅保留测通节点）</strong>
              <small>429/409 共享冷却节点会保留为待复检，不会误删</small>
            </div>
            <Switch checked={onlyHealthy} onChange={setOnlyHealthy} />
          </div>
        </>
      ) : (
        <>
          <div className="infra-import-switch-row">
            <div>
              <strong>加入后立即后台测活</strong>
              <small>执行两级探测（协议连通 + HTTPS/ICP/天眼查能力标记）</small>
            </div>
            <Switch checked={probeOnAdd} onChange={setProbeOnAdd} />
          </div>
          <div className="infra-import-switch-row">
            <div>
              <strong>仅准入已测通健康节点</strong>
              <small>过滤未通过基础连通探测的候选节点</small>
            </div>
            <Switch checked={onlyHealthy} onChange={setOnlyHealthy} />
          </div>
        </>
      )}
      {error && <Alert type="error" showIcon title={error} style={{ marginTop: 10 }} />}
      {manualResult && manualSummary && (
        <Alert
          style={{ marginTop: 12 }}
          type={manualResult.notice ? 'warning' : 'success'}
          showIcon
          title={`导入完成：新增 ${manualResult.added} 条，重复 ${manualResult.duplicates} 条，无效 ${manualResult.invalid} 条${onlyHealthy ? `，失败剔除 ${manualResult.failed ?? 0} 条` : ''}`}
          description={
            manualResult.notice ||
            manualResult.errors
              .slice(0, 5)
              .map((err) => `第 ${err.line} 行：${err.detail}`)
              .join('；') ||
            undefined
          }
        />
      )}
      {poolResult && (
        <Alert
          style={{ marginTop: 12 }}
          type={(poolResult.failed ?? 0) > 0 ? 'warning' : 'success'}
          showIcon
          title={`已加入自动代理池：新增 ${poolResult.added} 条，探测中 ${poolResult.probing} 条，重复 ${poolResult.duplicates} 条，无效 ${poolResult.invalid} 条${onlyHealthy || (poolResult.failed ?? 0) > 0 ? `，测活失败 ${poolResult.failed ?? 0} 条` : ''}`}
          description={
            poolResult.errors
              .slice(0, 5)
              .map((err) => `第 ${err.line} 行：${err.detail}`)
              .join('；') || undefined
          }
        />
      )}
    </Modal>
  )
}

export function ProxyPoolTab({
  infra,
  active,
  refreshNonce,
  onRequestRefresh,
}: {
  infra: IcwInfraClient
  active: boolean
  refreshNonce: number
  onRequestRefresh: () => void
}) {
  const { message } = AntApp.useApp()
  const [origin, setOrigin] = useState<PoolOrigin>('pool')
  const [drawerSection, setDrawerSection] = useState<ProxyDrawerSection | null>(null)
  const [overview, setOverview] = useState<OverviewResponse>()
  const [settings, setSettings] = useState<InfraSettingsResponse>()
  const [poolData, setPoolData] = useState<ProxyPoolNodeList>()
  const [poolSettings, setPoolSettings] = useState<ProxyPoolSettings>()
  const [hunterQueries, setHunterQueries] = useState<HunterQuery[]>([])
  const [proxySources, setProxySources] = useState<ProxySource[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')
  const [probeBanner, setProbeBanner] = useState<ProbeBanner>()

  // Filters & pagination
  const [keyword, setKeyword] = useState('')
  const debouncedKeyword = useDebouncedValue(keyword.trim(), 200)
  const [protocolFilter, setProtocolFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [sourceFilter, setSourceFilter] = useState('')
  const [regionFilter, setRegionFilter] = useState('')
  const [capabilityFilter, setCapabilityFilter] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [selectedKeys, setSelectedKeys] = useState<Key[]>([])

  // Modals
  const [manualEditor, setManualEditor] = useState<ManualProxy | 'new' | null>(null)
  const [importTarget, setImportTarget] = useState<PoolOrigin | null>(null)

  const [localNonce, setLocalNonce] = useState(0)
  const reload = useCallback(() => {
    setLocalNonce((n) => n + 1)
    onRequestRefresh()
  }, [onRequestRefresh])

  useEffect(() => {
    if (!active) return
    const controller = new AbortController()
    let mounted = true
    setLoading(true)

    const loadAll = async () => {
      try {
        const [ovRes, setRes, poolRes, psRes, hqRes, srcRes] = await Promise.all([
          infra.getOverview(controller.signal).catch(() => undefined),
          infra.getSettings(controller.signal),
          infra.listProxyPool(
            origin === 'pool'
              ? {
                  status: statusFilter || undefined,
                  source: sourceFilter || undefined,
                  protocol: protocolFilter || undefined,
                  region: regionFilter || undefined,
                  capability: capabilityFilter || undefined,
                  keyword: debouncedKeyword || undefined,
                  limit: pageSize,
                  offset: (page - 1) * pageSize,
                }
              : { limit: 1, offset: 0 },
            controller.signal,
          ),
          infra.getProxyPoolSettings(controller.signal).catch(() => undefined),
          infra.listHunterQueries(controller.signal).catch(() => undefined),
          infra.listProxySources(controller.signal).catch(() => undefined),
        ])
        if (!mounted || controller.signal.aborted) return
        if (ovRes) setOverview(ovRes)
        setSettings(setRes)
        setPoolData(poolRes)
        if (psRes) setPoolSettings(psRes)
        if (hqRes) setHunterQueries(hqRes.items)
        if (srcRes) setProxySources(srcRes.items)
        setError('')
      } catch (err) {
        if (!mounted || controller.signal.aborted) return
        if (err instanceof InfraApiError && err.status === 401) return
        setError(infraErrorText(err))
      } finally {
        if (mounted && !controller.signal.aborted) setLoading(false)
      }
    }

    void loadAll()
    return () => {
      mounted = false
      controller.abort()
    }
  }, [
    infra,
    active,
    origin,
    statusFilter,
    sourceFilter,
    protocolFilter,
    regionFilter,
    capabilityFilter,
    debouncedKeyword,
    page,
    pageSize,
    refreshNonce,
    localNonce,
  ])

  const manualProxies = settings?.manual_proxies ?? []
  const filteredManualProxies = useMemo(() => {
    const term = debouncedKeyword.toLowerCase()
    return manualProxies
      .filter((node) => {
        if (protocolFilter && node.scheme !== protocolFilter) return false
        if (statusFilter === 'cooling') {
          if (Number(node.cooldown_seconds || 0) <= 0) return false
        } else if (statusFilter && node.status !== statusFilter) {
          return false
        }
        if (term) {
          const hay = `${node.scheme} ${node.host}:${node.port} ${node.username}`.toLowerCase()
          if (!hay.includes(term)) return false
        }
        return true
      })
      .sort(
        (a, b) =>
          Number(!['ok', 'ready'].includes(a.status)) -
            Number(!['ok', 'ready'].includes(b.status)) ||
          (a.latency_ms ?? Infinity) - (b.latency_ms ?? Infinity),
      )
  }, [manualProxies, debouncedKeyword, protocolFilter, statusFilter])

  const pagedManualProxies = useMemo(
    () => filteredManualProxies.slice((page - 1) * pageSize, page * pageSize),
    [filteredManualProxies, page, pageSize],
  )

  const failedManualIds = useMemo(
    () => manualProxies.filter((n) => ['dead', 'error'].includes(n.status)).map((n) => n.id),
    [manualProxies],
  )

  const poolNodes = poolData?.items ?? []

  // KPI computations from real backend data
  const manualReadyCount = manualProxies.filter(
    (n) => n.enabled && ['ok', 'ready'].includes(n.status) && !(n.cooldown_seconds > 0),
  ).length
  const manualTycCount = manualProxies.filter((n) => n.enabled && n.tyc_ok).length
  const poolActiveCount = poolData?.counts?.active ?? settings?.proxy_summary?.pool_active ?? 0
  const poolTotalCount = poolData?.total ?? 0
  const poolIcpOkCount = poolNodes.filter((n) => n.status === 'active' && n.capabilities?.icp_ok).length
  const poolTycOkCount = poolNodes.filter((n) => n.status === 'active' && n.capabilities?.tyc_ok).length

  const readyTotal = overview?.proxies?.ready ?? settings?.proxy_summary?.total_routable ?? manualReadyCount + poolActiveCount
  const routableTotal = overview?.proxies?.routable ?? settings?.proxy_summary?.total_routable ?? readyTotal
  const cnReady = overview?.proxies?.cn_ready ?? settings?.proxy_summary?.cn_routable ?? (manualReadyCount + poolIcpOkCount)
  const globalReady = overview?.proxies?.global_ready ?? settings?.proxy_summary?.global_routable ?? poolActiveCount
  const totalTycCount = manualTycCount + poolTycOkCount
  const enabledHunterRules = hunterQueries.filter((q) => q.enabled).length

  const operate = async (key: string, action: () => Promise<unknown>, successText: string) => {
    setBusy(key)
    try {
      await action()
      message.success(successText)
      reload()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBusy('')
    }
  }

  const probeSingleManual = async (node: ManualProxy) => {
    setBusy(`probe:${node.id}`)
    setProbeBanner(undefined)
    try {
      const res = await infra.testManualProxy(node.id)
      setProbeBanner({
        scope: '单节点工信部测活',
        ok: 1,
        cooling: 0,
        failed: 0,
        message: `${hostForUrl(node.host)}:${node.port} 通过 · ${res.latency_ms} ms`,
      })
      message.success(`工信部测活通过（${res.latency_ms} ms）`)
      reload()
    } catch (err) {
      const status = err instanceof InfraApiError ? err.status : undefined
      if (classifyProbeOutcome(status) === 'cooling') {
        const msg = infraErrorText(err)
        const sec = cooldownSecondsFromMessage(msg)
        setProbeBanner({
          scope: '单节点工信部测活',
          ok: 0,
          cooling: 1,
          failed: 0,
          message: `${msg}${sec ? `（约 ${sec} 秒后可复检）` : ''}`,
        })
        message.warning(`共享冷却中，未计入失败：${msg}`)
      } else {
        setProbeBanner({
          scope: '单节点工信部测活',
          ok: 0,
          cooling: 0,
          failed: 1,
          message: infraErrorText(err),
        })
        message.error(infraErrorText(err))
      }
      reload()
    } finally {
      setBusy('')
    }
  }

  const probeBatchManual = async (ids: string[]) => {
    if (!ids.length) return
    setBusy('probe-batch')
    setProbeBanner(undefined)
    let ok = 0
    let cooling = 0
    let failed = 0
    const notes: string[] = []
    for (const id of ids) {
      try {
        await infra.testManualProxy(id)
        ok += 1
      } catch (err) {
        const status = err instanceof InfraApiError ? err.status : undefined
        if (classifyProbeOutcome(status) === 'cooling') {
          cooling += 1
          notes.push(infraErrorText(err))
        } else {
          failed += 1
          notes.push(infraErrorText(err))
        }
      }
    }
    setProbeBanner({
      scope: selectedKeys.length ? '所选手动代理工信部测活' : '当前页手动代理工信部测活',
      ok,
      cooling,
      failed,
      message: notes.slice(0, 3).join('；') || '全部检测通过',
    })
    if (cooling || failed) {
      message.warning(`测活完成：通过 ${ok} · 冷却跳过 ${cooling} · 失败 ${failed}`)
    } else {
      message.success(`测活完成：全部 ${ok} 条通过`)
    }
    reload()
    setBusy('')
  }

  const probeSinglePoolNode = async (node: ProxyPoolNode) => {
    setBusy(`probe:${node.id}`)
    setProbeBanner(undefined)
    try {
      const res = await infra.probeProxyPoolNode(node.id)
      setProbeBanner({
        scope: '自动池单节点探测',
        ok: 1,
        cooling: 0,
        failed: 0,
        message: `${maskProxyUrlCredentials(node.url)} 通过 · ${res.latency_ms} ms · ${res.target}`,
      })
      message.success(`探测通过（${res.latency_ms} ms）`)
      reload()
    } catch (err) {
      const status = err instanceof InfraApiError ? err.status : undefined
      if (classifyProbeOutcome(status) === 'cooling') {
        setProbeBanner({
          scope: '自动池单节点探测',
          ok: 0,
          cooling: 1,
          failed: 0,
          message: infraErrorText(err),
        })
        message.warning(`冷却跳过：${infraErrorText(err)}`)
      } else {
        setProbeBanner({
          scope: '自动池单节点探测',
          ok: 0,
          cooling: 0,
          failed: 1,
          message: infraErrorText(err),
        })
        message.error(infraErrorText(err))
      }
      reload()
    } finally {
      setBusy('')
    }
  }

  const probeBatchPoolNodes = async (ids: string[]) => {
    if (!ids.length) return
    setBusy('probe-batch')
    setProbeBanner(undefined)
    try {
      const res = await infra.probeProxyPool(ids, statusFilter === 'dead')
      setProbeBanner({
        scope: selectedKeys.length ? '所选自动池节点探测' : '当前页自动池节点探测',
        ok: res.ok,
        cooling: res.skipped,
        failed: res.failed,
        message: res.message || '探测完成',
      })
      if (res.limited || res.failed) {
        message.warning(`探测完成：通过 ${res.ok} · 冷却跳过 ${res.skipped} · 失败 ${res.failed}`)
      } else {
        message.success(`探测完成：通过 ${res.ok} · 冷却跳过 ${res.skipped}`)
      }
      reload()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBusy('')
    }
  }

  const manualColumns: TableProps<ManualProxy>['columns'] = [
    {
      title: '代理地址（凭证已脱敏）',
      key: 'address',
      width: 240,
      render: (_, node) => {
        const masked = formatManualProxyDisplayUrl(node, false)
        const maskedFull = formatManualProxyDisplayUrl(node, true)
        return (
          <div className="infra-address-cell">
            <CopyValue value={maskedFull} label={masked} />
            <span className="cell-secondary">
              {node.has_password ? '已配置认证（密码隐藏）' : node.username ? `用户 ${node.username}` : '无认证'}
            </span>
          </div>
        )
      },
    },
    {
      title: '协议 / 地区',
      key: 'scheme',
      width: 115,
      render: (_, node) => (
        <div className="name-cell">
          <Tag>{node.scheme.toUpperCase()}</Tag>
          <span className="cell-secondary">{regionLabel(node.region_hint)}</span>
        </div>
      ),
    },
    {
      title: '业务能力',
      key: 'caps',
      width: 150,
      render: (_, node) => (
        <div className="infra-cap-tags">
          <Tag color={['ok', 'ready'].includes(node.status) ? 'success' : 'default'}>
            {['ok', 'ready'].includes(node.status) ? 'icp_ok' : 'ICP 待测'}
          </Tag>
          <Tag color={node.tyc_ok ? 'success' : 'default'}>
            {node.tyc_ok ? 'tyc_ok' : node.tyc_checked_at ? '天眼查异常' : '天眼查待验证'}
          </Tag>
        </div>
      ),
    },
    {
      title: '状态',
      key: 'status',
      width: 130,
      render: (_, node) => {
        const info = manualStatusInfo(node.status)
        return (
          <div className="name-cell">
            <Status value={info.value} label={info.label} />
            {node.cooldown_seconds > 0 && (
              <Tag color="warning">冷却 {Math.ceil(node.cooldown_seconds)}s</Tag>
            )}
          </div>
        )
      },
    },
    {
      title: '延迟 / 失败',
      key: 'latency',
      width: 110,
      render: (_, node) => (
        <div className="name-cell">
          <span className="mono">{node.latency_ms != null ? `${number(node.latency_ms)} ms` : '—'}</span>
          <span className="cell-secondary">失败 {number(node.failure_count)} 次</span>
        </div>
      ),
    },
    {
      title: '最近检测',
      key: 'last_tested_at',
      width: 115,
      render: (_, node) => <span className="muted">{formatIcwShortTime(node.last_tested_at)}</span>,
    },
    {
      title: '操作',
      key: 'actions',
      width: 215,
      fixed: 'right',
      render: (_, node) => (
        <Space size={4}>
          <Tooltip title={node.enabled ? '停用此节点' : '启用此节点'}>
            <Switch
              size="small"
              checked={node.enabled}
              disabled={!!busy}
              aria-label={`${node.enabled ? '停用' : '启用'}手动代理 ${node.host}`}
              onChange={() =>
                void operate(node.id, () => infra.toggleManualProxy(node.id), '启停状态已更新')
              }
            />
          </Tooltip>
          <Button
            size="small"
            type="link"
            loading={busy === `probe:${node.id}`}
            disabled={!!busy}
            onClick={() => void probeSingleManual(node)}
          >
            工信部测活
          </Button>
          <Button
            size="small"
            type="text"
            icon={<EditOutlined />}
            aria-label={`编辑手动代理 ${node.host}`}
            onClick={() => setManualEditor(node)}
          />
          <Popconfirm
            title="删除这条手动代理？"
            onConfirm={() =>
              void operate(node.id, () => infra.deleteManualProxy(node.id), '手动代理已删除')
            }
          >
            <Button
              size="small"
              type="text"
              danger
              icon={<DeleteOutlined />}
              aria-label={`删除手动代理 ${node.host}`}
              disabled={!!busy}
            />
          </Popconfirm>
        </Space>
      ),
    },
  ]

  const poolColumns: TableProps<ProxyPoolNode>['columns'] = [
    {
      title: '节点地址（凭证已脱敏）',
      key: 'url',
      width: 235,
      render: (_, node) => {
        const masked = maskProxyUrlCredentials(node.url)
        return (
          <div className="infra-address-cell">
            <CopyValue value={masked} label={masked.replace(/^[a-z0-9+.-]+:\/\//i, '')} />
            <span className="cell-secondary">
              {node.has_credentials ? '已配置认证（密码隐藏）' : '公开 / 无认证'}
            </span>
          </div>
        )
      },
    },
    {
      title: '协议 / 地区',
      key: 'scheme',
      width: 110,
      render: (_, node) => (
        <div className="name-cell">
          <Tag>{node.scheme.toUpperCase()}</Tag>
          <span className="cell-secondary">{regionLabel(node.region)}</span>
        </div>
      ),
    },
    {
      title: '来源',
      key: 'source',
      width: 125,
      render: (_, node) => (
        <Tooltip title={(node.sources?.length ? node.sources : [node.source]).map(proxySourceLabel).join(' · ')}>
          <span className="muted">{proxySourceLabel(node.source)}</span>
        </Tooltip>
      ),
    },
    {
      title: '能力标签',
      key: 'capabilities',
      width: 185,
      render: (_, node) => (
        <div className="infra-cap-tags">
          {node.capabilities?.global_ok && <Tag color="blue">global_ok</Tag>}
          {node.capabilities?.icp_ok && <Tag color="success">icp_ok</Tag>}
          {node.capabilities?.tyc_ok && <Tag color="cyan">tyc_ok</Tag>}
          {!node.capabilities?.global_ok &&
            !node.capabilities?.icp_ok &&
            !node.capabilities?.tyc_ok && <span className="muted">待探测</span>}
        </div>
      ),
    },
    {
      title: '健康度 / 状态',
      key: 'health',
      width: 130,
      render: (_, node) => {
        const st = poolStatusInfo(node.status)
        return (
          <div className="name-cell">
            <Status value={st.value} label={st.label} />
            <span className="cell-secondary">
              成功 {number(node.success_count)} · 失败 {number(node.fail_count)}
            </span>
          </div>
        )
      },
    },
    {
      title: '延迟',
      key: 'latency',
      width: 85,
      render: (_, node) => (
        <span className="mono">{node.latency_ms != null ? `${number(node.latency_ms)} ms` : '—'}</span>
      ),
    },
    {
      title: '最近探测',
      key: 'last_probe_at',
      width: 115,
      render: (_, node) => <span className="muted">{formatIcwShortTime(node.last_probe_at)}</span>,
    },
    {
      title: '操作',
      key: 'actions',
      width: 130,
      fixed: 'right',
      render: (_, node) => (
        <Space size={4}>
          <Button
            size="small"
            type="link"
            loading={busy === `probe:${node.id}`}
            disabled={!!busy}
            onClick={() => void probeSinglePoolNode(node)}
          >
            测活
          </Button>
          <Popconfirm
            title="删除该代理池节点？"
            onConfirm={() =>
              void operate(node.id, () => infra.deleteProxyPoolNode(node.id), '节点已删除')
            }
          >
            <Button
              size="small"
              type="text"
              danger
              icon={<DeleteOutlined />}
              aria-label={`删除代理池节点 ${node.id}`}
              disabled={!!busy}
            />
          </Popconfirm>
        </Space>
      ),
    },
  ]

  const switchOrigin = (next: PoolOrigin) => {
    setOrigin(next)
    setPage(1)
    setSelectedKeys([])
    setStatusFilter('')
    setProtocolFilter('')
    setSourceFilter('')
    setRegionFilter('')
    setCapabilityFilter('')
    setProbeBanner(undefined)
  }

  const activeRowsIds =
    origin === 'pool' ? poolNodes.map((n) => n.id) : pagedManualProxies.map((n) => n.id)

  return (
    <>
      <section className="metric-grid" aria-label="代理池核心指标">
        <div className="metric-card infra-kpi-card">
          <span>就绪代理总数</span>
          <b>{number(readyTotal)}</b>
          <small>
            可路由 {number(routableTotal)} · 手动 {number(manualReadyCount)}/{number(manualProxies.length)} · 自动池 {number(poolActiveCount)}/{number(poolTotalCount)}
          </small>
        </div>
        <div className="metric-card infra-kpi-card">
          <span>国内工信部可用 (icp_ok)</span>
          <b>{number(cnReady)}</b>
          <small>国内合规出口 · 全局可用 {number(globalReady)} 个</small>
        </div>
        <div className="metric-card infra-kpi-card">
          <span>天眼查可用 (tyc_ok)</span>
          <b>{number(totalTycCount)}</b>
          <small>
            手动就绪 {number(manualTycCount)} · 当前页自动池 {number(poolTycOkCount)}
          </small>
        </div>
        <div className="metric-card infra-kpi-card">
          <span>Hunter 代理池 / 积分状态</span>
          <b>{poolSettings?.has_hunter_key ? `${number(enabledHunterRules)} 规则` : '未配置 Key'}</b>
          <small>
            {poolSettings?.has_hunter_key
              ? `共享 Hunter Key 已配置（共 ${number(hunterQueries.length)} 条语法）`
              : '点击下方管理 Hunter Key 与查询规则'}
          </small>
          <Button
            type="link"
            size="small"
            className="infra-kpi-action"
            onClick={() => setDrawerSection('hunter')}
          >
            打开 Hunter 规则与积分 →
          </Button>
        </div>
      </section>

      <LoadError error={error} retry={reload} />

      {settings?.proxy_pool_notice && readyTotal === 0 && (
        <Alert
          className="inline-alert"
          type="warning"
          showIcon
          title="当前暂无可用出口代理"
          description={settings.proxy_pool_notice}
        />
      )}

      <section className="table-panel">
        <div className="infra-panel-toolbar">
          <Segmented
            value={origin}
            onChange={(v) => switchOrigin(v as PoolOrigin)}
            options={[
              {
                label: `自动代理池节点 (${number(poolTotalCount)})`,
                value: 'pool',
              },
              {
                label: `手动代理节点 (${number(manualProxies.length)})`,
                value: 'manual',
              },
            ]}
          />
          <div className="infra-drawer-trigger-bar" aria-label="抽屉式设置">
            <Button
              size="small"
              icon={<ApiOutlined />}
              onClick={() => setDrawerSection('channels')}
            >
              代理来源渠道
            </Button>
            <Button
              size="small"
              icon={<KeyOutlined />}
              onClick={() => setDrawerSection('hunter')}
            >
              Hunter 规则与积分
            </Button>
            <Button
              size="small"
              icon={<SettingOutlined />}
              onClick={() => setDrawerSection('policy')}
            >
              探测与调度策略
            </Button>
            <Button
              size="small"
              icon={<SafetyCertificateOutlined />}
              onClick={() => setDrawerSection('inventory')}
            >
              只读授权清单状态
            </Button>
          </div>
        </div>

        <div className="infra-filter-bar">
          <Input
            className="search-input"
            prefix={<SearchOutlined />}
            allowClear
            value={keyword}
            placeholder={origin === 'pool' ? '搜索节点地址或来源' : '搜索主机、端口或用户名'}
            aria-label="搜索代理节点"
            onChange={(e) => {
              setKeyword(e.target.value)
              setPage(1)
              setSelectedKeys([])
            }}
          />
          {origin === 'pool' && (
            <Select
              className="infra-filter-select"
              value={sourceFilter}
              aria-label="筛选来源"
              options={[
                { value: '', label: '全部来源' },
                { value: 'hunter', label: 'Hunter 精准代理' },
                { value: 'manual', label: '手动加入池' },
                ...proxySources
                  .filter((s) => s.kind === 'public_list')
                  .map((s) => ({ value: s.id, label: s.label })),
              ]}
              onChange={(v) => {
                setSourceFilter(v)
                setPage(1)
              }}
            />
          )}
          <Select
            className="infra-filter-select"
            value={protocolFilter}
            aria-label="筛选协议"
            options={[
              { value: '', label: '全部协议' },
              ...['http', 'https', ...(origin === 'pool' ? ['socks4'] : []), 'socks5', 'socks5h'].map(
                (p) => ({ value: p, label: p.toUpperCase() }),
              ),
            ]}
            onChange={(v) => {
              setProtocolFilter(v)
              setPage(1)
            }}
          />
          {origin === 'pool' && (
            <>
              <Select
                className="infra-filter-select"
                value={regionFilter}
                aria-label="筛选地区"
                options={[
                  { value: '', label: '全部地区' },
                  { value: 'cn', label: '中国大陆' },
                  { value: 'overseas', label: '海外' },
                  { value: 'unknown', label: '未知地区' },
                ]}
                onChange={(v) => {
                  setRegionFilter(v)
                  setPage(1)
                }}
              />
              <Select
                className="infra-filter-select"
                value={capabilityFilter}
                aria-label="筛选能力"
                options={[
                  { value: '', label: '全部能力' },
                  { value: 'global_ok', label: 'global_ok (HTTPS)' },
                  { value: 'icp_ok', label: 'icp_ok (工信部)' },
                  { value: 'tyc_ok', label: 'tyc_ok (天眼查)' },
                ]}
                onChange={(v) => {
                  setCapabilityFilter(v)
                  setPage(1)
                }}
              />
            </>
          )}
          <Select
            className="infra-filter-select"
            value={statusFilter}
            aria-label="筛选状态"
            options={
              origin === 'manual'
                ? MANUAL_STATUS_OPTIONS
                : [
                    { value: '', label: '全部状态' },
                    { value: 'active', label: '健康' },
                    { value: 'probing', label: '探测中' },
                    { value: 'dead', label: '失效' },
                  ]
            }
            onChange={(v) => {
              setStatusFilter(v)
              setPage(1)
            }}
          />
          <span className="bar-spacer" />
          <Space wrap>
            <Button icon={<ReloadOutlined />} loading={loading} onClick={reload}>
              刷新
            </Button>
            <Button
              icon={<ExperimentOutlined />}
              disabled={!!busy || !activeRowsIds.length}
              loading={busy === 'probe-batch'}
              onClick={() => {
                const ids = selectedKeys.length ? selectedKeys.map(String) : activeRowsIds
                if (origin === 'pool') void probeBatchPoolNodes(ids)
                else void probeBatchManual(ids)
              }}
            >
              {selectedKeys.length
                ? `${origin === 'manual' ? '工信部测活' : '触发测活'} (${selectedKeys.length})`
                : `${origin === 'manual' ? '工信部测活当前页' : '触发测活当前页'}`}
            </Button>
            {!!selectedKeys.length && (
              <Popconfirm
                title={`删除选中的 ${selectedKeys.length} 个代理节点？`}
                onConfirm={() =>
                  void operate(
                    'batch-delete',
                    () =>
                      origin === 'pool'
                        ? infra.deleteProxyPoolNodes(selectedKeys.map(String))
                        : infra.deleteManualProxies(selectedKeys.map(String)),
                    '选中节点已删除',
                  ).then(() => setSelectedKeys([]))
                }
              >
                <Button danger icon={<DeleteOutlined />} disabled={!!busy}>
                  批量删除
                </Button>
              </Popconfirm>
            )}
            {origin === 'pool' ? (
              <>
                <Popconfirm
                  title={`清理 ${number(poolData?.counts?.dead ?? 0)} 个失效代理节点？`}
                  onConfirm={() =>
                    void operate('cleanup', () => infra.cleanupProxyPool({ days: 0 }), '已清理失效节点')
                  }
                >
                  <Button
                    icon={<ClearOutlined />}
                    disabled={!!busy || !(poolData?.counts?.dead ?? 0)}
                  >
                    清理失效
                  </Button>
                </Popconfirm>
                <Button
                  type="primary"
                  icon={<PlusOutlined />}
                  onClick={() => setImportTarget('pool')}
                >
                  手动加入池
                </Button>
              </>
            ) : (
              <>
                <Popconfirm
                  title={`清理 ${failedManualIds.length} 个失效/异常手动节点？`}
                  onConfirm={() =>
                    void operate(
                      'cleanup',
                      () => infra.deleteManualProxies(failedManualIds),
                      '已清理失效手动代理',
                    )
                  }
                >
                  <Button icon={<ClearOutlined />} disabled={!!busy || !failedManualIds.length}>
                    清理失效
                  </Button>
                </Popconfirm>
                <Button icon={<ImportOutlined />} onClick={() => setImportTarget('manual')}>
                  批量导入
                </Button>
                <Button
                  type="primary"
                  icon={<PlusOutlined />}
                  onClick={() => setManualEditor('new')}
                >
                  新增代理
                </Button>
              </>
            )}
          </Space>
        </div>

        {probeBanner && (
          <Alert
            className="infra-probe-alert"
            type={probeBanner.failed || probeBanner.cooling ? 'warning' : 'success'}
            showIcon
            closable
            onClose={() => setProbeBanner(undefined)}
            title={`${probeBanner.scope}：通过 ${probeBanner.ok} · 冷却跳过 ${probeBanner.cooling} · 失败 ${probeBanner.failed}`}
            description={probeBanner.message}
          />
        )}

        {origin === 'manual' ? (
          <Table<ManualProxy>
            rowKey="id"
            size="small"
            columns={manualColumns}
            dataSource={pagedManualProxies}
            loading={loading && !settings}
            scroll={{ x: 1020 }}
            rowSelection={{
              selectedRowKeys: selectedKeys,
              onChange: setSelectedKeys,
            }}
            expandable={{
              expandedRowRender: (node) => (
                <div className="infra-expand-detail">
                  <span>
                    状态详情：{node.last_error || '运行正常，无异常报错'} · 地区：
                    {regionLabel(node.region_hint)} · 冷却剩余：{number(node.cooldown_seconds)} 秒
                  </span>
                  <span>
                    出口 IP：{node.egress_ip || '未回显'} · 天眼查验证：
                    {node.tyc_ok ? '可用' : node.tyc_checked_at ? '未通过' : '待验证'}
                  </span>
                </div>
              ),
            }}
            pagination={{
              current: page,
              pageSize,
              total: filteredManualProxies.length,
              showSizeChanger: true,
              pageSizeOptions: [20, 50, 100],
              showTotal: (t) => `共 ${number(t)} 条手动代理`,
              onChange: (p, ps) => {
                setPage(ps === pageSize ? p : 1)
                setPageSize(ps)
                setSelectedKeys([])
              },
            }}
            locale={{ emptyText: <NoData text="暂无手动代理节点，可点击右上角新增或批量导入" /> }}
          />
        ) : (
          <Table<ProxyPoolNode>
            rowKey="id"
            size="small"
            columns={poolColumns}
            dataSource={poolNodes}
            loading={loading && !poolData}
            scroll={{ x: 1060 }}
            rowSelection={{
              selectedRowKeys: selectedKeys,
              onChange: setSelectedKeys,
            }}
            expandable={{
              expandedRowRender: (node) => (
                <div className="infra-expand-detail">
                  <span>
                    最近异常：{node.last_error || '无异常'} · Stage1 TCP：
                    {node.stage1_ok == null ? '—' : node.stage1_ok ? '通过' : '未通过'} · Stage2 TLS：
                    {node.tls_ok == null ? '—' : node.tls_ok ? '通过' : '未通过'}
                  </span>
                  <span>
                    最近可用：{formatIcwShortTime(node.last_ok_at)}
                    {node.hunter_query ? ` · Hunter 语法：${node.hunter_query}` : ''}
                  </span>
                </div>
              ),
            }}
            pagination={{
              current: page,
              pageSize,
              total: poolTotalCount,
              showSizeChanger: true,
              pageSizeOptions: [20, 50, 100],
              showTotal: (t) => `共 ${number(t)} 个自动池节点`,
              onChange: (p, ps) => {
                setPage(ps === pageSize ? p : 1)
                setPageSize(ps)
                setSelectedKeys([])
              },
            }}
            locale={{ emptyText: <NoData text="暂无自动池节点，可通过 Hunter 规则采集或手动加入" /> }}
          />
        )}
      </section>

      {manualEditor && (
        <ManualProxyEditorModal
          infra={infra}
          node={manualEditor}
          onClose={() => setManualEditor(null)}
          onSaved={reload}
        />
      )}

      {importTarget && (
        <BatchImportModal
          infra={infra}
          target={importTarget}
          onClose={() => setImportTarget(null)}
          onImported={reload}
        />
      )}

      <ProxySettingsDrawers
        infra={infra}
        section={drawerSection}
        onChangeSection={setDrawerSection}
        onClose={() => setDrawerSection(null)}
        onChanged={reload}
      />
    </>
  )
}
