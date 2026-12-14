import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Alert,
  App as AntApp,
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Popover,
  Segmented,
  Select,
  Space,
  Switch,
  Tag,
  Tooltip,
} from 'antd'
import {
  ApiOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  ExperimentOutlined,
  ExportOutlined,
  KeyOutlined,
  LockOutlined,
  ReloadOutlined,
  SearchOutlined,
} from '@ant-design/icons'
import { LoadError, NoData, Status, number } from '../../ui'
import { useDebouncedValue } from '../../useLoad'
import { formatIcwShortTime, safeHttpUrl } from '../icwFormatters'
import {
  IcwInfraClient,
  InfraApiError,
  REVISION_CONFLICT_MESSAGE,
  SUBDOMAIN_CATEGORY_OPTIONS,
  allowedProxyModeOptions,
  availabilityBadge,
  blockedReasonLabel,
  canClearSourceCredentials,
  credentialStatusBadge,
  filterSubdomainSources,
  getSourceTestBlocker,
  infraErrorText,
  isHttpSubdomainSource,
  isRetiredSubdomainSource,
  isRevisionConflictError,
  normalizeProxyMode,
  poolAvailabilityForSource,
  type SubdomainStatusFilter,
} from './infraApi'
import type {
  SourceTestResult,
  SubdomainSourceCatalog,
  SubdomainSourceItem,
} from './infraTypes'

const CHECK_STATUS_LABELS: Record<string, { label: string; color?: string }> = {
  ok: { label: '通过', color: 'success' },
  failed: { label: '未通过', color: 'error' },
  error: { label: '异常', color: 'error' },
  skipped: { label: '已跳过', color: 'default' },
  unverified: { label: '未验证', color: 'default' },
  unsupported: { label: '不支持', color: 'default' },
  unknown: { label: '未知', color: 'default' },
}

const CATEGORY_LABELS: Record<string, string> = {
  certificates: '证书透明度',
  datasets: '数据集',
  intelligence: '威胁情报',
  search: '测绘搜索',
  check: 'DNS 与轻探',
  brute: '本地字典',
}

function TestResultDetail({ result }: { result: SourceTestResult }) {
  const checks: Array<[string, string]> = [
    ['connectivity', '网络连通'],
    ['credentials', '凭证校验'],
    ['capability', '配额/能力'],
  ]
  const errorMessage =
    typeof result.error === 'string' ? result.error : result.error?.message

  return (
    <div className="infra-test-popover">
      <div className="infra-test-checks">
        {checks.map(([key, title]) => {
          const val = result.checks?.[key] || 'unverified'
          const meta = CHECK_STATUS_LABELS[val] || { label: val }
          return (
            <Tag key={key} color={meta.color}>
              {title}：{meta.label}
            </Tag>
          )
        })}
      </div>
      <span className="muted">
        耗时 {result.latency_ms != null ? `${number(result.latency_ms)} ms` : '—'} ·{' '}
        {formatIcwShortTime(result.checked_at)}
      </span>
      {result.quota?.remaining != null && (
        <span>
          剩余额度：<b>{number(result.quota.remaining)}</b> {result.quota.unit || ''}
        </span>
      )}
      {result.quota?.note && <span className="muted">{result.quota.note}</span>}
      {result.hint && <span className="muted">{result.hint}</span>}
      {errorMessage && <span className="error-text">{errorMessage}</span>}
    </div>
  )
}

function SourceCredentialModal({
  infra,
  source,
  proxyPools,
  onUpdated,
  onRefreshCatalog,
  onClose,
}: {
  infra: IcwInfraClient
  source: SubdomainSourceItem
  proxyPools: Record<string, { available_count: number }>
  onUpdated: (next: SubdomainSourceItem) => void
  onRefreshCatalog: () => Promise<SubdomainSourceCatalog | undefined>
  onClose: () => void
}) {
  const { message } = AntApp.useApp()
  const [current, setCurrent] = useState(source)
  const [form] = Form.useForm()
  const [busy, setBusy] = useState<'save' | 'test' | 'clear' | ''>('')
  const [error, setError] = useState('')
  const [testResult, setTestResult] = useState<SourceTestResult>()
  const watchedMode = Form.useWatch('proxy_mode', form)

  const isHttp = isHttpSubdomainSource(current)
  const retired = isRetiredSubdomainSource(current)
  const availableCount = poolAvailabilityForSource(current, proxyPools, watchedMode)
  const blocker = getSourceTestBlocker(current, availableCount)

  const collectCredentials = (): Record<string, string> => {
    const out: Record<string, string> = {}
    for (const field of current.credential_fields) {
      const raw = form.getFieldValue(field.name)
      if (typeof raw !== 'string') continue
      const trimmed = raw.trim()
      if (field.secret) {
        if (trimmed) out[field.name] = trimmed
      } else if (trimmed !== (current.public_values?.[field.name] ?? '')) {
        out[field.name] = trimmed
      }
    }
    return out
  }

  const handleCasOrError = async (err: unknown) => {
    if (isRevisionConflictError(err)) {
      const fresh = await onRefreshCatalog()
      const latest = fresh?.items.find((item) => item.id === current.id)
      if (latest) setCurrent(latest)
      setError(REVISION_CONFLICT_MESSAGE)
      return
    }
    setError(infraErrorText(err))
  }

  const handleSave = async () => {
    try {
      await form.validateFields()
    } catch {
      return
    }
    setBusy('save')
    setError('')
    try {
      const credentials = collectCredentials()
      const updated = await infra.patchSubdomainSource(current.id, current.revision, {
        enabled: Boolean(form.getFieldValue('enabled')),
        ...(isHttp ? { proxy_mode: form.getFieldValue('proxy_mode') } : {}),
        ...(Object.keys(credentials).length ? { credentials } : {}),
      })
      setCurrent(updated)
      onUpdated(updated)
      for (const field of updated.credential_fields) {
        if (field.secret) form.setFieldValue(field.name, undefined)
      }
      setTestResult(undefined)
      message.success(`${updated.name} 配置已保存（版本 v${updated.revision}）`)
    } catch (err) {
      await handleCasOrError(err)
    } finally {
      setBusy('')
    }
  }

  const handleTest = async () => {
    try {
      await form.validateFields()
    } catch {
      return
    }
    setBusy('test')
    setError('')
    try {
      const credentials = collectCredentials()
      const res = await infra.testSubdomainSource(
        current.id,
        {
          mode: current.auth_mode === 'required' ? 'credentials' : 'connectivity',
          ...(Object.keys(credentials).length ? { credentials } : {}),
          ...(isHttp ? { proxy_mode: form.getFieldValue('proxy_mode') } : {}),
          allow_quota_consumption: false,
        },
        current.revision,
      )
      setTestResult(res)
      if (res.ok) message.success(`${current.name} 测试通过（${res.latency_ms ?? 0} ms）`)
      else message.warning(`${current.name} 测试未通过`)
    } catch (err) {
      await handleCasOrError(err)
    } finally {
      setBusy('')
    }
  }

  const handleClear = async () => {
    setBusy('clear')
    setError('')
    try {
      const res = await infra.clearSubdomainSourceCredentials(current.id, current.revision)
      setCurrent(res.source)
      onUpdated(res.source)
      for (const field of res.source.credential_fields) {
        if (field.secret) form.setFieldValue(field.name, undefined)
      }
      setTestResult(undefined)
      message.success('已清空已保存密钥')
    } catch (err) {
      await handleCasOrError(err)
    } finally {
      setBusy('')
    }
  }

  const credBadge = credentialStatusBadge(current)
  const docHref = safeHttpUrl(current.key_url || current.homepage)
  const hasSecretFields = current.credential_fields.some((f) => f.secret)
  const credErrorText =
    typeof current.credential_error === 'string'
      ? current.credential_error
      : current.credential_error?.message

  return (
    <Modal
      title={
        <Space size={8}>
          <KeyOutlined />
          <span>配置数据源 · {current.name}</span>
          <Tag className="mono">{current.id}</Tag>
        </Space>
      }
      open
      onCancel={onClose}
      footer={null}
      width={560}
      destroyOnHidden
    >
      <div className="infra-modal-meta">
        <Space size={6} wrap>
          <Tag
            color={
              credBadge.tone === 'success'
                ? 'success'
                : credBadge.tone === 'warning'
                  ? 'warning'
                  : credBadge.tone === 'danger'
                    ? 'error'
                    : 'default'
            }
          >
            {credBadge.label}
          </Tag>
          <span className="muted">CAS 版本 v{current.revision}</span>
          {current.quota_note && <span className="muted">· {current.quota_note}</span>}
        </Space>
        {docHref && (
          <a href={docHref} target="_blank" rel="noreferrer">
            {current.auth_mode === 'required' ? '申请 Key' : '查看文档'} <ExportOutlined />
          </a>
        )}
      </div>

      {current.id === 'hunter' && (
        <Alert
          style={{ marginBottom: 12 }}
          type="info"
          showIcon
          title="与代理池共用同一 Hunter API Key"
          description="保存或清空会同步影响代理池 Hunter 规则采集；网络出口固定使用国内代理池 (cn_pool)。"
        />
      )}

      {credErrorText && (
        <Alert
          style={{ marginBottom: 12 }}
          type="warning"
          showIcon
          title="已保存密文无法解密"
          description={`${credErrorText}。请先点击下方「清空密钥」清除损坏密文，再重新录入并保存。`}
        />
      )}

      <Form
        form={form}
        layout="vertical"
        requiredMark={false}
        initialValues={{
          ...current.public_values,
          enabled: current.enabled,
          proxy_mode: normalizeProxyMode(current),
        }}
      >
        <Form.Item name="enabled" label="启用此数据源" valuePropName="checked">
          <Switch disabled={retired} />
        </Form.Item>

        {current.credential_fields.map((field) => {
          const isConfigured = current.credential_status?.[field.name]?.configured
          return (
            <Form.Item
              key={field.name}
              name={field.name}
              label={
                <Space size={4}>
                  <span>{field.label}</span>
                  {field.secret && <LockOutlined className="muted" />}
                </Space>
              }
              extra={field.help || undefined}
              rules={[
                {
                  required: field.required && !isConfigured,
                  whitespace: true,
                  message: `请输入 ${field.label}`,
                },
                ...(field.input_type === 'email'
                  ? [{ type: 'email' as const, message: '请输入有效邮箱地址' }]
                  : []),
              ]}
            >
              {field.secret ? (
                <Input.Password
                  autoComplete="new-password"
                  disabled={retired}
                  placeholder={
                    isConfigured
                      ? '已加密保存（不回显）· 留空保持不变'
                      : `输入 ${field.label}`
                  }
                />
              ) : (
                <Input
                  type={field.input_type === 'email' ? 'email' : 'text'}
                  autoComplete="off"
                  disabled={retired}
                  placeholder={`输入 ${field.label}`}
                />
              )}
            </Form.Item>
          )
        })}

        {isHttp ? (
          <Form.Item
            name="proxy_mode"
            label="代理路由策略"
            extra={`当前所选代理池可用出口：${number(availableCount)} 个`}
            rules={[
              { required: true, message: '请选择代理路由策略' },
              {
                validator: (_, val) =>
                  val === 'direct'
                    ? Promise.reject(new Error('HTTP 数据源禁止直连'))
                    : Promise.resolve(),
              },
            ]}
          >
            <Select
              disabled={retired || current.id === 'hunter'}
              options={allowedProxyModeOptions(current, proxyPools)}
            />
          </Form.Item>
        ) : (
          <div className="infra-card-box" style={{ marginBottom: 14 }}>
            <Space>
              <Tag>system_dns</Tag>
              <span>系统 DNS 解析，无需经过 HTTP 代理池</span>
            </Space>
          </div>
        )}
      </Form>

      {(testResult || current.last_test) && (
        <div className="infra-card-box" style={{ marginBottom: 12 }}>
          <strong>{testResult ? '本次测试反馈' : '最近测试反馈'}</strong>
          <TestResultDetail result={testResult ?? current.last_test!} />
        </div>
      )}

      {error && <Alert type="error" showIcon title={error} style={{ marginBottom: 12 }} />}

      <div className="infra-modal-footer">
        <div>
          {hasSecretFields && (
            <Popconfirm
              title="确定清空此源已加密保存的密钥？"
              description="不会清空启停状态和代理策略。"
              onConfirm={() => void handleClear()}
            >
              <Button
                danger
                type="text"
                loading={busy === 'clear'}
                disabled={!canClearSourceCredentials(current) || !!busy}
              >
                清空密钥
              </Button>
            </Popconfirm>
          )}
        </div>
        <Space>
          <Button onClick={onClose}>关闭</Button>
          <Tooltip title={blocker || '不保存表单草稿，直接按当前输入测试（不消耗配额）'}>
            <span>
              <Button
                icon={<ExperimentOutlined />}
                loading={busy === 'test'}
                disabled={!!busy || retired || (isHttp && availableCount === 0)}
                onClick={() => void handleTest()}
              >
                测试
              </Button>
            </span>
          </Tooltip>
          <Button
            type="primary"
            loading={busy === 'save'}
            disabled={!!busy || retired}
            onClick={() => void handleSave()}
          >
            保存配置
          </Button>
        </Space>
      </div>
    </Modal>
  )
}

export function SubdomainSourcesTab({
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
  const [catalog, setCatalog] = useState<SubdomainSourceCatalog>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [category, setCategory] = useState<string>('all')
  const [statusFilter, setStatusFilter] = useState<SubdomainStatusFilter>('all')
  const [keyword, setKeyword] = useState('')
  const debouncedKeyword = useDebouncedValue(keyword, 150)

  const [busyIds, setBusyIds] = useState<Set<string>>(() => new Set())
  const [batchBusy, setBatchBusy] = useState(false)
  const [testResults, setTestResults] = useState<Record<string, SourceTestResult>>({})
  const [editing, setEditing] = useState<SubdomainSourceItem | null>(null)
  const [localNonce, setLocalNonce] = useState(0)

  const fetchCatalog = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const res = await infra.listSubdomainSources(signal)
        setCatalog(res)
        setError('')
        return res
      } catch (err) {
        if (err instanceof InfraApiError && err.status === 401) return undefined
        setError(infraErrorText(err))
        return undefined
      }
    },
    [infra],
  )

  useEffect(() => {
    if (!active) return
    const controller = new AbortController()
    let mounted = true
    setLoading(true)
    void fetchCatalog(controller.signal).finally(() => {
      if (mounted && !controller.signal.aborted) setLoading(false)
    })
    return () => {
      mounted = false
      controller.abort()
    }
  }, [active, refreshNonce, localNonce, fetchCatalog])

  const reload = useCallback(() => {
    setLocalNonce((n) => n + 1)
    onRequestRefresh()
  }, [onRequestRefresh])

  const items = catalog?.items ?? []
  const proxyPools = catalog?.proxy_pools ?? {}

  const filteredItems = useMemo(
    () =>
      filterSubdomainSources(items, {
        category,
        status: statusFilter,
        keyword: debouncedKeyword,
      }),
    [items, category, statusFilter, debouncedKeyword],
  )

  const summary = useMemo(() => {
    const nonRetired = items.filter((s) => !isRetiredSubdomainSource(s))
    const enabledCount = nonRetired.filter((s) => s.enabled).length
    const required = nonRetired.filter((s) => s.auth_mode === 'required')
    const requiredConfigured = required.filter((s) => s.configured).length
    const freeReady = nonRetired.filter(
      (s) => s.auth_mode !== 'required' && s.enabled && s.eligible,
    ).length
    return {
      total: items.length,
      nonRetired: nonRetired.length,
      enabledCount,
      requiredTotal: required.length,
      requiredConfigured,
      freeReady,
    }
  }, [items])

  const testableIds = useMemo(
    () =>
      filteredItems
        .filter((source) => {
          const available = poolAvailabilityForSource(source, proxyPools)
          return source.enabled && !getSourceTestBlocker(source, available)
        })
        .map((source) => source.id),
    [filteredItems, proxyPools],
  )

  const replaceItem = (next: SubdomainSourceItem) => {
    setCatalog((prev) =>
      prev
        ? {
            ...prev,
            items: prev.items.map((item) => (item.id === next.id ? next : item)),
          }
        : prev,
    )
  }

  const withItemBusy = async (sourceId: string, fn: () => Promise<void>) => {
    setBusyIds((prev) => new Set(prev).add(sourceId))
    try {
      await fn()
    } catch (err) {
      if (isRevisionConflictError(err)) {
        message.warning(REVISION_CONFLICT_MESSAGE)
        await fetchCatalog()
      } else {
        message.error(infraErrorText(err))
      }
    } finally {
      setBusyIds((prev) => {
        const next = new Set(prev)
        next.delete(sourceId)
        return next
      })
    }
  }

  const handleBatchTest = async () => {
    if (!testableIds.length) return
    setBatchBusy(true)
    try {
      const res = await infra.testSubdomainSourceBatch(testableIds, 'connectivity')
      setTestResults((prev) => ({
        ...prev,
        ...Object.fromEntries(
          res.items.filter((i) => i.source_id).map((i) => [i.source_id!, i]),
        ),
      }))
      message.info(
        `批量连通性测试完成：通过 ${res.ok}，未通过 ${res.failed}，跳过 ${res.skipped}`,
      )
      await fetchCatalog()
    } catch (err) {
      message.error(infraErrorText(err))
    } finally {
      setBatchBusy(false)
    }
  }

  return (
    <>
      <section className="metric-grid" aria-label="子域名数据源指标">
        <div className="metric-card">
          <span>已启用采集源</span>
          <b>
            {number(summary.enabledCount)} / {number(summary.total)}
          </b>
          <small>覆盖证书、数据集、威胁情报、测绘搜索与 DNS</small>
        </div>
        <div className="metric-card">
          <span>已配置密钥源</span>
          <b>
            {number(summary.requiredConfigured)} / {number(summary.requiredTotal)}
          </b>
          <small>Fernet 对称加密落库 · 永不回显明文</small>
        </div>
        <div className="metric-card">
          <span>免密开箱就绪源</span>
          <b>{number(summary.freeReady)}</b>
          <small>无需 API Key 即可直接参与子域名收集</small>
        </div>
        <div className="metric-card">
          <span>可用代理出口</span>
          <b>{number(proxyPools.pool?.available_count ?? 0)}</b>
          <small>
            国内池 {number(proxyPools.cn_pool?.available_count ?? 0)} · 境外池{' '}
            {number(proxyPools.overseas_pool?.available_count ?? 0)}
          </small>
        </div>
      </section>

      <LoadError error={error} retry={reload} />

      <section className="table-panel">
        <div className="infra-sources-toolbar">
          <Segmented
            value={category}
            onChange={(val) => setCategory(String(val))}
            options={SUBDOMAIN_CATEGORY_OPTIONS.map((opt) => ({
              label: opt.label,
              value: opt.value,
            }))}
          />
          <Space wrap>
            <Button icon={<ReloadOutlined />} loading={loading} onClick={reload}>
              刷新目录
            </Button>
            <Tooltip
              title={
                testableIds.length
                  ? `将并发测试当前筛选中 ${testableIds.length} 个已启用且具备代理/密钥条件的数据源`
                  : '当前筛选下没有可测试的已启用数据源'
              }
            >
              <span>
                <Button
                  type="primary"
                  icon={<ExperimentOutlined />}
                  loading={batchBusy}
                  disabled={!testableIds.length}
                  onClick={() => void handleBatchTest()}
                >
                  批量连通性测试 ({number(testableIds.length)})
                </Button>
              </span>
            </Tooltip>
          </Space>
        </div>

        <div className="infra-filter-bar">
          <Input
            className="search-input"
            prefix={<SearchOutlined />}
            allowClear
            value={keyword}
            placeholder="搜索数据源名称、ID 或能力描述"
            aria-label="搜索子域名数据源"
            onChange={(e) => setKeyword(e.target.value)}
          />
          <Select
            className="infra-filter-select"
            value={statusFilter}
            aria-label="筛选数据源状态"
            style={{ minWidth: 150 }}
            options={[
              { value: 'all', label: '全部状态' },
              { value: 'ready', label: '已就绪可用' },
              { value: 'unconfigured', label: '待配置密钥' },
              { value: 'disabled', label: '已停用' },
              { value: 'abnormal', label: '异常 / 受阻' },
              { value: 'experimental', label: '试验性支持' },
              { value: 'retired', label: '已退役' },
            ]}
            onChange={(v) => setStatusFilter(v as SubdomainStatusFilter)}
          />
          <span className="bar-spacer" />
          <span className="muted">
            显示 {number(filteredItems.length)} / {number(items.length)} 个数据源
          </span>
        </div>

        {!loading && !filteredItems.length ? (
          <div style={{ padding: 32 }}>
            <NoData text="没有符合筛选条件的子域名数据源" />
          </div>
        ) : (
          <div className="infra-source-grid">
            {filteredItems.map((source) => {
              const retired = isRetiredSubdomainSource(source)
              const isHttp = isHttpSubdomainSource(source)
              const availInfo = availabilityBadge(source.availability)
              const credInfo = credentialStatusBadge(source)
              const availableProxies = poolAvailabilityForSource(source, proxyPools)
              const blocker = getSourceTestBlocker(source, availableProxies)
              const blockedText = blockedReasonLabel(source.blocked_reason)
              const lastTest = testResults[source.id] ?? source.last_test
              const itemBusy = busyIds.has(source.id)

              return (
                <article
                  key={source.id}
                  className={`infra-source-card${retired ? ' retired' : ''}`}
                >
                  <div className="infra-source-card-head">
                    <div className="infra-source-title">
                      <div className="infra-source-title-row">
                        <h3>{source.name}</h3>
                        <Tag className="mono">{source.id}</Tag>
                      </div>
                      <span className="cell-secondary">
                        {CATEGORY_LABELS[source.category] || source.category} · 版本 v{source.revision}
                      </span>
                    </div>
                    <Switch
                      size="small"
                      checked={source.enabled}
                      loading={itemBusy}
                      disabled={retired || batchBusy || itemBusy}
                      aria-label={`${source.enabled ? '停用' : '启用'}数据源 ${source.name}`}
                      onChange={(enabled) =>
                        void withItemBusy(source.id, async () => {
                          const updated = await infra.patchSubdomainSource(
                            source.id,
                            source.revision,
                            { enabled },
                          )
                          replaceItem(updated)
                          message.success(`${source.name} 已${enabled ? '启用' : '停用'}`)
                        })
                      }
                    />
                  </div>

                  <p className="infra-source-desc" title={source.description}>
                    {source.description}
                  </p>

                  <div className="infra-source-badges">
                    <Tag color={availInfo.color}>{availInfo.label}</Tag>
                    <Tag
                      color={
                        credInfo.tone === 'success'
                          ? 'success'
                          : credInfo.tone === 'warning'
                            ? 'warning'
                            : credInfo.tone === 'danger'
                              ? 'error'
                              : 'default'
                      }
                    >
                      {credInfo.label}
                    </Tag>
                    {blockedText && source.blocked_reason !== 'not_configured' && (
                      <Tag color={retired ? 'default' : 'warning'}>{blockedText}</Tag>
                    )}
                  </div>

                  <div className="infra-source-strategy">
                    <span className="infra-source-strategy-label">代理策略</span>
                    {isHttp ? (
                      <Select
                        size="small"
                        className="infra-source-strategy-select"
                        aria-label={`${source.name} 代理策略`}
                        value={normalizeProxyMode(source)}
                        disabled={retired || itemBusy || batchBusy || source.id === 'hunter'}
                        options={allowedProxyModeOptions(source, proxyPools)}
                        onChange={(proxyMode) =>
                          void withItemBusy(source.id, async () => {
                            const updated = await infra.patchSubdomainSource(
                              source.id,
                              source.revision,
                              { proxy_mode: proxyMode },
                            )
                            replaceItem(updated)
                            message.success(`${source.name} 代理策略已更新`)
                          })
                        }
                      />
                    ) : (
                      <Tag>系统 DNS（直连解析）</Tag>
                    )}
                  </div>

                  <div className="infra-source-test-row">
                    {lastTest ? (
                      <>
                        <Space size={6}>
                          {lastTest.ok ? (
                            <CheckCircleOutlined className="green" />
                          ) : (
                            <CloseCircleOutlined className={lastTest.status === 'skipped' ? 'amber' : 'red'} />
                          )}
                          <span>
                            {lastTest.ok
                              ? '连通正常'
                              : lastTest.status === 'skipped'
                                ? '已跳过'
                                : '测试异常'}
                          </span>
                        </Space>
                        <Popover
                          trigger="click"
                          content={<TestResultDetail result={lastTest} />}
                        >
                          <button type="button" className="text-link mono">
                            {lastTest.latency_ms != null ? `${number(lastTest.latency_ms)} ms` : '详情'}
                          </button>
                        </Popover>
                      </>
                    ) : (
                      <span className="muted">尚未测试</span>
                    )}
                  </div>

                  <div className="infra-source-actions">
                    <Button
                      size="small"
                      icon={source.auth_mode === 'required' ? <KeyOutlined /> : <ApiOutlined />}
                      onClick={() => setEditing(source)}
                    >
                      配置密钥
                    </Button>
                    <Tooltip title={blocker || '测试此数据源连通性与凭证（不消耗配额）'}>
                      <span>
                        <Button
                          size="small"
                          loading={itemBusy}
                          disabled={!!blocker || batchBusy}
                          onClick={() =>
                            void withItemBusy(source.id, async () => {
                              const res = await infra.testSubdomainSource(
                                source.id,
                                {
                                  mode:
                                    source.auth_mode === 'required'
                                      ? 'credentials'
                                      : 'connectivity',
                                  allow_quota_consumption: false,
                                },
                                source.revision,
                              )
                              setTestResults((prev) => ({ ...prev, [source.id]: res }))
                              if (res.ok) {
                                message.success(`${source.name} 测试通过（${res.latency_ms ?? 0} ms）`)
                              } else {
                                message.warning(`${source.name} 测试未通过`)
                              }
                            })
                          }
                        >
                          测试
                        </Button>
                      </span>
                    </Tooltip>
                  </div>
                </article>
              )
            })}
          </div>
        )}

        <div className="infra-source-footnote">
          <Space size={6}>
            <LockOutlined />
            <span>所有密钥均使用 Fernet 加密存储并永不回显；HTTP 源受代理池约束。</span>
          </Space>
          <Space size={12}>
            <Status value="ready" label={`目录版本 ${catalog?.catalog_version || '—'}`} />
          </Space>
        </div>
      </section>

      {editing && (
        <SourceCredentialModal
          key={`${editing.id}:${editing.revision}`}
          infra={infra}
          source={editing}
          proxyPools={proxyPools}
          onUpdated={replaceItem}
          onRefreshCatalog={() => fetchCatalog()}
          onClose={() => setEditing(null)}
        />
      )}
    </>
  )
}
