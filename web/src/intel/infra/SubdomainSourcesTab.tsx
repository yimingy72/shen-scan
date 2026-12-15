import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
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
  Table,
  Tag,
  Tooltip,
} from 'antd'
import type { TableProps } from 'antd'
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
import { LoadError, NoData, number } from '../../ui'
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
      centered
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
  const [catalog, setCatalog] = useState<SubdomainSourceCatalog | undefined>(() =>
    infra.peekSwr<SubdomainSourceCatalog>('/settings/subdomain-sources', 15_000, 90_000)?.data,
  )
  const [loading, setLoading] = useState(
    () => !infra.peekSwr<SubdomainSourceCatalog>('/settings/subdomain-sources', 15_000, 90_000),
  )
  const [error, setError] = useState('')
  const [category, setCategory] = useState<string>('all')
  const [statusFilter, setStatusFilter] = useState<SubdomainStatusFilter>('all')
  const [keyword, setKeyword] = useState('')
  const debouncedKeyword = useDebouncedValue(keyword, 150)
  const deferredKeyword = useDeferredValue(debouncedKeyword)

  const [busyIds, setBusyIds] = useState<Set<string>>(() => new Set())
  const [batchBusy, setBatchBusy] = useState(false)
  const [testResults, setTestResults] = useState<Record<string, SourceTestResult>>({})
  const [editing, setEditing] = useState<SubdomainSourceItem | null>(null)
  const [localNonce, setLocalNonce] = useState(0)
  const forceReloadRef = useRef(false)

  const fetchCatalog = useCallback(
    async (signal?: AbortSignal, force = true) => {
      try {
        const res = await infra.fetchSwr<SubdomainSourceCatalog>('/settings/subdomain-sources', {
          ttlMs: 15_000,
          staleMs: 90_000,
          force,
          signal,
          onRevalidate: (fresh) => {
            setCatalog(fresh)
            setError('')
          },
        })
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
    const force = forceReloadRef.current
    forceReloadRef.current = false
    const cached = !force
      ? infra.peekSwr<SubdomainSourceCatalog>('/settings/subdomain-sources', 15_000, 90_000)
      : undefined
    if (cached) {
      setCatalog(cached.data)
      setLoading(false)
      setError('')
    } else {
      setLoading(true)
    }
    void fetchCatalog(controller.signal, force).finally(() => {
      if (mounted && !controller.signal.aborted) setLoading(false)
    })
    return () => {
      mounted = false
      controller.abort()
    }
  }, [active, refreshNonce, localNonce, fetchCatalog, infra])

  const reload = useCallback(() => {
    forceReloadRef.current = true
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
        keyword: deferredKeyword,
      }),
    [items, category, statusFilter, deferredKeyword],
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

  const sourceActionsRef = useRef({ replaceItem, withItemBusy, setTestResults })
  sourceActionsRef.current = { replaceItem, withItemBusy, setTestResults }

  const sourceColumns: TableProps<SubdomainSourceItem>['columns'] = useMemo(() => [
    {
      title: '来源名称',
      key: 'name',
      width: 220,
      render: (_, source) => (
        <div className="name-cell">
          <Tooltip title={source.description}>
            <span className="strong">{source.name}</span>
          </Tooltip>
          <span className="cell-secondary mono">{source.id} · v{source.revision}</span>
        </div>
      ),
    },
    {
      title: '分类',
      dataIndex: 'category',
      width: 105,
      render: (cat: string) => <Tag>{CATEGORY_LABELS[cat] || cat}</Tag>,
    },
    {
      title: '状态',
      key: 'status',
      width: 165,
      render: (_, source) => {
        const retired = isRetiredSubdomainSource(source)
        const availInfo = availabilityBadge(source.availability)
        const blockedText = blockedReasonLabel(source.blocked_reason)
        const itemBusy = busyIds.has(source.id)
        return (
          <Space size={6} wrap>
            <Switch
              size="small"
              checked={source.enabled}
              loading={itemBusy}
              disabled={retired || batchBusy || itemBusy}
              aria-label={`${source.enabled ? '停用' : '启用'}数据源 ${source.name}`}
              onChange={(enabled) =>
                void sourceActionsRef.current.withItemBusy(source.id, async () => {
                  const updated = await infra.patchSubdomainSource(
                    source.id,
                    source.revision,
                    { enabled },
                  )
                  sourceActionsRef.current.replaceItem(updated)
                  message.success(`${source.name} 已${enabled ? '启用' : '停用'}`)
                })
              }
            />
            <Tag color={availInfo.color}>{availInfo.label}</Tag>
            {blockedText && source.blocked_reason !== 'not_configured' && (
              <Tag color={retired ? 'default' : 'warning'}>{blockedText}</Tag>
            )}
          </Space>
        )
      },
    },
    {
      title: '凭据状态',
      key: 'cred',
      width: 120,
      render: (_, source) => {
        const credInfo = credentialStatusBadge(source)
        return (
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
        )
      },
    },
    {
      title: '代理策略',
      key: 'proxy',
      width: 175,
      render: (_, source) => {
        const retired = isRetiredSubdomainSource(source)
        const isHttp = isHttpSubdomainSource(source)
        const itemBusy = busyIds.has(source.id)
        return isHttp ? (
          <Select
            size="small"
            style={{ width: '100%' }}
            aria-label={`${source.name} 代理策略`}
            value={normalizeProxyMode(source)}
            disabled={retired || itemBusy || batchBusy || source.id === 'hunter'}
            options={allowedProxyModeOptions(source, proxyPools)}
            onChange={(proxyMode) =>
              void sourceActionsRef.current.withItemBusy(source.id, async () => {
                const updated = await infra.patchSubdomainSource(
                  source.id,
                  source.revision,
                  { proxy_mode: proxyMode },
                )
                sourceActionsRef.current.replaceItem(updated)
                message.success(`${source.name} 代理策略已更新`)
              })
            }
          />
        ) : (
          <Tag>system_dns</Tag>
        )
      },
    },
    {
      title: '最近测试',
      key: 'test',
      width: 130,
      render: (_, source) => {
        const lastTest = testResults[source.id] ?? source.last_test
        if (!lastTest) return <span className="muted">未测试</span>
        return (
          <Popover trigger="click" content={<TestResultDetail result={lastTest} />}>
            <button type="button" className="text-link mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              {lastTest.ok ? (
                <CheckCircleOutlined className="green" />
              ) : (
                <CloseCircleOutlined className={lastTest.status === 'skipped' ? 'amber' : 'red'} />
              )}
              <span>{lastTest.latency_ms != null ? `${number(lastTest.latency_ms)} ms` : '详情'}</span>
            </button>
          </Popover>
        )
      },
    },
    {
      title: '操作',
      key: 'actions',
      width: 135,
      align: 'right',
      render: (_, source) => {
        const availableProxies = poolAvailabilityForSource(source, proxyPools)
        const blocker = getSourceTestBlocker(source, availableProxies)
        const itemBusy = busyIds.has(source.id)
        return (
          <Space size={0}>
            <Button
              size="small"
              type="link"
              icon={source.auth_mode === 'required' ? <KeyOutlined /> : <ApiOutlined />}
              onClick={() => setEditing(source)}
            >
              配置
            </Button>
            <Tooltip title={blocker || '测试连通性与凭证'}>
              <Button
                size="small"
                type="link"
                loading={itemBusy}
                disabled={!!blocker || batchBusy}
                onClick={() =>
                  void sourceActionsRef.current.withItemBusy(source.id, async () => {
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
                    sourceActionsRef.current.setTestResults((prev) => ({ ...prev, [source.id]: res }))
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
            </Tooltip>
          </Space>
        )
      },
    },
  ], [busyIds, batchBusy, proxyPools, testResults, infra, message])

  return (
    <>
      <section className="wb-summary-strip" aria-label="子域名数据源指标">
        <div className="wb-summary-item">
          <span>已启用采集源</span>
          <div>
            <b>{number(summary.enabledCount)}</b>
            <small>/ {number(summary.total)} 源</small>
          </div>
        </div>
        <div className="wb-summary-item">
          <span>已配置密钥源</span>
          <div>
            <b>{number(summary.requiredConfigured)}</b>
            <small>/ {number(summary.requiredTotal)} 需密源</small>
          </div>
        </div>
        <div className="wb-summary-item">
          <span>免密就绪源</span>
          <div>
            <b>{number(summary.freeReady)}</b>
            <small>开箱可用</small>
          </div>
        </div>
        <div className="wb-summary-item">
          <span>可用代理出口</span>
          <div>
            <b>{number(proxyPools.pool?.available_count ?? 0)}</b>
            <small>国内 {number(proxyPools.cn_pool?.available_count ?? 0)} · 境外 {number(proxyPools.overseas_pool?.available_count ?? 0)}</small>
          </div>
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
              刷新
            </Button>
            <Button
              type="primary"
              icon={<ExperimentOutlined />}
              loading={batchBusy}
              disabled={!testableIds.length}
              onClick={() => void handleBatchTest()}
            >
              批量测试 ({number(testableIds.length)})
            </Button>
          </Space>
        </div>

        <div className="infra-filter-bar">
          <Input
            className="search-input"
            prefix={<SearchOutlined />}
            allowClear
            value={keyword}
            placeholder="搜索来源名称或 ID"
            aria-label="搜索子域名数据源"
            onChange={(e) => setKeyword(e.target.value)}
          />
          <Select
            className="infra-filter-select"
            value={statusFilter}
            aria-label="筛选数据源状态"
            style={{ minWidth: 145 }}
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
          <span className="muted wb-num">
            {number(filteredItems.length)} / {number(items.length)} 源
          </span>
        </div>

        <Table<SubdomainSourceItem>
          rowKey="id"
          size="small"
          columns={sourceColumns}
          dataSource={filteredItems}
          loading={loading && !catalog}
          scroll={{ x: 1020 }}
          pagination={false}
          locale={{ emptyText: <NoData text="没有符合筛选条件的子域名数据源" /> }}
        />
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
