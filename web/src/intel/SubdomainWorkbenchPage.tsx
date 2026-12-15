import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type Key } from 'react'
import {
  Alert,
  App as AntApp,
  Button,
  Checkbox,
  Input,
  Modal,
  Pagination,
  Popconfirm,
  Radio,
  Segmented,
  Select,
  Space,
  Switch,
  Table,
  Tooltip,
} from 'antd'
import {
  DeleteOutlined,
  DownloadOutlined,
  GlobalOutlined,
  QuestionCircleOutlined,
  SearchOutlined,
  SendOutlined,
  SettingOutlined,
} from '@ant-design/icons'
import { LoadError, NoData, PageSkeleton, Refresh, Status, number, usePageVisible, useVisibilityTrigger } from '../ui'
import { useDebouncedValue } from '../useLoad'
import { ProgressFallback } from '../TopProgressBar'
import { prefetchIntelDetail, prefetchSendToScanModal } from '../prefetch'
import { transitionClassName, type RouteTransitionKind } from './routeTransition'
import { IcwApiClient, IcwApiError, icwErrorText } from './icwApi'
import { exportPlan, exportSubdomains } from './icwExport'
import {
  formatIcwDate,
  formatIcwDuration,
  formatIcwShortTime,
  parseDomains,
} from './icwFormatters'
import type { SendToScanSource } from './SendToScanModal'
import type {
  HistoryItem,
  HistoryListResponse,
  IcpDomainRun,
  IntelTaskSeed,
  OverviewResponse,
  SettingsOverviewResponse,
  SourceCatalog,
  SubdomainOptions,
} from './icwTypes'

const IntelTaskDetailPage = lazy(() => import('./IntelTaskDetailPage').then(m => ({ default: m.IntelTaskDetailPage })))
const SendToScanModal = lazy(() => import('./SendToScanModal').then(m => ({ default: m.SendToScanModal })))

const STATUS_OPTIONS = [
  { label: '全部状态', value: '' },
  { label: '排队中', value: 'queued' },
  { label: '运行中', value: 'running' },
  { label: '已完成', value: 'succeeded' },
  { label: '部分完成', value: 'partial' },
  { label: '失败', value: 'failed' },
  { label: '已取消', value: 'cancelled' },
]

const PHASE_LABELS: Record<string, string> = {
  collecting: '多源采集',
  resolving: 'DNS 解析',
  probing: 'HTTP 探测',
  queued: '排队中',
  completed: '已完成',
}

export function SubdomainWorkbenchPage({
  icw,
  detailId,
  queryString,
  active,
  motionKind = 'none',
  seed,
  onConsumeSeed,
  onNavigateQuery,
  onOpenDetail,
  onBack,
  onOpenInfra,
  onDeletedTask,
}: {
  icw: IcwApiClient
  detailId: string
  queryString: string
  active: boolean
  motionKind?: RouteTransitionKind
  seed?: IntelTaskSeed
  onConsumeSeed: () => void
  onNavigateQuery: (nextQuery: string) => void
  onOpenDetail: (id: string) => void
  onBack: () => void
  onOpenInfra: (tab: 'proxies' | 'sources') => void
  onDeletedTask?: (id: string) => void
}) {
  const { message } = AntApp.useApp()
  const pageVisible = usePageVisible()

  // Inline collection state
  const [inputMode, setInputMode] = useState<'manual' | 'history'>('manual')
  const [domainsText, setDomainsText] = useState('')
  const [sourceRuns, setSourceRuns] = useState<string[]>([])
  const [passive, setPassive] = useState(true)
  const [dictionary, setDictionary] = useState<'off' | 'small' | 'medium' | 'large'>('small')
  const [deep, setDeep] = useState(true)
  const [httpProbe, setHttpProbe] = useState(true)
  const [checks, setChecks] = useState(false)
  const [selection, setSelection] = useState<'all_enabled' | 'free_only' | 'custom'>('all_enabled')
  const [sourceIds, setSourceIds] = useState<string[]>([])
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [submitError, setSubmitError] = useState('')

  const [readiness, setReadiness] = useState<{
    loading: boolean
    ready: number
    total: number
    notice: string
  }>({ loading: true, ready: 0, total: 0, notice: '' })
  const [readinessNonce, setReadinessNonce] = useState(0)
  const [catalog, setCatalog] = useState<{ data?: SourceCatalog; error: string }>({ error: '' })
  const [icpRuns, setIcpRuns] = useState<{ loading: boolean; items: IcpDomainRun[]; error: string }>({
    loading: false,
    items: [],
    error: '',
  })

  // History list state
  const search = new URLSearchParams(queryString)
  const urlKeyword = search.get('keyword') ?? ''
  const [filterKeyword, setFilterKeyword] = useState(urlKeyword)
  const debounced = useDebouncedValue(filterKeyword, 200)
  const status = search.get('status') ?? ''
  const page = Math.max(1, Number(search.get('page')) || 1)
  const pageSize = Math.min(100, Math.max(10, Number(search.get('size')) || 20))

  const historyPath = useMemo(
    () => icw.historyPath(page, pageSize, urlKeyword, status, 'subdomain'),
    [icw, page, pageSize, urlKeyword, status],
  )
  const [data, setData] = useState<HistoryListResponse | undefined>(() =>
    icw.peekSwr<HistoryListResponse>(historyPath, 6_000, 45_000)?.data,
  )
  const [loading, setLoading] = useState(() => !icw.peekSwr<HistoryListResponse>(historyPath, 6_000, 45_000))
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<Key[]>([])
  const [busy, setBusy] = useState(false)
  const [refreshNonce, setRefreshNonce] = useState(0)
  const forceReloadRef = useRef(false)
  const [sendToScanSource, setSendToScanSource] = useState<SendToScanSource | null>(null)
  const refreshingRef = useRef(false)

  const parsed = useMemo(() => parseDomains(domainsText), [domainsText])

  useEffect(() => {
    if (seed && seed.kind === 'subdomain') {
      if (seed.sourceRunIds?.length) {
        setInputMode('history')
        setSourceRuns(seed.sourceRunIds)
      } else if (seed.domains?.length) {
        setInputMode('manual')
        setDomainsText(seed.domains.join('\n'))
      } else if (seed.target) {
        setInputMode('manual')
        setDomainsText(seed.target)
      }
      onConsumeSeed()
    }
  }, [seed, onConsumeSeed])

  useEffect(() => {
    if (!active || detailId) return
    const controller = new AbortController()
    let mounted = true
    const force = forceReloadRef.current
    const cachedOv = !force ? icw.peekSwr<OverviewResponse>('/overview', 8_000, 45_000) : undefined
    const cachedSt = !force ? icw.peekSwr<SettingsOverviewResponse>('/settings', 10_000, 60_000) : undefined
    if (cachedOv) {
      setReadiness({
        loading: false,
        ready: cachedOv.data.proxies.ready,
        total: cachedOv.data.proxies.total,
        notice: cachedSt?.data.proxy_pool_notice ?? '',
      })
    } else {
      setReadiness((prev) => ({ ...prev, loading: true }))
    }

    void Promise.all([
      icw.fetchSwr<OverviewResponse>('/overview', {
        ttlMs: 8_000,
        staleMs: 45_000,
        force,
        signal: controller.signal,
        onRevalidate: (ov) => {
          if (mounted && !controller.signal.aborted) {
            setReadiness((prev) => ({
              ...prev,
              loading: false,
              ready: ov.proxies.ready,
              total: ov.proxies.total,
            }))
          }
        },
      }),
      icw.fetchSwr<SettingsOverviewResponse>('/settings', {
        ttlMs: 10_000,
        staleMs: 60_000,
        force,
        signal: controller.signal,
      }).catch(() => undefined),
    ])
      .then(([ov, st]) => {
        if (!mounted || controller.signal.aborted) return
        setReadiness({
          loading: false,
          ready: ov.proxies.ready,
          total: ov.proxies.total,
          notice: st?.proxy_pool_notice ?? '',
        })
      })
      .catch(() => {
        if (mounted && !controller.signal.aborted) {
          setReadiness((prev) => ({ ...prev, loading: false }))
        }
      })
    return () => {
      mounted = false
      controller.abort()
    }
  }, [icw, active, detailId, readinessNonce])

  useEffect(() => {
    if (!advancedOpen && inputMode !== 'history') return
    const controller = new AbortController()
    void icw
      .fetchSwr<SourceCatalog>('/settings/subdomain-sources', {
        ttlMs: 15_000,
        staleMs: 90_000,
        signal: controller.signal,
      })
      .then((res) => {
        if (!controller.signal.aborted) setCatalog({ data: res, error: '' })
      })
      .catch((err) => {
        if (!controller.signal.aborted) setCatalog({ error: icwErrorText(err) })
      })
    setIcpRuns((prev) => ({ ...prev, loading: true }))
    void icw
      .fetchSwr<{ items: IcpDomainRun[] }>('/icp-domain-runs?limit=200', {
        ttlMs: 10_000,
        staleMs: 60_000,
        signal: controller.signal,
      })
      .then((res) => {
        if (!controller.signal.aborted) setIcpRuns({ loading: false, items: res.items, error: '' })
      })
      .catch((err) => {
        if (!controller.signal.aborted) setIcpRuns({ loading: false, items: [], error: icwErrorText(err) })
      })
    return () => controller.abort()
  }, [icw, advancedOpen, inputMode])

  const updateQuery = useCallback(
    (values: Record<string, string | number | null>) => {
      const next = new URLSearchParams(queryString)
      Object.entries(values).forEach(([k, v]) => {
        if (v === '' || v === null) next.delete(k)
        else next.set(k, String(v))
      })
      onNavigateQuery(next.toString())
    },
    [queryString, onNavigateQuery],
  )

  useEffect(() => {
    setFilterKeyword((current) => (current === urlKeyword ? current : urlKeyword))
  }, [urlKeyword])

  useEffect(() => {
    if (detailId) return
    if (debounced.trim() === urlKeyword) return
    updateQuery({ keyword: debounced.trim() || null, page: null })
  }, [detailId, debounced, urlKeyword, updateQuery])

  useEffect(() => {
    setSelected([])
  }, [page, pageSize, status, debounced])

  const reload = useCallback(() => {
    forceReloadRef.current = true
    setRefreshNonce((n) => n + 1)
    setReadinessNonce((n) => n + 1)
  }, [])

  useVisibilityTrigger(active && !detailId, () => {
    const hasRunning = (data?.items ?? []).some((item) => ['running', 'queued'].includes(item.status))
    if (hasRunning) {
      forceReloadRef.current = true
      setRefreshNonce((n) => n + 1)
    }
  })

  useEffect(() => {
    if (!active || detailId) return
    const controller = new AbortController()
    let mounted = true
    const force = forceReloadRef.current
    forceReloadRef.current = false
    const cached = !force ? icw.peekSwr<HistoryListResponse>(historyPath, 6_000, 45_000) : undefined
    if (cached) {
      setData(cached.data)
      setLoading(false)
      setError('')
    } else {
      setLoading(true)
    }

    void icw
      .fetchSwr<HistoryListResponse>(historyPath, {
        ttlMs: 6_000,
        staleMs: 45_000,
        force,
        signal: controller.signal,
        onRevalidate: (fresh) => {
          if (mounted && !controller.signal.aborted) {
            setData(fresh)
            setError('')
          }
        },
      })
      .then((res) => {
        if (!mounted || controller.signal.aborted) return
        setData(res)
        setError('')
      })
      .catch((err) => {
        if (!mounted || controller.signal.aborted) return
        if (err instanceof IcwApiError && err.status === 401) return
        setError(icwErrorText(err))
      })
      .finally(() => {
        if (mounted && !controller.signal.aborted) setLoading(false)
      })

    return () => {
      mounted = false
      controller.abort()
    }
  }, [icw, active, detailId, historyPath, refreshNonce])

  useEffect(() => {
    if (!active || detailId || !pageVisible) return
    const hasRunning = (data?.items ?? []).some((item) =>
      ['running', 'queued'].includes(item.status),
    )
    if (!hasRunning) return
    const timer = window.setInterval(() => {
      if (refreshingRef.current) return
      refreshingRef.current = true
      void icw
        .listHistory(page, pageSize, urlKeyword, status, 'subdomain')
        .then((res) => {
          setData(res)
          setError('')
        })
        .catch(() => undefined)
        .finally(() => {
          refreshingRef.current = false
        })
    }, 8000)
    return () => clearInterval(timer)
  }, [icw, active, detailId, pageVisible, data, page, pageSize, urlKeyword, status])

  const items = data?.items ?? []

  const exportItems = async (targets: HistoryItem[]) => {
    if (!targets.length) return
    setBusy(true)
    try {
      for (const item of targets) {
        const plan = exportPlan(item.status)
        const options = { partial: plan.partial, status: item.status, mode: plan.mode }
        const [run, result] = await Promise.all([
          icw.getSubdomainRun(item.id),
          icw.getAllSubdomainResults(item.id, { allowPartial: plan.partial }),
        ])
        exportSubdomains(run, result.items, options)
      }
      message.success(
        targets.length === 1
          ? exportPlan(targets[0].status).success
          : `已导出 ${targets.length} 个子域名任务`,
      )
    } catch (err) {
      message.error(icwErrorText(err))
    } finally {
      setBusy(false)
    }
  }

  const removeItems = async (targets: HistoryItem[]) => {
    if (!targets.length) return
    setBusy(true)
    try {
      await icw.deleteHistory(targets.map(({ id }) => ({ kind: 'subdomain', id })))
      targets.forEach((item) => onDeletedTask?.(item.id))
      setSelected([])
      if (targets.length === items.length && page > 1) {
        updateQuery({ page: page - 1 <= 1 ? null : page - 1 })
      } else {
        reload()
      }
      message.success(targets.length === 1 ? '任务已删除' : `已删除 ${targets.length} 个任务`)
    } catch (err) {
      message.error(icwErrorText(err))
    } finally {
      setBusy(false)
    }
  }

  const actionsRef = useRef({ exportItems, removeItems })
  actionsRef.current = { exportItems, removeItems }

  const columns = useMemo(() => [
    {
      title: '根域名 / 任务名称',
      key: 'title',
      width: 280,
      render: (_: unknown, row: HistoryItem) => (
        <div className="name-cell">
          <button
            type="button"
            className="text-link strong"
            onMouseEnter={prefetchIntelDetail}
            onFocus={prefetchIntelDetail}
            onClick={() => onOpenDetail(row.id)}
          >
            {row.title}
          </button>
          <span className="cell-secondary mono">{row.id.slice(0, 8)}</span>
        </div>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (s: string) => <Status value={s} />,
    },
    {
      title: '发现子域名 / 阶段',
      key: 'progress',
      width: 170,
      render: (_: unknown, row: HistoryItem) => (
        <div className="name-cell">
          <span className="wb-num">发现 {number(row.summary.discovered ?? row.summary.progress)} 个</span>
          <span className="cell-secondary">
            {PHASE_LABELS[row.summary.phase ?? ''] ?? '子域名收集'}
          </span>
        </div>
      ),
    },
    {
      title: '耗时',
      key: 'duration',
      width: 100,
      align: 'right' as const,
      render: (_: unknown, row: HistoryItem) => (
        <span className="muted mono">{formatIcwDuration(row.started_at, row.finished_at)}</span>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      width: 125,
      render: (value: string) => (
        <Tooltip title={formatIcwDate(value)}>
          <span className="muted">{formatIcwShortTime(value)}</span>
        </Tooltip>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 210,
      align: 'right' as const,
      render: (_: unknown, row: HistoryItem) => {
        const running = ['running', 'queued'].includes(row.status)
        const canSendToScan = row.status === 'succeeded' || row.status === 'partial'
        const plan = exportPlan(row.status)
        return (
          <Space size={0}>
            <Button
              type="link"
              size="small"
              onMouseEnter={prefetchIntelDetail}
              onFocus={prefetchIntelDetail}
              onClick={() => onOpenDetail(row.id)}
            >
              查看
            </Button>
            {canSendToScan && (
              <Button
                type="link"
                size="small"
                icon={<SendOutlined />}
                disabled={busy}
                onMouseEnter={prefetchSendToScanModal}
                onFocus={prefetchSendToScanModal}
                onClick={() =>
                  setSendToScanSource({
                    kind: 'subdomain',
                    runId: row.id,
                    title: row.title,
                  })
                }
              >
                送扫
              </Button>
            )}
            <Tooltip title={plan.label}>
              <Button
                type="text"
                size="small"
                icon={<DownloadOutlined />}
                aria-label={`${plan.label} ${row.title}`}
                disabled={busy}
                onClick={() => void actionsRef.current.exportItems([row])}
              />
            </Tooltip>
            <Popconfirm
              title="删除这个子域名任务？"
              description="任务及结果将被永久删除。"
              onConfirm={() => void actionsRef.current.removeItems([row])}
              disabled={running}
            >
              <Button
                type="text"
                size="small"
                danger
                icon={<DeleteOutlined />}
                aria-label={`删除 ${row.title}`}
                disabled={busy || running}
              />
            </Popconfirm>
          </Space>
        )
      },
    },
  ], [busy, onOpenDetail])

  if (detailId) {
    const detailAnim = motionKind === 'forward' ? transitionClassName('forward') : ''
    return (
      <div
        key={`sub-detail:${detailId}`}
        className={detailAnim || undefined}
        data-motion={motionKind === 'forward' ? 'forward' : undefined}
      >
        <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
          <IntelTaskDetailPage
            key={`subdomain:${detailId}`}
            icw={icw}
            kind="subdomain"
            id={detailId}
            active={active}
            onBack={onBack}
            onOpenDetail={(_k, nextId) => onOpenDetail(nextId)}
            onNewTask={(nextSeed) => {
              if (nextSeed.domains?.length) {
                setInputMode('manual')
                setDomainsText(nextSeed.domains.join('\n'))
              }
              onBack()
            }}
          />
        </Suspense>
      </div>
    )
  }

  const proxyReady = readiness.ready > 0
  const discoveryEnabled = passive || dictionary !== 'off'
  const validTargets =
    inputMode === 'manual'
      ? parsed.domains.length > 0 && parsed.invalid.length === 0
      : sourceRuns.length > 0
  const canSubmit =
    proxyReady &&
    validTargets &&
    discoveryEnabled &&
    (selection !== 'custom' || sourceIds.length > 0)

  const handleLaunch = async () => {
    if (!canSubmit) return
    setSubmitError('')
    setSubmitting(true)
    try {
      const options: SubdomainOptions = {
        passive,
        brute_force: dictionary !== 'off',
        deep_scan: dictionary !== 'off' && deep,
        http_probe: httpProbe,
        source_selection: {
          mode: selection,
          ...(selection === 'custom' ? { source_ids: sourceIds } : {}),
        },
        ...(dictionary !== 'off' ? { dictionary } : {}),
        checks: checks ? 'web_metadata' : 'dns_only',
      }
      const run = await icw.createSubdomainRun({
        domains: inputMode === 'manual' ? parsed.domains : [],
        source_run_ids: inputMode === 'history' ? sourceRuns : [],
        options,
      })
      setDomainsText('')
      setSourceRuns([])
      setInputMode('manual')
      message.success('子域名收集任务已启动')
      onOpenDetail(run.id)
    } catch (err) {
      setSubmitError(icwErrorText(err))
    } finally {
      setSubmitting(false)
    }
  }

  const selectedItems = items.filter((item) => selected.includes(item.id))
  const selectedDeletable = selectedItems.filter(
    (item) => !['running', 'queued'].includes(item.status),
  )

  const hasCustomAdvanced = selection !== 'all_enabled' || checks || !deep || inputMode === 'history'
  const listAnim = motionKind === 'back' ? transitionClassName('back') : ''

  return (
    <div
      key="sub-list"
      className={listAnim || undefined}
      data-motion={motionKind === 'back' ? 'back' : undefined}
    >
      <div className="page-bar">
        <h1>子域名收集</h1>
        <span className="count-badge wb-num">{number(data?.total ?? 0)}</span>
        <span className="bar-spacer" />
        <Tooltip title={readiness.notice || '点击前往基础配置管理代理池'}>
          <button
            type="button"
            className={`wb-proxy-badge ${proxyReady ? '' : 'warn'}`}
            onClick={() => onOpenInfra('proxies')}
          >
            <span className={`status-dot ${proxyReady ? 'green' : 'amber'}`}>
              {readiness.loading
                ? '检测代理…'
                : `代理就绪 ${number(readiness.ready)}/${number(readiness.total)}`}
            </span>
          </button>
        </Tooltip>
        <Refresh onClick={reload} loading={loading} />
      </div>

      <section className="wb-launch-card" aria-label="发起子域名收集">
        <div className="wb-launch-row" style={{ alignItems: 'flex-start' }}>
          <div style={{ flex: '1 1 380px', minWidth: 260 }}>
            {inputMode === 'manual' ? (
              <Input.TextArea
                aria-label="根域名"
                autoSize={{ minRows: 2, maxRows: 4 }}
                value={domainsText}
                onChange={(e) => {
                  setDomainsText(e.target.value)
                  if (submitError) setSubmitError('')
                }}
                placeholder="输入根域名（支持多行或逗号分隔），例如：example.com, example.org"
                className="mono"
                status={parsed.invalid.length ? 'error' : undefined}
              />
            ) : (
              <Select
                mode="multiple"
                showSearch
                optionFilterProp="label"
                style={{ width: '100%' }}
                placeholder="选择含备案域名的历史 ICP 任务"
                value={sourceRuns}
                onChange={setSourceRuns}
                loading={icpRuns.loading}
                options={icpRuns.items.map((run) => ({
                  value: run.id,
                  label: `${run.keyword} · ${run.domains.length} 个域名`,
                }))}
              />
            )}
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, alignItems: 'flex-end' }}>
            <Button
              type="primary"
              icon={<GlobalOutlined />}
              loading={submitting}
              disabled={!canSubmit}
              onClick={() => void handleLaunch()}
            >
              开始收集
            </Button>
            <Button
              size="small"
              type="link"
              style={{ paddingInline: 2 }}
              onClick={() => setInputMode(inputMode === 'manual' ? 'history' : 'manual')}
            >
              {inputMode === 'manual' ? '从历史 ICP 选取' : '切换手动输入'}
            </Button>
          </div>
        </div>

        <div className="wb-launch-subrow">
          {inputMode === 'manual' ? (
            <span className="muted wb-num">
              有效根域 <b>{parsed.domains.length}</b> 个
              {parsed.invalid.length > 0 && (
                <span className="error-text" style={{ marginLeft: 8 }}>
                  无效 {parsed.invalid.length} 行（如 {parsed.invalid[0].value}）
                </span>
              )}
            </span>
          ) : (
            <span className="muted wb-num">已关联 {sourceRuns.length} 条历史 ICP 任务</span>
          )}

          <span className="wb-inline-opt">
            <span>被动源</span>
            <Switch size="small" checked={passive} aria-label="启用被动数据源" onChange={setPassive} />
          </span>

          <span className="wb-inline-opt">
            <span>字典爆破</span>
            <Select
              size="small"
              aria-label="字典爆破档位"
              value={dictionary}
              onChange={(v) => setDictionary(v)}
              style={{ width: 98 }}
              options={[
                { label: '关闭', value: 'off' },
                { label: '小型字典', value: 'small' },
                { label: '中型字典', value: 'medium' },
                { label: '大型字典', value: 'large' },
              ]}
            />
          </span>

          <span className="wb-inline-opt">
            <span>HTTP 探测</span>
            <Switch
              size="small"
              checked={httpProbe}
              aria-label="HTTP 存活探测"
              onChange={(value) => {
                setHttpProbe(value)
                if (!value) setChecks(false)
              }}
            />
          </span>

          {!discoveryEnabled && <span className="error-text">被动源与字典至少开启一项</span>}

          <span className="bar-spacer" />

          <Button
            size="small"
            icon={<SettingOutlined />}
            onClick={() => setAdvancedOpen(true)}
          >
            高级选项{hasCustomAdvanced ? ' · 已调' : ''}
          </Button>
        </div>

        {submitError && (
          <Alert
            className="inline-alert"
            style={{ marginBottom: 0 }}
            type="error"
            showIcon
            title={submitError}
          />
        )}
      </section>

      <LoadError error={error} retry={reload} />

      <section className="table-panel">
        <div className="filter-bar intel-tasks-filters">
          <Select
            aria-label="筛选状态"
            className="facet-select"
            value={status}
            options={STATUS_OPTIONS}
            onChange={(value) => updateQuery({ status: value || null, page: null })}
          />
          <Input
            prefix={<SearchOutlined />}
            aria-label="搜索子域名历史任务"
            placeholder="搜索根域名或任务 ID"
            allowClear
            value={filterKeyword}
            onChange={(e) => setFilterKeyword(e.target.value)}
            className="search-input"
          />
        </div>

        {selectedItems.length > 0 && (
          <div className="library-selection">
            <span>已选 {selectedItems.length} 个任务</span>
            <Button
              size="small"
              icon={<DownloadOutlined />}
              loading={busy}
              onClick={() => void exportItems(selectedItems)}
            >
              批量导出
            </Button>
            <Popconfirm
              title={`确认删除 ${selectedDeletable.length} 个已结束任务？`}
              onConfirm={() => void removeItems(selectedDeletable)}
              disabled={!selectedDeletable.length}
            >
              <Button
                size="small"
                danger
                icon={<DeleteOutlined />}
                disabled={!selectedDeletable.length || busy}
              >
                批量删除 ({selectedDeletable.length})
              </Button>
            </Popconfirm>
            <Button type="link" size="small" onClick={() => setSelected([])}>
              清空选择
            </Button>
          </div>
        )}

        <Table<HistoryItem>
          size="small"
          rowKey="id"
          columns={columns}
          dataSource={items}
          loading={loading && !data}
          pagination={false}
          scroll={{ x: 960 }}
          rowSelection={{
            selectedRowKeys: selected,
            onChange: setSelected,
            preserveSelectedRowKeys: true,
          }}
          locale={{ emptyText: <NoData text="暂无子域名收集任务" /> }}
        />

        <div className="table-pagination">
          <span role="status" className="wb-num">{number(data?.total ?? 0)} 个任务</span>
          <Pagination
            current={page}
            pageSize={pageSize}
            total={data?.total ?? 0}
            showSizeChanger
            pageSizeOptions={[10, 20, 50, 100]}
            onChange={(nextPage, nextSize) =>
              updateQuery({
                page: nextSize !== pageSize || nextPage <= 1 ? null : nextPage,
                size: nextSize === 20 ? null : nextSize,
              })
            }
            size="small"
          />
        </div>
      </section>

      <Modal
        title="子域名收集高级选项"
        open={advancedOpen}
        centered
        width={560}
        footer={null}
        onCancel={() => setAdvancedOpen(false)}
        destroyOnHidden
      >
        <div className="wb-modal-form">
          <div>
            <div className="field-heading">
              <span>输入来源</span>
            </div>
            <Radio.Group
              value={inputMode}
              onChange={(e) => setInputMode(e.target.value as 'manual' | 'history')}
              options={[
                { label: '手动输入根域名', value: 'manual' },
                { label: '从历史 ICP 任务导入', value: 'history' },
              ]}
            />
          </div>

          <div>
            <div className="field-heading">
              <span>被动数据源范围</span>
              <button
                type="button"
                className="text-link"
                onClick={() => {
                  setAdvancedOpen(false)
                  onOpenInfra('sources')
                }}
              >
                管理子域名源 ↗
              </button>
            </div>
            <Segmented
              block
              value={selection}
              onChange={(v) => setSelection(v as typeof selection)}
              options={[
                { label: '全部已启用源', value: 'all_enabled' },
                { label: '仅免密源', value: 'free_only' },
                { label: '自定义勾选', value: 'custom' },
              ]}
            />
          </div>

          {selection === 'custom' && (
            <Checkbox.Group
              className="intel-source-checks"
              value={sourceIds}
              onChange={(values) => setSourceIds(values as string[])}
              options={(catalog.data?.items ?? [])
                .filter((item) => item.availability !== 'retired' && item.enabled)
                .map((item) => ({
                  label: item.name,
                  value: item.id,
                  disabled: item.auth_mode === 'required' && !item.configured,
                }))}
            />
          )}

          <div className="intel-switch-row">
            <span>
              <strong>变体衍生</strong>{' '}
              <Tooltip title="基于已发现名称生成候选并执行 DNS 验证">
                <QuestionCircleOutlined className="wb-help-icon" />
              </Tooltip>
            </span>
            <Switch
              checked={deep && dictionary !== 'off'}
              disabled={dictionary === 'off'}
              onChange={setDeep}
            />
          </div>

          <div className="intel-switch-row">
            <span>
              <strong>站点元数据轻探 (web_metadata)</strong>{' '}
              <Tooltip title="HTTP 探测时提取页面标题与引用信息">
                <QuestionCircleOutlined className="wb-help-icon" />
              </Tooltip>
            </span>
            <Switch
              checked={checks}
              onChange={(value) => {
                setChecks(value)
                if (value) setHttpProbe(true)
              }}
            />
          </div>

          <div className="modal-actions">
            <Button type="primary" onClick={() => setAdvancedOpen(false)}>
              完成
            </Button>
          </div>
        </div>
      </Modal>

      {sendToScanSource && (
        <Suspense fallback={null}>
          <SendToScanModal
            open={!!sendToScanSource}
            icw={icw}
            source={sendToScanSource}
            onClose={() => setSendToScanSource(null)}
          />
        </Suspense>
      )}
    </div>
  )
}
