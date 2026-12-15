import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type Key } from 'react'
import {
  Alert,
  App as AntApp,
  Button,
  Input,
  InputNumber,
  Pagination,
  Popconfirm,
  Select,
  Space,
  Table,
  Tooltip,
} from 'antd'
import {
  BranchesOutlined,
  DeleteOutlined,
  DownloadOutlined,
  SearchOutlined,
  SendOutlined,
} from '@ant-design/icons'
import { LoadError, NoData, PageSkeleton, Refresh, Status, number, usePageVisible, useVisibilityTrigger } from '../ui'
import { useDebouncedValue } from '../useLoad'
import { ProgressFallback } from '../TopProgressBar'
import { prefetchIntelDetail, prefetchSendToScanModal } from '../prefetch'
import { transitionClassName, type RouteTransitionKind } from './routeTransition'
import { IcwApiClient, IcwApiError, icwErrorText } from './icwApi'
import { exportPlan, exportQuery } from './icwExport'
import { formatIcwDate, formatIcwDuration, formatIcwShortTime, isTerminalIcwStatus } from './icwFormatters'
import type { SendToScanSource } from './SendToScanModal'
import type { HistoryItem, HistoryListResponse, IntelTaskSeed, OverviewResponse, SettingsOverviewResponse } from './icwTypes'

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
  investment: '股权穿透',
  investment_retry: '股权补查',
  icp: 'ICP 备案',
  queued: '排队中',
  completed: '已完成',
}

export function IcpWorkbenchPage({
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
  onLaunchSubdomain,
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
  onLaunchSubdomain: (seed: IntelTaskSeed) => void
  onOpenInfra: (tab: 'proxies' | 'sources') => void
  onDeletedTask?: (id: string) => void
}) {
  const { message } = AntApp.useApp()
  const pageVisible = usePageVisible()

  // Inline ICP launch state
  const [companyKeyword, setCompanyKeyword] = useState('')
  const [depth, setDepth] = useState(1)
  const [holdingPercent, setHoldingPercent] = useState(0)
  const [submitting, setSubmitting] = useState(false)
  const [submitError, setSubmitError] = useState('')
  const [readiness, setReadiness] = useState<{
    loading: boolean
    ready: number
    total: number
    notice: string
  }>({ loading: true, ready: 0, total: 0, notice: '' })
  const [readinessNonce, setReadinessNonce] = useState(0)

  // List query state
  const search = new URLSearchParams(queryString)
  const urlKeyword = search.get('keyword') ?? ''
  const [filterKeyword, setFilterKeyword] = useState(urlKeyword)
  const debounced = useDebouncedValue(filterKeyword, 200)
  const status = search.get('status') ?? ''
  const page = Math.max(1, Number(search.get('page')) || 1)
  const pageSize = Math.min(100, Math.max(10, Number(search.get('size')) || 20))

  const historyPath = useMemo(
    () => icw.historyPath(page, pageSize, urlKeyword, status, 'collection'),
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

  useEffect(() => {
    if (seed && seed.kind === 'collection') {
      if (seed.target) setCompanyKeyword(seed.target)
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
        .listHistory(page, pageSize, urlKeyword, status, 'collection')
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
        exportQuery(await icw.getQuery(item.id), options)
      }
      message.success(
        targets.length === 1
          ? exportPlan(targets[0].status).success
          : `已导出 ${targets.length} 个任务的 ICP 结果`,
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
      await icw.deleteHistory(targets.map(({ id }) => ({ kind: 'collection', id })))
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

  const extendSubdomains = async (item: HistoryItem) => {
    setBusy(true)
    try {
      const q = await icw.getQuery(item.id)
      const domains = [...new Set(q.icp_records.map((r) => r.domain).filter(Boolean))]
      if (domains.length > 0 && domains.length <= 100) {
        onLaunchSubdomain({ kind: 'subdomain', domains })
      } else {
        onLaunchSubdomain({ kind: 'subdomain', sourceRunIds: [item.id] })
      }
    } catch (err) {
      message.error(icwErrorText(err))
    } finally {
      setBusy(false)
    }
  }

  const actionsRef = useRef({ exportItems, removeItems, extendSubdomains })
  actionsRef.current = { exportItems, removeItems, extendSubdomains }

  const columns = useMemo(() => [
    {
      title: '企业名称',
      key: 'title',
      width: 260,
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
      title: '发现实体 / 阶段',
      key: 'progress',
      width: 170,
      render: (_: unknown, row: HistoryItem) => {
        const progress = row.summary.progress ?? 0
        const note = !isTerminalIcwStatus(row.status)
          ? PHASE_LABELS[row.summary.phase ?? ''] ?? '进行中'
          : row.status === 'partial'
            ? '部分完成'
            : row.status === 'succeeded'
              ? '已完成'
              : '未完整'
        return (
          <div className="name-cell">
            <span className="wb-num">发现 {number(progress)} 家</span>
            <span className="cell-secondary">{note}</span>
          </div>
        )
      },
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
      width: 240,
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
                    kind: 'collection',
                    runId: row.id,
                    title: row.title,
                  })
                }
              >
                送扫
              </Button>
            )}
            {isTerminalIcwStatus(row.status) && (
              <Button
                type="link"
                size="small"
                icon={<BranchesOutlined />}
                disabled={busy}
                onClick={() => void actionsRef.current.extendSubdomains(row)}
              >
                子域名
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
              title="删除这个查询任务？"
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
        key={`icp-detail:${detailId}`}
        className={detailAnim || undefined}
        data-motion={motionKind === 'forward' ? 'forward' : undefined}
      >
        <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
          <IntelTaskDetailPage
            key={`collection:${detailId}`}
            icw={icw}
            kind="collection"
            id={detailId}
            active={active}
            onBack={onBack}
            onOpenDetail={(_k, nextId) => onOpenDetail(nextId)}
            onNewTask={(nextSeed) => {
              if (nextSeed.kind === 'subdomain') onLaunchSubdomain(nextSeed)
              else if (nextSeed.target) setCompanyKeyword(nextSeed.target)
            }}
          />
        </Suspense>
      </div>
    )
  }

  const proxyReady = readiness.ready > 0
  const trimmedKeyword = companyKeyword.trim()
  const canSubmit = proxyReady && trimmedKeyword.length >= 2 && trimmedKeyword.length <= 200

  const handleLaunch = async () => {
    if (trimmedKeyword.length < 2) {
      setSubmitError('请输入至少 2 个字符的企业全称')
      return
    }
    if (!proxyReady) {
      setSubmitError('暂无可用出口代理，请先配置并测活代理池')
      return
    }
    setSubmitError('')
    setSubmitting(true)
    try {
      const run = await icw.createCollectionRun({
        keyword: trimmedKeyword,
        providers: ['tianyancha'],
        depth,
        holding_percent: holdingPercent,
      })
      setCompanyKeyword('')
      message.success('ICP 查询任务已启动')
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

  const listAnim = motionKind === 'back' ? transitionClassName('back') : ''

  return (
    <div
      key="icp-list"
      className={listAnim || undefined}
      data-motion={motionKind === 'back' ? 'back' : undefined}
    >
      <div className="page-bar">
        <h1>ICP 查询</h1>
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

      <section className="wb-launch-card" aria-label="发起 ICP 查询">
        <div className="wb-launch-row">
          <div className="wb-launch-field" style={{ flex: '1 1 280px' }}>
            <span className="wb-launch-label">企业全称</span>
            <Input
              aria-label="企业全称"
              value={companyKeyword}
              onChange={(e) => {
                setCompanyKeyword(e.target.value)
                if (submitError) setSubmitError('')
              }}
              onPressEnter={() => void handleLaunch()}
              placeholder="输入企业全称，例如：示例科技有限公司"
              maxLength={200}
              allowClear
            />
          </div>

          <div className="wb-launch-field">
            <span className="wb-launch-label">穿透深度</span>
            <Select
              aria-label="穿透深度"
              value={depth}
              onChange={setDepth}
              style={{ width: 88 }}
              options={[1, 2, 3, 4, 5].map((n) => ({ value: n, label: `${n} 层` }))}
            />
          </div>

          <div className="wb-launch-field">
            <span className="wb-launch-label">最低持股</span>
            <InputNumber
              aria-label="最低持股比例"
              min={0}
              max={100}
              precision={2}
              value={holdingPercent}
              onChange={(v) => setHoldingPercent(Number(v) || 0)}
              suffix="%"
              style={{ width: 88 }}
            />
            <div className="wb-preset-pills">
              {([
                ['全部', 0],
                ['≥20%', 20],
                ['≥51%', 51],
                ['100%', 100],
              ] as const).map(([label, val]) => (
                <button
                  key={val}
                  type="button"
                  className={`wb-preset-pill ${Number(holdingPercent) === val ? 'active' : ''}`}
                  onClick={() => setHoldingPercent(val)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <Tooltip
            title={
              !proxyReady && !readiness.loading
                ? '请先在「基础配置 → 代理池」添加并测活可用代理'
                : undefined
            }
          >
            <Button
              type="primary"
              icon={<SearchOutlined />}
              loading={submitting}
              disabled={!canSubmit}
              onClick={() => void handleLaunch()}
            >
              开始查询
            </Button>
          </Tooltip>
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
            aria-label="搜索 ICP 历史任务"
            placeholder="搜索企业名称或任务 ID"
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
          locale={{ emptyText: <NoData text="暂无 ICP 查询任务" /> }}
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
