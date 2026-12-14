import { useCallback, useEffect, useRef, useState, type Key } from 'react'
import {
  App as AntApp,
  Button,
  Input,
  Pagination,
  Popconfirm,
  Segmented,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
} from 'antd'
import {
  BranchesOutlined,
  DeleteOutlined,
  DownloadOutlined,
  PlusOutlined,
  SearchOutlined,
  SendOutlined,
} from '@ant-design/icons'
import { LoadError, NoData, Refresh, Status, number } from '../ui'
import { useDebouncedValue } from '../useLoad'
import { IcwApiClient, IcwApiError, icwErrorText } from './icwApi'
import { exportPlan, exportQuery, exportSubdomains } from './icwExport'
import { formatIcwDate, formatIcwDuration, formatIcwShortTime, isTerminalIcwStatus } from './icwFormatters'
import { SendToScanDrawer, type SendToScanSource } from './SendToScanDrawer'
import type { HistoryItem, HistoryListResponse, IntelKind, IntelTaskSeed } from './icwTypes'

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
  investment: '企业股权穿透',
  investment_retry: '股权补查',
  icp: 'ICP 备案查询',
  collecting: '多源采集',
  resolving: 'DNS 解析',
  probing: 'HTTP 存活探测',
  queued: '排队等待',
  completed: '已完成',
}

export function IntelTasksPage({
  icw,
  queryString,
  active,
  onNavigateQuery,
  onNewTask,
  onOpenDetail,
  onDeletedTask,
}: {
  icw: IcwApiClient
  queryString: string
  active: boolean
  onNavigateQuery: (nextQuery: string) => void
  onNewTask: (seed: IntelTaskSeed) => void
  onOpenDetail: (kind: IntelKind, id: string) => void
  onDeletedTask?: (kind: IntelKind, id: string) => void
}) {
  const { message } = AntApp.useApp()
  const search = new URLSearchParams(queryString)
  const urlKeyword = search.get('keyword') ?? ''
  const [keyword, setKeyword] = useState(urlKeyword)
  const debounced = useDebouncedValue(keyword, 200)
  const status = search.get('status') ?? ''
  const kind = search.get('kind') ?? ''
  const page = Math.max(1, Number(search.get('page')) || 1)
  const pageSize = Math.min(100, Math.max(10, Number(search.get('size')) || 20))

  const [data, setData] = useState<HistoryListResponse>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<Key[]>([])
  const [busy, setBusy] = useState(false)
  const [refreshNonce, setRefreshNonce] = useState(0)
  const [sendToScanSource, setSendToScanSource] = useState<SendToScanSource | null>(null)
  const refreshingRef = useRef(false)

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
    setKeyword((current) => (current === urlKeyword ? current : urlKeyword))
  }, [urlKeyword])

  useEffect(() => {
    if (debounced.trim() === urlKeyword) return
    updateQuery({ keyword: debounced.trim() || null, page: null })
  }, [debounced, urlKeyword, updateQuery])

  useEffect(() => {
    setSelected([])
  }, [page, pageSize, status, kind, debounced])

  const reload = useCallback(() => {
    setRefreshNonce((n) => n + 1)
  }, [])

  useEffect(() => {
    if (!active) return
    const controller = new AbortController()
    let mounted = true
    setLoading(true)

    void icw
      .listHistory(page, pageSize, urlKeyword, status, kind, controller.signal)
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
  }, [icw, active, page, pageSize, urlKeyword, status, kind, refreshNonce])

  useEffect(() => {
    if (!active) return
    const hasRunning = (data?.items ?? []).some((item) =>
      ['running', 'queued'].includes(item.status),
    )
    if (!hasRunning) return
    const timer = window.setInterval(() => {
      if (document.hidden || refreshingRef.current) return
      refreshingRef.current = true
      void icw
        .listHistory(page, pageSize, urlKeyword, status, kind)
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
  }, [icw, active, data, page, pageSize, urlKeyword, status, kind])

  const items = data?.items ?? []
  const selectedItems = items.filter((item) => selected.includes(`${item.kind}:${item.id}`))
  const selectedDeletable = selectedItems.filter(
    (item) => !['running', 'queued'].includes(item.status),
  )

  const exportItems = async (targets: HistoryItem[]) => {
    if (!targets.length) return
    setBusy(true)
    try {
      for (const item of targets) {
        const plan = exportPlan(item.status)
        const options = { partial: plan.partial, status: item.status, mode: plan.mode }
        if (item.kind === 'collection') {
          exportQuery(await icw.getQuery(item.id), options)
        } else {
          const [run, result] = await Promise.all([
            icw.getSubdomainRun(item.id),
            icw.getAllSubdomainResults(item.id, { allowPartial: plan.partial }),
          ])
          exportSubdomains(run, result.items, options)
        }
      }
      if (targets.length === 1) {
        message.success(exportPlan(targets[0].status).success)
      } else if (targets.every((item) => exportPlan(item.status).mode === 'complete')) {
        message.success(`完整 Excel 已导出（${targets.length} 个任务）`)
      } else {
        message.success(`已导出 ${targets.length} 个任务的结果；未完整任务标注 -partial`)
      }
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
      await icw.deleteHistory(targets.map(({ kind: k, id }) => ({ kind: k, id })))
      targets.forEach((item) => onDeletedTask?.(item.kind, item.id))
      setSelected([])
      if (targets.length === items.length && page > 1) {
        updateQuery({ page: page - 1 <= 1 ? null : page - 1 })
      } else {
        reload()
      }
      message.success(targets.length === 1 ? '任务及结果已删除' : `已删除 ${targets.length} 个任务`)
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
      if (domains.length > 0 && domains.length <= 200) {
        onNewTask({ kind: 'subdomain', domains })
      } else {
        onNewTask({ kind: 'subdomain', sourceRunIds: [item.id] })
      }
    } catch (err) {
      message.error(icwErrorText(err))
    } finally {
      setBusy(false)
    }
  }

  const columns = [
    {
      title: '任务名称',
      key: 'title',
      width: 240,
      render: (_: unknown, row: HistoryItem) => (
        <div className="name-cell">
          <button
            type="button"
            className="text-link strong"
            onClick={() => onOpenDetail(row.kind, row.id)}
          >
            {row.title}
          </button>
          <span className="cell-secondary mono">{row.id.slice(0, 8)}</span>
        </div>
      ),
    },
    {
      title: '类型',
      dataIndex: 'kind',
      width: 120,
      render: (k: IntelKind) => (
        <Tag>{k === 'collection' ? '企业 → ICP' : '子域名收集'}</Tag>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (s: string) => <Status value={s} />,
    },
    {
      title: '发现与阶段',
      key: 'progress',
      width: 170,
      render: (_: unknown, row: HistoryItem) => {
        if (row.kind === 'subdomain') {
          return (
            <div className="name-cell">
              <span>发现 {number(row.summary.discovered ?? row.summary.progress)} 个</span>
              <span className="cell-secondary">
                {PHASE_LABELS[row.summary.phase ?? ''] ?? '子域名收集'}
              </span>
            </div>
          )
        }
        const progress = row.summary.progress ?? 0
        const note = !isTerminalIcwStatus(row.status)
          ? PHASE_LABELS[row.summary.phase ?? ''] ?? '阶段进行中'
          : row.status === 'partial'
            ? '部分完成'
            : row.status === 'succeeded'
              ? '已完成'
              : '未完整'
        return (
          <div className="name-cell">
            <span>发现 {number(progress)} 家</span>
            <span className="cell-secondary">{note}</span>
          </div>
        )
      },
    },
    {
      title: '耗时',
      key: 'duration',
      width: 105,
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
      width: 265,
      align: 'right' as const,
      render: (_: unknown, row: HistoryItem) => {
        const running = ['running', 'queued'].includes(row.status)
        const canSendToScan = row.status === 'succeeded' || row.status === 'partial'
        const plan = exportPlan(row.status)
        return (
          <Space size={0}>
            <Button type="link" size="small" onClick={() => onOpenDetail(row.kind, row.id)}>
              详情
            </Button>
            {canSendToScan && (
              <Tooltip title="提取有效目标送扫至资产测绘">
                <Button
                  type="link"
                  size="small"
                  icon={<SendOutlined />}
                  disabled={busy}
                  onClick={() =>
                    setSendToScanSource({
                      kind: row.kind,
                      runId: row.id,
                      title: row.title,
                    })
                  }
                >
                  送扫
                </Button>
              </Tooltip>
            )}
            {row.kind === 'collection' && isTerminalIcwStatus(row.status) && (
              <Tooltip title="提取备案域名发起子域名收集">
                <Button
                  type="link"
                  size="small"
                  icon={<BranchesOutlined />}
                  disabled={busy}
                  onClick={() => void extendSubdomains(row)}
                >
                  子域名延伸
                </Button>
              </Tooltip>
            )}
            <Tooltip title={plan.label}>
              <Button
                type="text"
                size="small"
                icon={<DownloadOutlined />}
                aria-label={`${plan.label} ${row.title}`}
                disabled={busy}
                onClick={() => void exportItems([row])}
              />
            </Tooltip>
            <Popconfirm
              title="删除这个任务？"
              description="任务及其全部结果将被删除，此操作不可撤销。"
              onConfirm={() => void removeItems([row])}
              disabled={running}
            >
              <Tooltip title={running ? '运行中的任务不可删除' : '删除任务'}>
                <Button
                  type="text"
                  size="small"
                  danger
                  icon={<DeleteOutlined />}
                  aria-label={`删除 ${row.title}`}
                  disabled={busy || running}
                />
              </Tooltip>
            </Popconfirm>
          </Space>
        )
      },
    },
  ]

  return (
    <>
      <div className="page-bar">
        <h1>情报任务</h1>
        <span className="count-badge">{number(data?.total ?? 0)}</span>
        <span className="bar-spacer" />
        <Refresh onClick={reload} loading={loading} />
        <Button
          type="primary"
          icon={<PlusOutlined aria-hidden />}
          onClick={() => onNewTask({ kind: 'collection' })}
        >
          新建情报任务
        </Button>
      </div>

      <LoadError error={error} retry={reload} />

      <section className="table-panel">
        <div className="filter-bar intel-tasks-filters">
          <Segmented
            value={kind}
            onChange={(value) => updateQuery({ kind: String(value) || null, page: null })}
            options={[
              { label: '全部类型', value: '' },
              { label: '企业 → ICP', value: 'collection' },
              { label: '子域名收集', value: 'subdomain' },
            ]}
          />
          <Select
            aria-label="筛选任务状态"
            className="facet-select"
            value={status}
            options={STATUS_OPTIONS}
            onChange={(value) => updateQuery({ status: value || null, page: null })}
          />
          <Input
            prefix={<SearchOutlined />}
            aria-label="搜索情报任务"
            placeholder="搜索企业名称、域名或任务 ID"
            allowClear
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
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
              description="运行中的任务将被自动跳过；删除后不可恢复。"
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
          rowKey={(row) => `${row.kind}:${row.id}`}
          columns={columns}
          dataSource={items}
          loading={loading && !data}
          pagination={false}
          scroll={{ x: 1040 }}
          rowSelection={{
            selectedRowKeys: selected,
            onChange: setSelected,
            preserveSelectedRowKeys: true,
          }}
          locale={{ emptyText: <NoData text="没有符合条件的情报任务" /> }}
        />

        <div className="table-pagination">
          <span role="status">{number(data?.total ?? 0)} 个任务</span>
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

      <SendToScanDrawer
        open={!!sendToScanSource}
        icw={icw}
        source={sendToScanSource}
        onClose={() => setSendToScanSource(null)}
      />
    </>
  )
}
