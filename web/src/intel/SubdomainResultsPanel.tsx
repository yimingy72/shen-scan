import { lazy, Suspense, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState, type Key } from 'react'
import {
  Button,
  Descriptions,
  Input,
  Pagination,
  Popover,
  Segmented,
  Select,
  Table,
  Tag,
  Tooltip,
} from 'antd'
import type { TableProps } from 'antd'
import { ExportOutlined, SearchOutlined, SendOutlined } from '@ant-design/icons'
import { CopyValue, LoadError, NoData, Refresh, SmallTags, Status, number, usePageVisible, useVisibilityTrigger } from '../ui'
import { useDebouncedValue } from '../useLoad'
import { prefetchSendToScanModal } from '../prefetch'
import { IcwApiClient, IcwApiError, icwErrorText } from './icwApi'
import { isTerminalIcwStatus, safeHttpUrl } from './icwFormatters'
import type { SendToScanSource } from './SendToScanModal'

const SendToScanModal = lazy(() => import('./SendToScanModal').then(m => ({ default: m.SendToScanModal })))
import type {
  SourceCatalog,
  SourceExecution,
  SourceExecutionsSummary,
  SubdomainResultItem,
  SubdomainResultsResponse,
  SubdomainResultView,
  SubdomainRun,
} from './icwTypes'

const SKIP_REASONS: Record<string, string> = {
  not_configured: '未配置密钥',
  missing_key: '缺少 API Key',
  missing_credentials: '缺少凭证',
  proxy_unavailable: '无可用代理',
  disabled: '已停用',
  retired: '已退役',
  quota_exhausted: '额度不足',
}

const SOURCE_STATUS_LABELS: Record<string, [string, string]> = {
  complete: ['已完成', 'completed'],
  succeeded: ['已完成', 'completed'],
  partial: ['部分完成', 'partial'],
  failed: ['未完整', 'partial'],
  skipped: ['已跳过', 'stopped'],
  running: ['执行中', 'running'],
  pending: ['排队中', 'queued'],
  queued: ['排队中', 'queued'],
  cancelled: ['已取消', 'stopped'],
}

const SOURCE_STATUS_FILTER_OPTIONS = [
  { label: '全部状态', value: '' },
  { label: '已完成', value: 'complete' },
  { label: '执行中', value: 'running' },
  { label: '部分完成', value: 'partial' },
  { label: '失败', value: 'failed' },
  { label: '已跳过', value: 'skipped' },
  { label: '排队中', value: 'pending' },
  { label: '已取消', value: 'cancelled' },
]

const SOURCES_POLL_INTERVAL_MS = 3000

function IpList({ ips }: { ips: string[] }) {
  if (!ips.length) return <span className="muted">—</span>
  return (
    <div className="intel-ip-cell">
      <CopyValue value={ips[0]} />
      {ips.length > 1 && (
        <Popover
          content={
            <div className="intel-popover-list">
              {ips.map((ip) => (
                <CopyValue key={ip} value={ip} />
              ))}
            </div>
          }
        >
          <Tag>+{ips.length - 1}</Tag>
        </Popover>
      )}
    </div>
  )
}

function SourcesExecutionPanel({
  icw,
  run,
  active,
}: {
  icw: IcwApiClient
  run: SubdomainRun
  active: boolean
}) {
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(50)
  const [statusFilter, setStatusFilter] = useState('')
  const [sourceFilter, setSourceFilter] = useState('')
  const [keyword, setKeyword] = useState('')
  const q = useDebouncedValue(keyword, 250)

  const [executions, setExecutions] = useState<SourceExecution[]>([])
  const [total, setTotal] = useState(0)
  const [summary, setSummary] = useState<SourceExecutionsSummary>()
  const [catalog, setCatalog] = useState<SourceCatalog>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [refreshNonce, setRefreshNonce] = useState(0)
  const pollBusyRef = useRef(false)

  const ended = isTerminalIcwStatus(run.status)
  const pageVisible = usePageVisible()

  useVisibilityTrigger(active && !ended, () => {
    setRefreshNonce((n) => n + 1)
  })

  useEffect(() => {
    if (!active || catalog) return
    const controller = new AbortController()
    void icw
      .getSourceCatalog(controller.signal)
      .then((cat) => {
        if (!controller.signal.aborted) setCatalog(cat)
      })
      .catch(() => undefined)
    return () => controller.abort()
  }, [icw, active, catalog])

  useEffect(() => {
    if (!active) return
    const controller = new AbortController()
    let mounted = true
    setLoading(true)

    void icw
      .getSourceExecutions(
        run.id,
        {
          limit: pageSize,
          offset: (page - 1) * pageSize,
          status: statusFilter || undefined,
          source_id: sourceFilter || undefined,
          q: q || undefined,
        },
        controller.signal,
      )
      .then((res) => {
        if (!mounted || controller.signal.aborted) return
        setExecutions(res.items)
        setTotal(res.total ?? res.items.length)
        setSummary(res.summary)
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
  }, [
    icw,
    run.id,
    run.status,
    active,
    page,
    pageSize,
    statusFilter,
    sourceFilter,
    q,
    refreshNonce,
  ])

  useEffect(() => {
    if (!active || ended || !pageVisible) return
    let mounted = true
    let pollController: AbortController | undefined
    const timer = window.setInterval(() => {
      if (pollBusyRef.current) return
      pollBusyRef.current = true
      pollController?.abort()
      const controller = new AbortController()
      pollController = controller
      void icw
        .getSourceExecutions(
          run.id,
          {
            limit: pageSize,
            offset: (page - 1) * pageSize,
            status: statusFilter || undefined,
            source_id: sourceFilter || undefined,
            q: q || undefined,
          },
          controller.signal,
        )
        .then((res) => {
          if (!mounted || controller.signal.aborted) return
          setExecutions(res.items)
          setTotal(res.total ?? res.items.length)
          setSummary(res.summary)
          setError('')
        })
        .catch(() => undefined)
        .finally(() => {
          pollBusyRef.current = false
        })
    }, SOURCES_POLL_INTERVAL_MS)

    return () => {
      mounted = false
      clearInterval(timer)
      pollController?.abort()
      pollBusyRef.current = false
    }
  }, [icw, run.id, active, ended, pageVisible, page, pageSize, statusFilter, sourceFilter, q])

  const sourceName = useCallback(
    (id: string) => catalog?.items.find((item) => item.id === id)?.name ?? id,
    [catalog],
  )

  const sourceOptions = useMemo(
    () => [
      ...new Set([
        ...(run.selected_sources ?? []),
        ...(run.skipped_sources ?? []).map((item) => item.source_id),
        ...(catalog?.items ?? []).map((item) => item.id),
        ...executions.map((item) => item.source_id),
      ]),
    ],
    [run.selected_sources, run.skipped_sources, catalog, executions],
  )

  const skipped = useMemo(
    () =>
      (run.skipped_sources ?? []).map((item) => ({
        sourceId: item.source_id,
        name: sourceName(item.source_id),
        reason: SKIP_REASONS[item.reason] ?? (item.reason || '未说明原因'),
      })),
    [run.skipped_sources, sourceName],
  )

  const columns: TableProps<SourceExecution>['columns'] = useMemo(() => [
    {
      title: '根域名 / 数据源',
      width: 240,
      render: (_, row) => (
        <div className="name-cell">
          <CopyValue value={row.root_domain} />
          <span className="cell-secondary">
            {sourceName(row.source_id)} ({row.source_id})
          </span>
        </div>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 115,
      render: (value: string) => {
        const [label, statusKey] = SOURCE_STATUS_LABELS[value] ?? [value, 'stopped']
        return <Status value={statusKey} label={label} />
      },
    },
    {
      title: '命中数',
      dataIndex: 'candidate_count',
      width: 90,
      align: 'right',
      render: number,
    },
    {
      title: '页 / 请求',
      width: 105,
      align: 'right',
      render: (_, row) => (
        <span className="mono">
          {number(row.pages)} / {number(row.requests)}
        </span>
      ),
    },
    {
      title: '耗时',
      dataIndex: 'elapsed_ms',
      width: 105,
      align: 'right',
      render: (ms: number) => <span className="mono">{number(ms)} ms</span>,
    },
    {
      title: '跳过 / 错误或覆盖说明',
      render: (_, row) => {
        const errMsg = typeof row.error === 'string' ? row.error : row.error?.message
        return (
          <span className={errMsg ? 'error-text' : 'muted'}>
            {errMsg || row.coverage_note || (row.cache_hit ? '命中缓存' : '—')}
          </span>
        )
      },
    },
  ], [sourceName])

  return (
    <section className="table-panel">
      <div className="facet-toolbar">
        <Select
          aria-label="按来源状态筛选"
          className="facet-select"
          value={statusFilter}
          options={SOURCE_STATUS_FILTER_OPTIONS}
          onChange={(value) => {
            setStatusFilter(value)
            setPage(1)
          }}
        />
        <Select
          aria-label="按数据源筛选"
          className="facet-select"
          showSearch
          optionFilterProp="label"
          value={sourceFilter}
          options={[
            { label: '全部数据源', value: '' },
            ...sourceOptions.map((id) => ({
              label: `${sourceName(id)} (${id})`,
              value: id,
            })),
          ]}
          onChange={(value) => {
            setSourceFilter(value)
            setPage(1)
          }}
        />
        <Input
          allowClear
          prefix={<SearchOutlined />}
          placeholder="搜索根域名或数据源 ID"
          aria-label="搜索来源执行明细"
          value={keyword}
          onChange={(e) => {
            setKeyword(e.target.value)
            setPage(1)
          }}
          className="result-search"
        />
        <span className="bar-spacer" />
        <Refresh onClick={() => setRefreshNonce((n) => n + 1)} loading={loading} />
      </div>

      {summary && (
        <div className="filter-summary" role="status">
          <span>
            共 <b className="wb-num">{number(summary.total_rows)}</b> 条 · 已完成{' '}
            <b className="wb-num">{number(summary.succeeded)}</b> · 执行中{' '}
            <b className="wb-num">{number(summary.running)}</b> · 失败{' '}
            <b className="wb-num">{number(summary.failed)}</b> · 已跳过{' '}
            <b className="wb-num">{number(summary.skipped)}</b> · 排队中{' '}
            <b className="wb-num">{number(summary.queued)}</b>
            {(summary.partial ?? 0) > 0 && (
              <>
                {' '}
                · 部分完成 <b className="wb-num">{number(summary.partial)}</b>
              </>
            )}
          </span>
        </div>
      )}

      {skipped.length > 0 && (
        <div className="filter-summary">
          <span>未参与来源 ({skipped.length})：</span>
          {skipped.map((item) => (
            <Tag key={item.sourceId}>
              {item.name}：{item.reason}
            </Tag>
          ))}
        </div>
      )}
      <LoadError error={error} retry={() => setRefreshNonce((n) => n + 1)} />
      <Table<SourceExecution>
        size="small"
        rowKey={(row) => `${row.root_domain}:${row.source_id}`}
        columns={columns}
        dataSource={executions}
        loading={loading && !executions.length}
        scroll={{ x: 860 }}
        pagination={false}
        locale={{ emptyText: <NoData text="暂无来源执行记录" /> }}
      />
      <div className="table-pagination">
        <span role="status">{number(total)} 条来源记录</span>
        <Pagination
          current={page}
          pageSize={pageSize}
          total={total}
          showSizeChanger
          pageSizeOptions={[50, 100, 200]}
          onChange={(nextPage, nextSize) => {
            setPage(nextSize === pageSize ? nextPage : 1)
            setPageSize(nextSize)
          }}
          size="small"
        />
      </div>
    </section>
  )
}

export function SubdomainResultsPanel({
  icw,
  run,
  streamed,
  active,
  onSendToScan,
}: {
  icw: IcwApiClient
  run: SubdomainRun
  streamed?: SubdomainResultsResponse
  active: boolean
  onSendToScan?: (source: SendToScanSource) => void
}) {
  const [tab, setTab] = useState<'results' | 'sources'>('results')
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(20)
  const [keyword, setKeyword] = useState('')
  const [source, setSource] = useState('')
  const [httpAlive, setHttpAlive] = useState('all')
  const [view, setView] = useState<SubdomainResultView>('all')
  const term = useDeferredValue(useDebouncedValue(keyword, 200))
  const ended = isTerminalIcwStatus(run.status)

  const [pagedData, setPagedData] = useState<SubdomainResultsResponse>()
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [nonce, setNonce] = useState(0)
  const [selectedKeys, setSelectedKeys] = useState<Key[]>([])
  const selectedItemsMapRef = useRef<Map<number, SubdomainResultItem>>(new Map())
  const [localSendSource, setLocalSendSource] = useState<SendToScanSource | null>(null)

  useEffect(() => {
    setSelectedKeys([])
    selectedItemsMapRef.current.clear()
  }, [run.id])

  useEffect(() => {
    if (!ended || !active || tab !== 'results') return
    const controller = new AbortController()
    let mounted = true
    setLoading(true)

    void icw
      .getSubdomainResults(
        run.id,
        size,
        undefined,
        (page - 1) * size,
        term,
        view,
        source,
        httpAlive,
        controller.signal,
      )
      .then((res) => {
        if (!mounted || controller.signal.aborted) return
        setPagedData(res)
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
  }, [icw, run.id, ended, active, tab, page, size, term, view, source, httpAlive, nonce])

  const liveFiltered = useMemo(
    () =>
      (streamed?.items ?? []).filter(
        (row) =>
          (!term ||
            `${row.hostname} ${row.title} ${row.ips.join(' ')}`
              .toLowerCase()
              .includes(term.toLowerCase())) &&
          (!source || row.sources.includes(source)) &&
          (httpAlive === 'all' ||
            (httpAlive === 'alive'
              ? row.http_status != null && row.http_status > 0
              : !row.http_status)) &&
          (view === 'all' || (view === 'web' ? !!row.http_status : row.wildcard)),
      ),
    [streamed?.items, term, source, httpAlive, view],
  )

  const rows = ended
    ? loading
      ? []
      : pagedData?.items ?? []
    : liveFiltered.slice((page - 1) * size, page * size)

  const total = ended
    ? loading
      ? 0
      : pagedData?.total ?? 0
    : liveFiltered.length

  const sources = useMemo(
    () => [
      ...new Set([
        ...(run.selected_sources ?? []),
        ...(streamed?.items ?? []).flatMap((row) => row.sources),
      ]),
    ],
    [run.selected_sources, streamed?.items],
  )

  const runTitle = run.title || run.domains.slice(0, 3).join('、') || '子域名收集任务'
  const hasAnyResults =
    selectedKeys.length > 0 || run.discovered > 0 || (streamed?.items.length ?? 0) > 0

  const triggerSendToScan = (useSelected: boolean) => {
    const selectedItems = useSelected
      ? selectedKeys
          .map((key) => selectedItemsMapRef.current.get(Number(key)))
          .filter((item): item is SubdomainResultItem => Boolean(item))
      : undefined
    const nextSource: SendToScanSource = {
      kind: 'subdomain',
      runId: run.id,
      title: runTitle,
      ...(selectedItems?.length
        ? {
            items: selectedItems,
            selectionLabel: `已选 ${selectedItems.length} 条子域名`,
          }
        : {}),
    }
    if (onSendToScan) onSendToScan(nextSource)
    else setLocalSendSource(nextSource)
  }

  const columns: TableProps<SubdomainResultItem>['columns'] = useMemo(() => [
    {
      title: '子域名',
      dataIndex: 'hostname',
      width: 245,
      render: (value: string, row) => {
        const href = safeHttpUrl(row.http_url)
        return (
          <div className="intel-host-cell">
            <CopyValue value={value} />
            {href && (
              <a
                href={href}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={`访问 ${value}`}
                className="text-link"
              >
                <ExportOutlined />
              </a>
            )}
          </div>
        )
      },
    },
    {
      title: '解析 IP',
      width: 165,
      render: (_, row) => <IpList ips={row.ips} />,
    },
    {
      title: 'DNS / CDN / 泛解析',
      width: 190,
      render: (_, row) => (
        <div className="name-cell">
          <span className="tag-list">
            {row.cdn?.is_cdn ? (
              <Tag color="blue">CDN · {row.cdn.provider ?? '已识别'}</Tag>
            ) : (
              <Tag>{row.canonical_name ? 'CNAME' : 'A / AAAA'}</Tag>
            )}
            {row.wildcard && (
              <Tooltip title={row.wildcard_reason || '命中泛解析特征'}>
                <Tag color="warning">泛解析</Tag>
              </Tooltip>
            )}
          </span>
          {row.canonical_name && (
            <Tooltip title={row.canonical_name}>
              <span className="cell-secondary mono ellipsis">{row.canonical_name}</span>
            </Tooltip>
          )}
        </div>
      ),
    },
    {
      title: 'HTTP 状态 / 站点标题',
      width: 255,
      render: (_, row) => {
        const tone = !row.http_status
          ? ''
          : row.http_status < 400
            ? 'green'
            : row.http_status < 500
              ? 'amber'
              : 'red'
        return (
          <div className="intel-http-cell">
            <span className={`http-code ${tone}`}>
              {row.http_status ?? (run.options.http_probe ? '无响应' : '未探测')}
            </span>
            <Tooltip title={row.title}>
              <span className="muted ellipsis">{row.title || '—'}</span>
            </Tooltip>
          </div>
        )
      },
    },
    {
      title: '发现来源',
      width: 175,
      render: (_, row) => <SmallTags items={row.sources} max={2} />,
    },
  ], [run.options.http_probe])

  return (
    <div>
      <nav className="workspace-tabs" aria-label="子域名结果视图">
        <button
          type="button"
          aria-current={tab === 'results' ? 'page' : undefined}
          onClick={() => setTab('results')}
        >
          子域名结果 · {number(run.discovered)}
        </button>
        <button
          type="button"
          aria-current={tab === 'sources' ? 'page' : undefined}
          onClick={() => setTab('sources')}
        >
          来源执行明细
        </button>
      </nav>

      {tab === 'sources' ? (
        <div key="sources" className="wb-tab-fade">
          <SourcesExecutionPanel key={run.id} icw={icw} run={run} active={active} />
        </div>
      ) : (
        <section key="results" className="table-panel wb-tab-fade">
          <div className="facet-toolbar">
            <Segmented
              value={view}
              options={[
                { label: '全部', value: 'all' },
                { label: '有响应', value: 'web' },
                { label: '泛解析', value: 'wildcard' },
              ]}
              onChange={(value) => {
                setView(value as SubdomainResultView)
                setPage(1)
              }}
            />
            <Select
              aria-label="按来源筛选"
              className="facet-select"
              value={source}
              options={[
                { label: '全部来源', value: '' },
                ...sources.map((s) => ({ label: s, value: s })),
              ]}
              onChange={(value) => {
                setSource(value)
                setPage(1)
              }}
            />
            <Select
              aria-label="HTTP 响应筛选"
              className="facet-select"
              value={httpAlive}
              options={[
                { label: 'HTTP 全部', value: 'all' },
                { label: '有 HTTP 响应', value: 'alive' },
                { label: '无 HTTP 响应', value: 'dead' },
              ]}
              onChange={(value) => {
                setHttpAlive(value)
                setPage(1)
              }}
            />
            <Input
              allowClear
              prefix={<SearchOutlined />}
              placeholder="搜索主机、IP、标题"
              aria-label="搜索子域名结果"
              value={keyword}
              onChange={(e) => {
                setKeyword(e.target.value)
                setPage(1)
              }}
              className="result-search"
            />
            <Button
              type="primary"
              ghost={selectedKeys.length === 0}
              icon={<SendOutlined />}
              disabled={!hasAnyResults}
              onClick={() => triggerSendToScan(selectedKeys.length > 0)}
            >
              {selectedKeys.length > 0
                ? `一键送扫（已选 ${selectedKeys.length}）`
                : '送扫全部非泛解析'}
            </Button>
          </div>

          {selectedKeys.length > 0 && (
            <div className="library-selection">
              <span>已跨页选择 {number(selectedKeys.length)} 条子域名结果</span>
              <Button
                size="small"
                type="primary"
                ghost
                icon={<SendOutlined />}
                onClick={() => triggerSendToScan(true)}
              >
                一键送扫（已选 {selectedKeys.length}）
              </Button>
              <Button
                type="link"
                size="small"
                onClick={() => {
                  setSelectedKeys([])
                  selectedItemsMapRef.current.clear()
                }}
              >
                清空选择
              </Button>
            </div>
          )}

          <div className="filter-summary" role="status">
            <span>
              {ended
                ? loading
                  ? '正在按筛选条件加载分页数据…'
                  : `服务端精确分页 · 全任务共 ${number(pagedData?.counts.all ?? run.discovered)} 条结果`
                : `实时流增量 · 已接收 ${number(streamed?.items.length ?? 0)} 条 / 累计发现 ${number(run.discovered)} 条`}
            </span>
          </div>

          <LoadError error={error} retry={() => setNonce((n) => n + 1)} />

          <Table<SubdomainResultItem>
            size="small"
            rowKey="id"
            columns={columns}
            dataSource={rows}
            loading={ended && loading}
            pagination={false}
            scroll={{ x: 1020 }}
            rowSelection={{
              selectedRowKeys: selectedKeys,
              preserveSelectedRowKeys: true,
              onChange: (nextKeys, nextRows) => {
                const keySet = new Set(nextKeys.map((k) => Number(k)))
                for (const row of nextRows) {
                  selectedItemsMapRef.current.set(row.id, row)
                }
                for (const key of selectedItemsMapRef.current.keys()) {
                  if (!keySet.has(key)) selectedItemsMapRef.current.delete(key)
                }
                setSelectedKeys(nextKeys)
              },
            }}
            expandable={{
              expandedRowRender: (row) => (
                <Descriptions
                  size="small"
                  column={2}
                  items={[
                    { key: 'root', label: '根域名', children: <CopyValue value={row.root_domain} /> },
                    { key: 'dns', label: 'DNS 状态', children: row.dns_status },
                    {
                      key: 'cname',
                      label: 'CNAME',
                      children: row.canonical_name ? <CopyValue value={row.canonical_name} /> : '—',
                    },
                    {
                      key: 'ips',
                      label: '全部 IP',
                      children: row.ips.length ? row.ips.join('、') : '—',
                    },
                    { key: 'sources', label: '来源明细', children: row.sources.join(' · ') || '—' },
                    {
                      key: 'url',
                      label: 'HTTP URL',
                      children: row.http_url ? <CopyValue value={row.http_url} /> : '—',
                    },
                  ]}
                />
              ),
            }}
            locale={{ emptyText: <NoData text="暂无符合条件的子域名结果" /> }}
          />

          <div className="table-pagination">
            <span role="status">{number(total)} 条结果</span>
            <Pagination
              current={page}
              pageSize={size}
              total={total}
              showSizeChanger
              pageSizeOptions={[10, 20, 50, 100]}
              onChange={(nextPage, nextSize) => {
                setPage(nextSize === size ? nextPage : 1)
                setSize(nextSize)
              }}
              size="small"
            />
          </div>
        </section>
      )}
      {!onSendToScan && localSendSource && (
        <Suspense fallback={null}>
          <SendToScanModal
            open={!!localSendSource}
            icw={icw}
            source={localSendSource}
            onClose={() => setLocalSendSource(null)}
          />
        </Suspense>
      )}
    </div>
  )
}
