import { lazy, Suspense, useDeferredValue, useEffect, useMemo, useRef, useState, type Key } from 'react'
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
import type { TableProps } from 'antd'
import { ArrowRightOutlined, ReloadOutlined, SearchOutlined, SendOutlined } from '@ant-design/icons'
import { CopyValue, LoadError, NoData, Status, number } from '../ui'
import { useDebouncedValue } from '../useLoad'
import { prefetchSendToScanModal } from '../prefetch'
import { IcwApiClient, IcwApiError, icwErrorText } from './icwApi'
import type { SendToScanSource } from './SendToScanModal'
import { EquityTreeView } from './EquityTreeView'

const SendToScanModal = lazy(() => import('./SendToScanModal').then(m => ({ default: m.SendToScanModal })))
import {
  filterAndSortInvestments,
  formatHoldingPercent,
  icpRowKey,
  isHoldingUnknown,
  isTerminalIcwStatus,
  sourceTags,
  type SortState,
} from './icwFormatters'
import type {
  CollectionRun,
  IcpCompaniesResponse,
  IcpCompanyRow,
  IcpRow,
  IntelTaskSeed,
  InvestmentRow,
  QueryResponse,
} from './icwTypes'

type SubjectFilter = 'all' | 'pending' | 'empty'

const classifyReason = (reason: string) => {
  if (/预算|超时|timeout|deadline|time budget/i.test(reason)) {
    return { label: '预算超时', tone: 'amber' }
  }
  if (/创宇盾|盾|challenge|拦截|滑块/i.test(reason)) {
    return { label: '创宇盾拦截', tone: 'red' }
  }
  if (/代理|proxy|egress|出口|429|409|冷却|cooldown/i.test(reason)) {
    return { label: '代理异常', tone: 'amber' }
  }
  if (/上游|总数|总\u00a0?数|不一致|5\d\d|接口|服务端|upstream|total/i.test(reason)) {
    return { label: '上游异常', tone: 'red' }
  }
  return { label: '其他', tone: 'muted' }
}

function IcpSubjectsPanel({
  icw,
  run,
  onRetryRun,
}: {
  icw: IcwApiClient
  run: CollectionRun
  onRetryRun: (nextRun: CollectionRun) => void
}) {
  const { message } = AntApp.useApp()
  const [filter, setFilter] = useState<SubjectFilter>('all')
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(20)
  const [selected, setSelected] = useState<Key[]>([])
  const [busy, setBusy] = useState(false)
  const [data, setData] = useState<IcpCompaniesResponse>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [nonce, setNonce] = useState(0)

  const debouncedProgress = useDebouncedValue(run.progress, 1200)
  const running = !isTerminalIcwStatus(run.status)

  useEffect(() => {
    const controller = new AbortController()
    let mounted = true
    setLoading(true)
    void icw
      .getIcpCompanies(run.id, filter, page, size, controller.signal)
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
  }, [icw, run.id, run.status, debouncedProgress, filter, page, size, nonce])

  const total = data?.total ?? 0
  useEffect(() => {
    if (total > 0 && (page - 1) * size >= total) setPage(1)
  }, [page, size, total])

  const counts = data?.counts
  const defaultRetryableCount =
    (counts?.pending_count ?? 0) + (counts?.zero_state_count ?? counts?.empty_count ?? 0)
  const targetCount = selected.length || defaultRetryableCount

  const triggerRetry = async (companyNames?: string[]) => {
    setBusy(true)
    try {
      const next = await icw.retryIcpCompanies(run.id, companyNames)
      message.success('ICP 补查任务已创建')
      onRetryRun(next)
    } catch (err) {
      message.error(icwErrorText(err))
    } finally {
      setBusy(false)
    }
  }

  const columns: TableProps<IcpCompanyRow>['columns'] = [
    {
      title: '公司主体',
      dataIndex: 'company_name',
      width: 260,
      render: (value: string) => <CopyValue value={value} />,
    },
    {
      title: '核验状态',
      width: 145,
      render: (_, row) => {
        const label =
          row.status === 'complete'
            ? row.record_count
              ? '有备案'
              : '明确无备案'
            : row.status === 'incomplete'
              ? '不完整 · 待补查'
              : row.status === 'unknown'
                ? '待补查'
                : row.status === 'running'
                  ? running
                    ? '查询中'
                    : '已中断 · 待补查'
                  : running
                    ? '排队中'
                    : '未查 · 待补查'
        const statusKey =
          row.status === 'complete'
            ? row.record_count
              ? 'completed'
              : 'stopped'
            : row.status === 'incomplete'
              ? 'partial'
              : row.status === 'running'
                ? running
                  ? 'running'
                  : 'unknown'
                : 'unknown'
        return <Status value={statusKey} label={label} />
      },
    },
    {
      title: '已获取 / 官网总数',
      width: 150,
      align: 'right',
      render: (_, row) => (
        <span className="mono">
          {number(row.record_count)} / {row.reported_total == null ? '未知' : number(row.reported_total)}
        </span>
      ),
    },
    {
      title: '核验说明',
      dataIndex: 'reason',
      render: (value: string, row) => {
        if (row.status === 'incomplete' && value) {
          const reason = classifyReason(value)
          return (
            <Tooltip title={value}>
              <Tag color={reason.tone === 'red' ? 'error' : reason.tone === 'amber' ? 'warning' : 'default'}>
                {reason.label}
              </Tag>
            </Tooltip>
          )
        }
        const fallback =
          row.status === 'incomplete'
            ? '查询未完整（原因未记录）'
            : row.status === 'complete'
              ? row.from_cache
                ? '命中完整缓存，已核对官网总数'
                : '已核对官网总数'
              : row.status === 'unknown'
                ? '尚未完成核验，可补查'
                : running
                  ? '等待查询'
                  : '未执行完成'
        return (
          <Tooltip title={value}>
            <span className="muted">{value || fallback}</span>
          </Tooltip>
        )
      },
    },
    {
      title: '操作',
      width: 90,
      align: 'right',
      render: (_, row) => (
        <Popconfirm
          title={`补查「${row.company_name}」？`}
          description="将新建一个 ICP 补查任务，原始结果完整保留。"
          onConfirm={() => void triggerRetry([row.company_name])}
          disabled={running || busy}
        >
          <Button type="link" size="small" disabled={running || busy}>
            补查
          </Button>
        </Popconfirm>
      ),
    },
  ]

  return (
    <section className="table-panel">
      <div className="filter-bar">
        <Segmented
          value={filter}
          onChange={(value) => {
            setFilter(value as SubjectFilter)
            setPage(1)
          }}
          options={[
            { label: `全部 ${number(counts?.all_count ?? 0)}`, value: 'all' },
            { label: `待补查 ${number(counts?.pending_count ?? 0)}`, value: 'pending' },
            { label: `无备案 ${number(counts?.empty_count ?? 0)}`, value: 'empty' },
          ]}
        />
        <Space>
          <Button
            icon={<ReloadOutlined />}
            aria-label="刷新主体状态"
            onClick={() => setNonce((n) => n + 1)}
          />
          <Popconfirm
            title={`一键补查 ${number(targetCount)} 家主体？`}
            description="将新建一个补查任务并保留当前已收集结果。"
            onConfirm={() => void triggerRetry(selected.length ? selected.map(String) : undefined)}
            disabled={running || busy || targetCount === 0}
          >
            <Button
              type="primary"
              disabled={running || busy || targetCount === 0}
              loading={busy}
            >
              {selected.length
                ? `一键补查 ICP（已选 ${selected.length} 家）`
                : `一键补查 ICP（${number(targetCount)} 家）`}
            </Button>
          </Popconfirm>
        </Space>
      </div>

      {selected.length > 0 && (
        <div className="library-selection">
          <span>已跨页选择 {selected.length} 家主体</span>
          <Button type="link" size="small" onClick={() => setSelected([])}>
            清空选择
          </Button>
        </div>
      )}

      <LoadError error={error} retry={() => setNonce((n) => n + 1)} />

      <Table<IcpCompanyRow>
        size="small"
        rowKey="company_name"
        columns={columns}
        dataSource={data?.items ?? []}
        loading={loading && !data}
        pagination={false}
        scroll={{ x: 860 }}
        rowSelection={{
          selectedRowKeys: selected,
          onChange: setSelected,
          preserveSelectedRowKeys: true,
          getCheckboxProps: () => ({ disabled: running }),
        }}
        locale={{ emptyText: <NoData text="当前筛选下暂无主体记录" /> }}
      />

      <div className="table-pagination">
        <span role="status">
          {number(total)} 家主体 · 已查有备案 {number(counts?.found_count ?? 0)} 家
        </span>
        <Pagination
          current={page}
          pageSize={size}
          total={total}
          showSizeChanger
          pageSizeOptions={[10, 20, 50, 100]}
          onChange={(nextPage, nextSize) => {
            setPage(size === nextSize ? nextPage : 1)
            setSize(nextSize)
          }}
          size="small"
        />
      </div>
    </section>
  )
}

export function CollectionResultsPanel({
  icw,
  query,
  onNewTask,
  onRetryRun,
  onSendToScan,
}: {
  icw: IcwApiClient
  query: QueryResponse
  onNewTask: (seed: IntelTaskSeed) => void
  onRetryRun: (nextRun: CollectionRun) => void
  onSendToScan?: (source: SendToScanSource) => void
}) {
  const [localSendSource, setLocalSendSource] = useState<SendToScanSource | null>(null)
  const [tab, setTab] = useState<'investment' | 'icp' | 'subjects'>('investment')
  const [tree, setTree] = useState(false)
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(20)
  const [selectedIcpKeys, setSelectedIcpKeys] = useState<Key[]>([])
  const [icpKeyword, setIcpKeyword] = useState('')
  const [investKeyword, setInvestKeyword] = useState('')
  const [holdingFilter, setHoldingFilter] = useState('all')
  const [depthFilter, setDepthFilter] = useState('all')
  const [icpSort, setIcpSort] = useState<SortState>(null)
  const [investSort, setInvestSort] = useState<SortState>(null)

  const icpTerm = useDeferredValue(useDebouncedValue(icpKeyword, 150).trim().toLowerCase())
  const investTerm = useDeferredValue(useDebouncedValue(investKeyword, 150).trim().toLowerCase())
  const deferredHoldingFilter = useDeferredValue(holdingFilter)
  const deferredDepthFilter = useDeferredValue(depthFilter)
  const initialSelectedRef = useRef(false)

  useEffect(() => {
    if (initialSelectedRef.current) return
    if (query.icp_records.length) {
      setTab('icp')
      initialSelectedRef.current = true
    } else if (query.investments.length) {
      setTab('investment')
      initialSelectedRef.current = true
    }
  }, [query.icp_records.length, query.investments.length])

  const selectedIcpRows = useMemo(
    () => query.icp_records.filter((row) => selectedIcpKeys.includes(icpRowKey(row))),
    [query.icp_records, selectedIcpKeys],
  )

  const selectedDomains = useMemo(
    () => [...new Set(selectedIcpRows.map((row) => row.domain).filter(Boolean))],
    [selectedIcpRows],
  )

  const filteredIcp = useMemo(() => {
    const rows = query.icp_records.filter((row) => {
      if (!icpTerm) return true
      return [row.domain, row.unit_name, row.main_licence, row.service_licence, row.nature_name]
        .join(' ')
        .toLowerCase()
        .includes(icpTerm)
    })
    if (!icpSort) return rows
    return [...rows].sort((a, b) => {
      const left = String(a[icpSort.key as keyof IcpRow] ?? '')
      const right = String(b[icpSort.key as keyof IcpRow] ?? '')
      const result = left.localeCompare(right, 'zh-CN')
      return icpSort.order === 'descend' ? -result : result
    })
  }, [query.icp_records, icpTerm, icpSort])

  const filteredIcpDomainsCount = useMemo(
    () => new Set(filteredIcp.map((row) => row.domain).filter(Boolean)).size,
    [filteredIcp],
  )

  const triggerSendToScan = (useSelected: boolean) => {
    const targetRows = useSelected ? selectedIcpRows : filteredIcp
    const domainCount = useSelected ? selectedDomains.length : filteredIcpDomainsCount
    const source: SendToScanSource = {
      kind: 'collection',
      runId: query.run.id,
      title: query.run.keyword || '企业采集任务',
      icpRecords: targetRows,
      selectionLabel: useSelected
        ? `已选 ${domainCount} 个 ICP 域名`
        : icpTerm
          ? `已筛选 ${domainCount} 个 ICP 域名`
          : undefined,
    }
    if (onSendToScan) onSendToScan(source)
    else setLocalSendSource(source)
  }

  const filteredInvestments = useMemo(
    () =>
      filterAndSortInvestments(query.investments, {
        term: investTerm,
        holdingFilter: deferredHoldingFilter,
        depthFilter: deferredDepthFilter,
        sort: investSort,
      }),
    [query.investments, investTerm, deferredHoldingFilter, deferredDepthFilter, investSort],
  )

  const unknownHoldingCount = useMemo(
    () =>
      query.unknown_holding_percent_count ??
      query.investments.filter((row) => isHoldingUnknown(row)).length,
    [query.unknown_holding_percent_count, query.investments],
  )

  const handleTreeSendToScan = (rows: IcpRow[], selectionLabel: string) => {
    const source: SendToScanSource = {
      kind: 'collection',
      runId: query.run.id,
      title: query.run.keyword || '企业采集任务',
      icpRecords: rows,
      selectionLabel,
    }
    if (onSendToScan) onSendToScan(source)
    else setLocalSendSource(source)
  }

  const investmentColumns: TableProps<InvestmentRow>['columns'] = useMemo(() => [
    {
      title: '投资方',
      dataIndex: 'parent_name',
      key: 'parent_name',
      width: 260,
      sorter: true,
      sortOrder: investSort?.key === 'parent_name' ? investSort.order : null,
      render: (value: string) => <CopyValue value={value} />,
    },
    {
      title: '被投企业',
      dataIndex: 'child_name',
      key: 'child_name',
      width: 260,
      sorter: true,
      sortOrder: investSort?.key === 'child_name' ? investSort.order : null,
      render: (value: string) => <CopyValue value={value} />,
    },
    {
      title: '直接持股',
      dataIndex: 'holding_percent',
      key: 'holding_percent',
      width: 115,
      align: 'right',
      sorter: true,
      sortOrder: investSort?.key === 'holding_percent' ? investSort.order : null,
      render: (value: number | string | null | undefined, row) => {
        const unknown = isHoldingUnknown(row)
        return (
          <span className={unknown ? 'muted' : 'mono'}>
            {formatHoldingPercent(value, 2, Boolean(row.holding_unknown))}
          </span>
        )
      },
    },
    {
      title: '深度',
      dataIndex: 'depth',
      key: 'depth',
      width: 80,
      align: 'right',
      sorter: true,
      sortOrder: investSort?.key === 'depth' ? investSort.order : null,
      render: (value: number) => <span className="mono">{value} 层</span>,
    },
    {
      title: '来源',
      dataIndex: 'source',
      key: 'source',
      width: 130,
      render: (value: string) => (
        <span className="tag-list">
          {sourceTags(value).map((tag) => (
            <Tag key={tag}>{tag}</Tag>
          ))}
        </span>
      ),
    },
  ], [investSort])

  const icpColumns: TableProps<IcpRow>['columns'] = useMemo(() => [
    {
      title: '域名',
      dataIndex: 'domain',
      key: 'domain',
      width: 185,
      sorter: true,
      sortOrder: icpSort?.key === 'domain' ? icpSort.order : null,
      render: (value: string) => <CopyValue value={value} />,
    },
    {
      title: '主办单位',
      dataIndex: 'unit_name',
      key: 'unit_name',
      width: 220,
      sorter: true,
      sortOrder: icpSort?.key === 'unit_name' ? icpSort.order : null,
      render: (value: string) => <CopyValue value={value} />,
    },
    {
      title: '主体备案号',
      dataIndex: 'main_licence',
      key: 'main_licence',
      width: 150,
      sorter: true,
      sortOrder: icpSort?.key === 'main_licence' ? icpSort.order : null,
      render: (value: string) => <CopyValue value={value} />,
    },
    {
      title: '服务备案号',
      dataIndex: 'service_licence',
      key: 'service_licence',
      width: 155,
      sorter: true,
      sortOrder: icpSort?.key === 'service_licence' ? icpSort.order : null,
      render: (value: string) => <CopyValue value={value} />,
    },
    {
      title: '单位性质',
      dataIndex: 'nature_name',
      width: 100,
    },
    {
      title: '更新时间',
      dataIndex: 'update_time',
      key: 'update_time',
      width: 115,
      sorter: true,
      sortOrder: icpSort?.key === 'update_time' ? icpSort.order : null,
      render: (value: string) => (
        <Tooltip title={value}>
          <span className="muted mono">{value?.slice(0, 10) || '—'}</span>
        </Tooltip>
      ),
    },
  ], [icpSort])

  const total =
    tab === 'icp'
      ? filteredIcp.length
      : filteredInvestments.length
  const paged =
    tab === 'icp'
      ? filteredIcp.slice((page - 1) * size, page * size)
      : filteredInvestments.slice((page - 1) * size, page * size)

  const tabs: Array<{ key: 'investment' | 'icp' | 'subjects'; label: string }> = [
    { key: 'investment', label: `对外投资 · ${number(query.investments.length)}` },
    { key: 'icp', label: `ICP 备案 · ${number(query.icp_records.length)}` },
    { key: 'subjects', label: '主体核验状态' },
  ]

  return (
    <div>
      <nav className="workspace-tabs" aria-label="企业采集结果视图">
        {tabs.map((item) => (
          <button
            type="button"
            key={item.key}
            aria-current={tab === item.key ? 'page' : undefined}
            onClick={() => {
              setTab(item.key)
              setPage(1)
            }}
          >
            {item.label}
          </button>
        ))}
      </nav>

      {tab === 'subjects' ? (
        <div key="subjects" className="wb-tab-fade">
          <IcpSubjectsPanel icw={icw} run={query.run} onRetryRun={onRetryRun} />
        </div>
      ) : (
        <section key={tab} className="table-panel wb-tab-fade">
          <div className="facet-toolbar">
            {tab === 'investment' ? (
              <>
                <Input
                  allowClear
                  prefix={<SearchOutlined />}
                  aria-label="搜索对外投资"
                  placeholder={tree ? '搜索企业名或备案域名' : '搜索投资方、被投企业或来源'}
                  value={investKeyword}
                  onChange={(e) => {
                    setInvestKeyword(e.target.value)
                    setPage(1)
                  }}
                  className="search-input"
                />
                <Select
                  aria-label="持股范围"
                  className="facet-select"
                  value={holdingFilter}
                  options={[
                    { label: '全部持股', value: 'all' },
                    { label: '≥20%', value: '20' },
                    { label: '≥51%', value: '51' },
                    { label: '全资 100%', value: '100' },
                    { label: '比例未知', value: 'unknown' },
                  ]}
                  onChange={(value) => {
                    setHoldingFilter(value)
                    setPage(1)
                  }}
                />
                <Select
                  aria-label="穿透深度"
                  className="facet-select"
                  value={depthFilter}
                  options={[
                    { label: '全部深度', value: 'all' },
                    { label: '1 层', value: '1' },
                    { label: '2 层', value: '2' },
                    { label: '≥3 层', value: '3' },
                  ]}
                  onChange={(value) => {
                    setDepthFilter(value)
                    setPage(1)
                  }}
                />
                <Segmented
                  options={[
                    { label: '表格视图', value: false },
                    { label: '树形层级', value: true },
                  ]}
                  value={tree}
                  onChange={(value) => {
                    setTree(value as boolean)
                    setPage(1)
                  }}
                />
                {unknownHoldingCount > 0 && (
                  <span className="muted">含比例未知 {number(unknownHoldingCount)} 条</span>
                )}
              </>
            ) : (
              <>
                <Input
                  allowClear
                  prefix={<SearchOutlined />}
                  aria-label="搜索 ICP 备案"
                  placeholder="搜索域名、主办单位、备案号"
                  value={icpKeyword}
                  onChange={(e) => {
                    setIcpKeyword(e.target.value)
                    setPage(1)
                  }}
                  className="search-input"
                />
                <span className="muted">
                  已筛选 {number(filteredIcp.length)} / {number(query.icp_records.length)} 条
                </span>
                <span className="bar-spacer" />
                <Button
                  icon={<SendOutlined />}
                  disabled={selectedDomains.length === 0 && filteredIcpDomainsCount === 0}
                  onClick={() => triggerSendToScan(selectedDomains.length > 0)}
                >
                  {selectedDomains.length > 0
                    ? `一键送扫（已选 ${selectedDomains.length}）`
                    : `一键送扫（${filteredIcpDomainsCount}）`}
                </Button>
                <Tooltip
                  title={
                    selectedDomains.length === 0
                      ? '请先勾选含域名的 ICP 备案记录'
                      : undefined
                  }
                >
                  <Button
                    type="primary"
                    disabled={!selectedDomains.length}
                    icon={<ArrowRightOutlined />}
                    onClick={() =>
                      onNewTask({ kind: 'subdomain', domains: selectedDomains })
                    }
                  >
                    发起子域名收集（{selectedDomains.length}）
                  </Button>
                </Tooltip>
              </>
            )}
          </div>

          {tab === 'icp' && selectedDomains.length > 0 && (
            <div className="library-selection">
              <span>
                已跨页勾选 <b>{selectedDomains.length}</b> 个唯一域名
              </span>
              <Button
                size="small"
                type="primary"
                ghost
                icon={<SendOutlined />}
                onClick={() => triggerSendToScan(true)}
              >
                送扫所选域名 ({selectedDomains.length})
              </Button>
              <Button type="link" size="small" onClick={() => setSelectedIcpKeys([])}>
                清空选择
              </Button>
            </div>
          )}

          {tab === 'investment' ? (
            tree ? (
              <EquityTreeView
                investments={query.investments}
                icpRecords={query.icp_records}
                rootCompanyName={query.run.keyword}
                term={investTerm}
                holdingFilter={holdingFilter}
                depthFilter={depthFilter}
                onToggleControlOnly={(onlyControl) => {
                  setHoldingFilter(onlyControl ? '51' : 'all')
                  setPage(1)
                }}
                onSendToScan={handleTreeSendToScan}
                onLaunchSubdomain={(domains) => onNewTask({ kind: 'subdomain', domains })}
              />
            ) : (
              <Table<InvestmentRow>
                size="small"
                key="investment-flat"
                rowKey={(row) =>
                  [
                    row.parent_name,
                    row.child_name,
                    row.depth,
                    row.holding_percent ?? 'unknown',
                  ].join('\0')
                }
                columns={investmentColumns}
                dataSource={paged as InvestmentRow[]}
                pagination={false}
                scroll={{ x: 860 }}
                onChange={(_, __, sorter) => {
                  const activeSorter = Array.isArray(sorter) ? sorter[0] : sorter
                  setInvestSort(
                    activeSorter?.order
                      ? { key: String(activeSorter.columnKey), order: activeSorter.order }
                      : null,
                  )
                  setPage(1)
                }}
                locale={{ emptyText: <NoData text="暂无符合条件的对外投资记录" /> }}
              />
            )
          ) : (
            <Table<IcpRow>
              size="small"
              rowKey={icpRowKey}
              columns={icpColumns}
              dataSource={paged as IcpRow[]}
              pagination={false}
              scroll={{ x: 920 }}
              onChange={(_, __, sorter) => {
                const activeSorter = Array.isArray(sorter) ? sorter[0] : sorter
                setIcpSort(
                  activeSorter?.order
                    ? { key: String(activeSorter.columnKey), order: activeSorter.order }
                    : null,
                )
                setPage(1)
              }}
              rowSelection={{
                selectedRowKeys: selectedIcpKeys,
                onChange: setSelectedIcpKeys,
                preserveSelectedRowKeys: true,
              }}
              locale={{ emptyText: <NoData text="暂无符合条件的 ICP 备案记录" /> }}
            />
          )}

          {!(tab === 'investment' && tree) && (
            <div className="table-pagination">
              <span role="status">{number(total)} 条记录</span>
              <Pagination
                current={page}
                pageSize={size}
                total={total}
                showSizeChanger
                pageSizeOptions={[10, 20, 50, 100]}
                onChange={(nextPage, nextSize) => {
                  setPage(size === nextSize ? nextPage : 1)
                  setSize(nextSize)
                }}
                size="small"
              />
            </div>
          )}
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
