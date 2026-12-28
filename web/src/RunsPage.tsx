import { useDeferredValue, useMemo, useRef, useState } from 'react'
import { App as AntApp, Button, Input, Popconfirm, Progress, Segmented, Space, Table, Tag, Tooltip } from 'antd'
import { PlusOutlined, SearchOutlined, StopOutlined } from '@ant-design/icons'
import { ApiClient, type Run, formatTime } from './api'
import { NoData, Refresh, Status, number, shortTime } from './ui'
import { useDebouncedValue } from './useLoad'
import { prefetchScanResults } from './prefetch'
import { TaskTools } from './TaskTools'

const ACTIVE_STATUSES = new Set(['pending', 'running', 'paused'])
const COMPLETED_STATUSES = new Set(['completed', 'partial', 'failed'])

function formatElapsed(start?: string, end?: string, active?: boolean) {
  if (!start) return '—'
  const startMs = Date.parse(start)
  const endMs = active ? Date.now() : Date.parse(end || '')
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs < startMs) return '—'
  const sec = Math.floor((endMs - startMs) / 1000)
  if (sec < 60) return `${sec}s`
  const min = Math.floor(sec / 60)
  if (min < 60) return `${min}m ${sec % 60}s`
  const hr = Math.floor(min / 60)
  return `${hr}h ${min % 60}m`
}

export function RunsPage({
  api,
  runs,
  loading,
  reload,
  openCreate,
  copyRun,
  deletedRun,
  openRun,
}: {
  api: ApiClient
  runs: Run[]
  loading: boolean
  reload: () => void
  openCreate: () => void
  copyRun: (id: string) => void
  deletedRun: (id: string) => void
  openRun: (id: string) => void
}) {
  const { message } = AntApp.useApp()
  const [query, setQuery] = useState('')
  const debouncedQuery = useDeferredValue(useDebouncedValue(query.trim().toLowerCase(), 200))
  const [filter, setFilter] = useState('all')
  const [stoppingId, setStoppingId] = useState('')

  const activeRuns = useMemo(
    () => runs.filter(r => ACTIVE_STATUSES.has(r.status)),
    [runs],
  )

  const visible = useMemo(
    () =>
      runs.filter(run => {
        if (debouncedQuery && !`${run.name} ${run.id} ${run.targets.join(' ')}`.toLowerCase().includes(debouncedQuery)) {
          return false
        }
        if (filter === 'active') return ACTIVE_STATUSES.has(run.status)
        if (filter === 'completed') return COMPLETED_STATUSES.has(run.status)
        if (filter === 'cancelled') return run.status === 'cancelled'
        return true
      }),
    [runs, debouncedQuery, filter],
  )

  const stopRun = async (runId: string) => {
    setStoppingId(runId)
    try {
      await api.request(`/runs/${encodeURIComponent(runId)}/cancel`, { method: 'POST' })
      message.success('任务已停止')
      reload()
    } catch (e) {
      message.error(e instanceof Error ? e.message : '停止任务失败')
    } finally {
      setStoppingId('')
    }
  }

  const actionsRef = useRef({ stopRun, copyRun, deletedRun, openRun })
  actionsRef.current = { stopRun, copyRun, deletedRun, openRun }

  const columns = useMemo(() => [
    {
      title: '任务名称',
      key: 'name',
      width: 245,
      render: (_: unknown, run: Run) => (
        <div className="name-cell">
          <button
            className="text-link strong"
            onMouseEnter={prefetchScanResults}
            onFocus={prefetchScanResults}
            onClick={() => actionsRef.current.openRun(run.id)}
          >
            {run.name}
          </button>
          <span className="cell-secondary mono">
            {run.targets.slice(0, 2).join(' · ')}
            {(run.input_count ?? run.targets.length) > 2 && ` +${(run.input_count ?? run.targets.length) - 2}`}
          </span>
        </div>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 95,
      render: (status: string) => <Status value={status} />,
    },
    {
      title: '目标',
      dataIndex: 'target_count',
      width: 75,
      align: 'right' as const,
      render: (v: number) => <span className="wb-num">{number(v)}</span>,
    },
    {
      title: '扫描模式',
      dataIndex: 'modes',
      width: 155,
      render: (modes: string[], run: Run) => (
        <span className="tag-list">
          {modes.map(mode => (
            <Tag key={mode}>{mode === 'port' ? '端口' : mode === 'service' ? '服务探测' : 'HTTP'}</Tag>
          ))}
          {run.poc_enabled && (
            <Tag color={run.poc_dispatch_mode === 'direct' ? 'purple' : 'blue'}>
              {run.poc_dispatch_mode === 'direct' ? '定向漏洞' : 'PoC'}
            </Tag>
          )}
        </span>
      ),
    },
    {
      title: '开放端口 / HTTP / 漏洞',
      key: 'findings',
      width: 195,
      render: (_: unknown, r: Run) => (
        <div className="name-cell">
          <span className="wb-num">
            端口 {number(r.open_port_count)} · HTTP {number(r.http_count)}
            {r.poc_enabled ? ` · 漏洞 ${number(r.finding_count ?? 0)}` : ''}
          </span>
          <span className="cell-secondary wb-num">
            进度 {number(r.target_done)}/{number(r.target_count)}
            {r.task_failed > 0 ? ` · ${r.task_failed} 失败` : ''}
          </span>
        </div>
      ),
    },
    {
      title: '耗时',
      key: 'duration',
      width: 85,
      align: 'right' as const,
      render: (_: unknown, r: Run) => (
        <span className="muted mono">
          {formatElapsed(r.created_at, r.updated_at, ACTIVE_STATUSES.has(r.status))}
        </span>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      width: 120,
      render: (time: string) => (
        <Tooltip title={formatTime(time)}>
          <span className="muted">{shortTime(time)}</span>
        </Tooltip>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 165,
      align: 'right' as const,
      render: (_: unknown, run: Run) => {
        const isActive = ACTIVE_STATUSES.has(run.status)
        return (
          <Space size={0}>
            <Button
              type="link"
              size="small"
              onMouseEnter={prefetchScanResults}
              onFocus={prefetchScanResults}
              onClick={() => actionsRef.current.openRun(run.id)}
            >
              查看结果
            </Button>
            {isActive ? (
              <Popconfirm
                title="停止当前扫描？"
                description="已收集结果将保留。"
                onConfirm={() => void actionsRef.current.stopRun(run.id)}
              >
                <Button type="link" danger size="small" loading={stoppingId === run.id}>
                  停止
                </Button>
              </Popconfirm>
            ) : null}
            <TaskTools
              api={api}
              run={run}
              copy={(id) => actionsRef.current.copyRun(id)}
              deleted={(id) => actionsRef.current.deletedRun(id)}
              compact
            />
          </Space>
        )
      },
    },
  ], [api, stoppingId])

  return (
    <>
      <div className="page-bar">
        <h1>扫描任务</h1>
        <span className="count-badge wb-num">{number(runs.length)}</span>
        <span className="bar-spacer" />
        <Refresh onClick={reload} loading={loading} />
        <Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={openCreate}>
          新建扫描
        </Button>
      </div>

      {activeRuns.length > 0 && (
        <section className="wb-active-scans" aria-label="进行中的扫描任务">
          {activeRuns.map(run => {
            const pct = run.target_count ? Math.round((run.target_done / run.target_count) * 100) : 0
            return (
              <article className="wb-active-scan-card" key={run.id}>
                <div className="wb-active-scan-head">
                  <Status value={run.status} />
                  <button
                    type="button"
                    className="text-link strong"
                    style={{ flex: 1 }}
                    onMouseEnter={prefetchScanResults}
                    onFocus={prefetchScanResults}
                    onClick={() => openRun(run.id)}
                  >
                    {run.name}
                  </button>
                  <Space size={4}>
                    <Button
                      size="small"
                      type="primary"
                      ghost
                      onMouseEnter={prefetchScanResults}
                      onFocus={prefetchScanResults}
                      onClick={() => openRun(run.id)}
                    >
                      查看实时结果
                    </Button>
                    <Popconfirm
                      title="停止这个正在进行的扫描？"
                      description="已收集的端口、HTTP 与漏洞发现结果将保留。"
                      onConfirm={() => void stopRun(run.id)}
                    >
                      <Button
                        size="small"
                        danger
                        icon={<StopOutlined />}
                        loading={stoppingId === run.id}
                      >
                        停止
                      </Button>
                    </Popconfirm>
                  </Space>
                </div>
                <Progress
                  percent={pct}
                  size="small"
                  status={run.status === 'paused' ? 'normal' : 'active'}
                  strokeColor="var(--accent)"
                />
                <div className="wb-active-scan-meta">
                  <span>
                    目标 <b>{number(run.target_done)}</b> / {number(run.target_count)}
                  </span>
                  <span>
                    开放端口 <b>{number(run.open_port_count)}</b> · HTTP <b>{number(run.http_count)}</b>
                    {run.poc_enabled ? (
                      <>
                        {' '}· 漏洞 <b>{number(run.finding_count ?? 0)}</b>
                      </>
                    ) : null}
                  </span>
                </div>
              </article>
            )
          })}
        </section>
      )}

      <section className="table-panel">
        <div className="filter-bar">
          <Segmented
            value={filter}
            onChange={setFilter}
            options={[
              { label: '全部', value: 'all' },
              { label: `进行中 ${activeRuns.length}`, value: 'active' },
              { label: '已完成', value: 'completed' },
              { label: '已取消', value: 'cancelled' },
            ]}
          />
          <Input
            prefix={<SearchOutlined />}
            aria-label="搜索任务"
            placeholder="搜索任务名称 / 目标"
            allowClear
            value={query}
            onChange={e => setQuery(e.target.value)}
            className="search-input"
          />
        </div>
        <Table
          size="small"
          rowKey="id"
          columns={columns}
          dataSource={visible}
          loading={loading && !runs.length}
          pagination={{
            defaultPageSize: 50,
            showSizeChanger: true,
            pageSizeOptions: [20, 50, 100],
            showTotal: total => `${total} 个任务`,
          }}
          scroll={{ x: 1060 }}
          locale={{ emptyText: <NoData text="暂无扫描任务" /> }}
        />
      </section>
    </>
  )
}
