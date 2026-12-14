import { useCallback, useEffect, useState } from 'react'
import { Button, Input, Segmented, Table, Tooltip } from 'antd'
import {
  ArrowRightOutlined,
  GlobalOutlined,
  PlusOutlined,
  SafetyCertificateOutlined,
} from '@ant-design/icons'
import { LoadError, NoData, Refresh, Status, number } from '../ui'
import { IcwApiClient, IcwApiError, icwErrorText } from './icwApi'
import { formatDurationMs, formatIcwDate, formatIcwDuration, formatIcwShortTime } from './icwFormatters'
import type {
  HistoryItem,
  IntelKind,
  IntelTaskSeed,
  OverviewActiveRun,
  OverviewResponse,
  SourceCatalog,
} from './icwTypes'

const PHASE_LABELS: Record<string, string> = {
  investment: '企业股权穿透',
  investment_retry: '股权补查',
  icp: 'ICP 备案查询',
  collecting: '多源采集',
  resolving: 'DNS 解析',
  probing: 'HTTP 存活探测',
  queued: '排队等待',
  completed: '已完成',
  scanning: '扫描中',
  persisting: '结果落库',
}

export function IntelOverviewPage({
  icw,
  active,
  onNewTask,
  onOpenDetail,
  onOpenTasks,
  onOpenInfra,
}: {
  icw: IcwApiClient
  active: boolean
  onNewTask: (seed: IntelTaskSeed) => void
  onOpenDetail: (kind: IntelKind, id: string) => void
  onOpenTasks: (query?: string) => void
  onOpenInfra: (tab: 'proxies' | 'sources') => void
}) {
  const [overview, setOverview] = useState<OverviewResponse>()
  const [totalTasks, setTotalTasks] = useState<number>()
  const [sourcesSummary, setSourcesSummary] = useState<{ ready: number; total: number }>()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [launchKind, setLaunchKind] = useState<IntelKind>('collection')
  const [launchTarget, setLaunchTarget] = useState('')
  const [refreshNonce, setRefreshNonce] = useState(0)

  const reload = useCallback(() => {
    setRefreshNonce((n) => n + 1)
  }, [])

  useEffect(() => {
    if (!active) return
    const controller = new AbortController()
    let mounted = true

    const fetchAll = async (silent = false) => {
      if (!silent) setLoading(true)
      try {
        const [ov, hist, catalog] = await Promise.all([
          icw.getOverview(controller.signal),
          icw.listHistory(1, 1, '', '', '', controller.signal).catch(() => undefined),
          icw
            .getSourceCatalog(controller.signal)
            .catch(() => undefined as SourceCatalog | undefined),
        ])
        if (!mounted || controller.signal.aborted) return
        setOverview(ov)
        if (hist) setTotalTasks(hist.total)
        if (catalog) {
          const supported = catalog.items.filter((s) => s.availability !== 'retired')
          const available = supported.filter((s) => s.enabled && s.eligible)
          setSourcesSummary({ ready: available.length, total: supported.length })
        }
        setError('')
      } catch (err) {
        if (!mounted || controller.signal.aborted) return
        if (err instanceof IcwApiError && err.status === 401) return
        setError(icwErrorText(err))
      } finally {
        if (mounted && !controller.signal.aborted) setLoading(false)
      }
    }

    void fetchAll(false)

    const timer = window.setInterval(() => {
      if (!document.hidden) void fetchAll(true)
    }, 15000)

    return () => {
      mounted = false
      controller.abort()
      clearInterval(timer)
    }
  }, [icw, active, refreshNonce])

  const activeRuns = overview?.active_runs ?? []
  const recentRuns = overview?.recent_runs ?? []
  const proxies = overview?.proxies
  const runs = overview?.runs

  const metrics = [
    {
      label: '运行中情报任务',
      value: overview ? number(runs?.running ?? 0) : '—',
      note: overview
        ? `排队 ${number(runs?.queued ?? 0)} · 今日完成 ${number(runs?.succeeded_today ?? 0)}`
        : '正在同步状态',
      onClick: () => onOpenTasks('status=running'),
    },
    {
      label: '企业 / 子域名任务总数',
      value: totalTasks !== undefined ? number(totalTasks) : overview ? number(recentRuns.length + activeRuns.length) : '—',
      note: overview
        ? `累计核验 ${number(runs?.total_companies_verified ?? 0)} 家企业 · ${number(runs?.total_subdomains_discovered ?? 0)} 子域名`
        : '企业穿透与多源子域名',
      onClick: () => onOpenTasks(),
    },
    {
      label: '代理池就绪度',
      value: proxies ? `${number(proxies.ready)} / ${number(proxies.total)}` : '—',
      note: proxies
        ? `国内 ${number(proxies.cn_ready)} · 全局 ${number(proxies.global_ready)}`
        : '出口节点健康度',
      tone: proxies && proxies.ready === 0 ? 'amber' : '',
      onClick: () => onOpenInfra('proxies'),
    },
    {
      label: '可用子域名源数',
      value: sourcesSummary ? `${number(sourcesSummary.ready)} / ${number(sourcesSummary.total)}` : '—',
      note: '免密开箱与已配置密钥数据源',
      onClick: () => onOpenInfra('sources'),
    },
  ]

  const activeColumns = [
    {
      title: '任务名称',
      key: 'title',
      width: 250,
      render: (_: unknown, row: OverviewActiveRun) => (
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
      render: (kind: IntelKind) => (
        <span className="muted">{kind === 'collection' ? '企业股权 → ICP' : '子域名收集'}</span>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (status: string) => <Status value={status} />,
    },
    {
      title: '阶段 / 进度',
      key: 'progress',
      width: 190,
      render: (_: unknown, row: OverviewActiveRun) => {
        const percent = row.total ? Math.min(100, Math.round((row.progress / row.total) * 100)) : 0
        return (
          <div>
            <div className="step-progress">
              <span>
                {number(row.progress)}
                {row.total != null ? ` / ${number(row.total)}` : ''}
              </span>
              {row.total != null && (
                <span className="progress-track">
                  <i style={{ width: `${percent}%` }} />
                </span>
              )}
            </div>
            <span className="cell-secondary">{PHASE_LABELS[row.phase] || row.phase || '执行中'}</span>
          </div>
        )
      },
    },
    {
      title: '耗时',
      dataIndex: 'elapsed_ms',
      width: 110,
      align: 'right' as const,
      render: (ms: number) => <span className="muted mono">{formatDurationMs(ms)}</span>,
    },
    {
      title: '',
      key: 'action',
      width: 80,
      align: 'right' as const,
      render: (_: unknown, row: OverviewActiveRun) => (
        <Button type="link" size="small" onClick={() => onOpenDetail(row.kind, row.id)}>
          实时详情
        </Button>
      ),
    },
  ]

  const recentColumns = [
    {
      title: '任务名称',
      key: 'title',
      width: 260,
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
      render: (kind: IntelKind) => (
        <span className="muted">{kind === 'collection' ? '企业股权 → ICP' : '子域名收集'}</span>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (status: string) => <Status value={status} />,
    },
    {
      title: '耗时',
      key: 'duration',
      width: 110,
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
      title: '',
      key: 'action',
      width: 80,
      align: 'right' as const,
      render: (_: unknown, row: HistoryItem) => (
        <Button type="link" size="small" onClick={() => onOpenDetail(row.kind, row.id)}>
          查看
        </Button>
      ),
    },
  ]

  return (
    <>
      <div className="page-bar">
        <h1>情报总览</h1>
        <span className="bar-spacer" />
        <Refresh onClick={reload} loading={loading} />
        <Button
          type="primary"
          icon={<PlusOutlined aria-hidden />}
          onClick={() => onNewTask({ kind: launchKind, target: launchTarget.trim() })}
        >
          新建情报任务
        </Button>
      </div>

      <div className="page-intro">
        <div>
          <span className="eyebrow">INTEL COLLECTION WORKBENCH</span>
          <h2>情报收集工作台</h2>
          <p>从企业股权穿透与 ICP 备案到多源子域名发现，持续梳理外网资产线索。</p>
        </div>
        {overview && (
          <span className="muted">数据截至 {formatIcwShortTime(overview.server_time)}</span>
        )}
      </div>

      <LoadError error={error} retry={reload} />

      <div className="metric-grid">
        {metrics.map((m) => (
          <button
            type="button"
            className={`metric-card intel-kpi-card ${m.tone || ''}`}
            key={m.label}
            onClick={m.onClick}
          >
            <span>{m.label}</span>
            <b>{m.value}</b>
            <small>{m.note}</small>
          </button>
        ))}
      </div>

      <section className="pool-toolbar intel-quick-launch">
        <Segmented
          value={launchKind}
          onChange={(value) => setLaunchKind(value as IntelKind)}
          options={[
            {
              label: (
                <span>
                  <SafetyCertificateOutlined /> 企业股权 → ICP
                </span>
              ),
              value: 'collection',
            },
            {
              label: (
                <span>
                  <GlobalOutlined /> 子域名收集
                </span>
              ),
              value: 'subdomain',
            },
          ]}
        />
        <Input
          className="intel-launch-input"
          aria-label="情报任务目标"
          value={launchTarget}
          onChange={(e) => setLaunchTarget(e.target.value)}
          onPressEnter={() => onNewTask({ kind: launchKind, target: launchTarget.trim() })}
          placeholder={
            launchKind === 'collection'
              ? '输入企业全称（如：示例科技有限公司），进入参数配置'
              : '输入已授权根域名（如：example.com），进入子域名配置'
          }
          allowClear
        />
        <Button
          type="primary"
          icon={<ArrowRightOutlined />}
          onClick={() => onNewTask({ kind: launchKind, target: launchTarget.trim() })}
        >
          发起情报任务
        </Button>
      </section>

      <div className="intel-overview-sections">
        <section className="table-panel">
          <div className="filter-bar">
            <div className="intel-panel-title">
              <h3>进行中的情报任务</h3>
              <span className="count-badge">{number(activeRuns.length)}</span>
            </div>
            <button type="button" className="text-link" onClick={() => onOpenTasks('status=running')}>
              查看全部任务 →
            </button>
          </div>
          <Table<OverviewActiveRun>
            size="small"
            rowKey="id"
            columns={activeColumns}
            dataSource={activeRuns}
            loading={loading && !overview}
            pagination={false}
            scroll={{ x: 820 }}
            onRow={(row) => ({
              onClick: (event) => {
                if ((event.target as HTMLElement).closest('button,a')) return
                onOpenDetail(row.kind, row.id)
              },
              className: 'intel-clickable-row',
            })}
            locale={{ emptyText: <NoData text="当前没有运行中的情报任务" /> }}
          />
        </section>

        <section className="table-panel">
          <div className="filter-bar">
            <div className="intel-panel-title">
              <h3>近期完成任务</h3>
              <span className="count-badge">{number(recentRuns.length)}</span>
            </div>
            <button type="button" className="text-link" onClick={() => onOpenTasks()}>
              前往情报任务台账 →
            </button>
          </div>
          <Table<HistoryItem>
            size="small"
            rowKey={(row) => `${row.kind}:${row.id}`}
            columns={recentColumns}
            dataSource={recentRuns}
            loading={loading && !overview}
            pagination={false}
            scroll={{ x: 780 }}
            onRow={(row) => ({
              onClick: (event) => {
                if ((event.target as HTMLElement).closest('button,a')) return
                onOpenDetail(row.kind, row.id)
              },
              className: 'intel-clickable-row',
            })}
            locale={{ emptyText: <NoData text="还没有已完成的情报任务" /> }}
          />
        </section>
      </div>
    </>
  )
}
