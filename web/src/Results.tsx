import { lazy, memo, Suspense, useCallback, useEffect, useMemo, useState } from 'react'
import { Alert, Button, Input, Modal, Pagination, Select, Space, Table, Tag, Tooltip } from 'antd'
import { ArrowDownOutlined, ArrowLeftOutlined, ArrowUpOutlined, GlobalOutlined, HddOutlined, SearchOutlined } from '@ant-design/icons'
import { ApiClient, type Asset, type PageData, type Run, type TargetResult } from './api'
import { CopyValue, LoadError, NoData, PageActivity, PageSkeleton, Refresh, SmallTags, Status, isIP, number, useResultLoad, useLoad } from './ui'
import { useDebouncedValue } from './useLoad'
import { RunActions } from './RunActions'
import { TaskTools } from './TaskTools'
import { HTTPTable, type OpenEvidence } from './HTTPResults'
import { TargetDetails } from './TargetDetails'
import { RunMetrics, RunMonitor } from './RunMonitor'
import { queryPath } from './resultHelpers'
import type { EvidenceSelection } from './EvidenceModal'

const EvidenceModal = lazy(() => import('./EvidenceModal').then(m => ({ default: m.EvidenceModal })))
const FindingsTable = lazy(() => import('./Findings').then(m => ({ default: m.FindingsTable })))
const RunInfo = lazy(() => import('./RunInfo').then(m => ({ default: m.RunInfo })))

type TargetPage = PageData<TargetResult> & {
  summary: {
    targets: number
    open_ports: number
    http_endpoints: number
    targets_with_errors: number
    limited_targets?: number
    targets_with_no_response?: number
    targets_with_redirect_blocked?: number
    targets_with_waf?: number
    targets_with_non_html?: number
    targets_with_partial_http?: number
  }
}

const targetFilters = [
  { value: '', label: '全部目标' },
  { value: 'ports', label: '发现开放端口' },
  { value: 'http', label: '有 HTTP 响应' },
  { value: 'errors', label: '执行失败' },
  { value: 'limited', label: '指纹受限' },
  { value: 'empty', label: '未发现开放端口' },
]

const TargetList = memo(function TargetList({ rows, loading, paused, open }: { rows: TargetResult[]; loading: boolean; paused: boolean; open: (target: string) => void }) {
  const columns = useMemo(() => [
    { title: 'IP / 域名', key: 'target', width: 215, render: (_: unknown, r: TargetResult) => <div className="name-cell"><button className="text-link target-name mono" onClick={() => open(r.target)}>{isIP(r.target) ? <HddOutlined aria-hidden /> : <GlobalOutlined aria-hidden />}{r.target}</button>{!isIP(r.target) && <span className="cell-secondary mono">{r.ips.join(' · ') || '尚无连接结果'}</span>}</div> },
    { title: '开放端口', key: 'ports', width: 270, render: (_: unknown, r: TargetResult) => r.open_port_count ? <div className="ports-cell"><span className="port-count">{number(r.open_port_count)} 个</span><div className="port-chips">{r.ports.slice(0, 8).map(p => <button key={p} onClick={() => open(r.target)}>{p}</button>)}{r.open_port_count > 8 && <button onClick={() => open(r.target)}>+{number(r.open_port_count - 8)}</button>}</div></div> : <span className="muted">{r.port_state === 'not_scanned' ? '未扫描' : r.port_state === 'completed' ? '无开放端口' : '尚未发现'}</span> },
    { title: '服务 / 产品', key: 'services', width: 185, render: (_: unknown, r: TargetResult) => <div className="name-cell"><SmallTags items={r.services} max={3} /><Tooltip title={r.products.join(' · ')}><span className="cell-secondary product-summary">{r.products.join(' · ')}</span></Tooltip></div> },
    { title: 'HTTP / 标题', key: 'http', width: 220, render: (_: unknown, r: TargetResult) => <div className="name-cell"><span>{r.http_count ? `${number(r.http_count)} 个 HTTP 端点` : '—'}</span><Tooltip title={r.titles.join(' · ')}><span className="cell-secondary line-clamp">{r.titles.join(' · ')}</span></Tooltip></div> },
    { title: '指纹', key: 'tech', width: 185, render: (_: unknown, r: TargetResult) => <SmallTags items={r.technologies} max={3} /> },
    { title: '状态 / 覆盖', key: 'state', width: 140, render: (_: unknown, r: TargetResult) => <div className="name-cell"><Status value={paused && ['running', 'pending'].includes(r.state) ? 'paused' : r.state} /><span className="cell-secondary">{r.task_done}/{r.task_total} 步{r.task_failed ? ` · ${r.task_failed} 失败` : ''}</span>{r.port_coverage === 'partial' && <Tag color="warning">端口覆盖部分完成</Tag>}{r.fingerprint_limited && <Tag color="warning">指纹受限</Tag>}</div> },
  ], [open, paused])
  return <Table rowKey="target" size="small" columns={columns} dataSource={rows} loading={loading} pagination={false} scroll={{ x: 1170 }} locale={{ emptyText: <NoData text="没有符合条件的目标" /> }} />
})

export function ResultsPage({
  api,
  runs,
  runId,
  selectRun,
  onBack,
  reloadRuns,
  copyRun,
  deletedRun,
  onRetestFinding,
  active = true,
}: {
  api: ApiClient
  runs: Run[]
  runId: string
  selectRun: (id: string) => void
  onBack?: () => void
  reloadRuns: () => void
  copyRun: (id: string) => void
  deletedRun: (id: string) => void
  onRetestFinding?: (a: Asset) => void
  active?: boolean
}) {
  const [view, setView] = useState('targets')
  const [filter, setFilter] = useState('')
  const [draft, setDraft] = useState('')
  const query = useDebouncedValue(draft.trim())
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(50)
  const [target, setTarget] = useState('')
  const [evidence, setEvidence] = useState<EvidenceSelection>()
  const [info, setInfo] = useState(false)
  const [resetKey, setResetKey] = useState(0)
  const clearQuery = useCallback(() => setDraft(''), [])

  const listedRun = runs.find(r => r.id === runId)
  const single = useLoad<Run>(api, runId && !listedRun ? `/runs/${encodeURIComponent(runId)}` : null)
  const [liveRun, setLiveRun] = useState<Run>()
  useEffect(() => { setLiveRun(undefined) }, [api, runId])
  const run = (liveRun?.id === runId ? liveRun : undefined) || listedRun || single.data
  const polling = !!run && ['pending', 'running', 'paused'].includes(run.status)
  const live = useLoad<Run>(api, active && runId && polling ? `/runs/${encodeURIComponent(runId)}` : null, polling ? 6000 : 0)

  useEffect(() => {
    if (!live.data || live.data.id !== runId) return
    setLiveRun(live.data)
    if (!['pending', 'running', 'paused'].includes(live.data.status)) reloadRuns()
  }, [live.data, runId, reloadRuns])

  const result = useResultLoad<TargetPage>(api, runId && view === 'targets' ? queryPath(runId, 'results', { q: query, filter, limit: size, offset: (page - 1) * size }) : null, polling)
  const rows = useMemo(() => result.data?.items || [], [result.data])
  const selected = rows.find(r => r.target === target)
  const selectedIndex = rows.findIndex(r => r.target === target)
  const openTarget = useCallback((value: string) => setTarget(value), [])
  const openEvidence = useCallback<OpenEvidence>((id, ids = [id], tab) => setEvidence({ id, ids, tab }), [])
  const selectEvidence = useCallback((id: string) => setEvidence(s => s && ({ ...s, id })), [])

  useEffect(() => { if (!active) { setEvidence(undefined); setTarget(''); setInfo(false) } }, [active])
  useEffect(() => { setPage(1); setTarget(''); setEvidence(undefined); setDraft(''); setFilter(''); setView('targets'); setInfo(false) }, [runId])

  const [previousQuery, setPreviousQuery] = useState(query)
  if (query !== previousQuery) { setPreviousQuery(query); setPage(1) }

  const tabs = [
    ['overview', '任务概览'],
    ['targets', '资产 / 端口'],
    ['http', 'HTTP 端点'],
    ['screenshots', '截图画廊'],
    ...(run?.poc_enabled ? [['poc', `漏洞发现 · ${number(run.finding_count)}`]] : []),
    ['logs', '失败记录'],
  ]

  return (
    <>
      <div className="page-bar results-bar">
        {onBack ? (
          <span className="wb-breadcrumb">
            <Button type="text" className="wb-back-btn" icon={<ArrowLeftOutlined />} onClick={onBack}>
              返回扫描任务
            </Button>
            <span className="wb-breadcrumb-sep">/</span>
            <h1>{run?.name || '扫描结果'}</h1>
          </span>
        ) : (
          <>
            <h1>扫描结果</h1>
            <Select
              className="run-picker"
              showSearch
              optionFilterProp="label"
              aria-label="选择扫描任务"
              placeholder="选择扫描任务"
              value={runId || undefined}
              onChange={selectRun}
              options={[...runs, ...(run && !runs.some(r => r.id === run.id) ? [run] : [])].map(r => ({ label: r.name, value: r.id }))}
            />
          </>
        )}
        {run && <Status value={run.status} />}
        <span className="bar-spacer" />
        {run && (
          <>
            <RunActions api={api} run={run} changed={() => { reloadRuns(); void live.reload(); void result.reload() }} />
            <TaskTools key={run.id} api={api} run={run} copy={copyRun} deleted={deletedRun} />
            <Button type="text" onClick={() => setInfo(true)}>任务信息</Button>
          </>
        )}
        <Refresh onClick={() => { void result.reload(); void live.reload(); reloadRuns() }} loading={result.loading} />
      </div>

      {run && <RunMetrics run={run} />}
      <LoadError error={result.error || single.error} retry={() => void result.reload()} />

      {runId ? (
        <>
          <nav className="workspace-tabs" aria-label="任务结果视图">
            {tabs.map(([key, label]) => (
              <button key={key} aria-current={view === key ? 'page' : undefined} onClick={() => { setView(key); setTarget('') }}>
                {label}
              </button>
            ))}
          </nav>
          {view === 'overview' || view === 'logs' ? (
            run && (
              <div key={view} className="wb-tab-fade">
                <RunMonitor key={`${run.id}-${view}`} api={api} run={run} logsOnly={view === 'logs'} />
              </div>
            )
          ) : (
            <section key={view === 'poc' ? 'poc' : 'table'} className="table-panel wb-tab-fade">
              {view !== 'poc' && (
                <div className="filter-bar result-filters">
                  {view === 'targets' && (
                    <Select
                      className="result-filter"
                      aria-label="目标状态筛选"
                      value={filter}
                      onChange={v => { setFilter(v); setPage(1) }}
                      options={targetFilters}
                    />
                  )}
                  <Input
                    className="result-search"
                    prefix={<SearchOutlined />}
                    placeholder="搜索 IP、端口、服务、指纹、标题"
                    aria-label="搜索扫描结果"
                    value={draft}
                    allowClear
                    onChange={e => setDraft(e.target.value)}
                  />
                  {(draft || filter) && (
                    <Button type="text" onClick={() => { setDraft(''); setFilter(''); setPage(1); setResetKey(k => k + 1) }}>
                      清空全部
                    </Button>
                  )}
                </div>
              )}
              {(query || filter) && view === 'targets' && (
                <div className="filter-summary" role="status">
                  <span>筛选已启用 · {number(result.data?.total)} 个目标</span>
                  {query && <Tag closable onClose={() => setDraft('')}>{query}</Tag>}
                  {filter && <Tag closable onClose={() => { setFilter(''); setPage(1) }}>{targetFilters.find(f => f.value === filter)?.label}</Tag>}
                </div>
              )}
              {view === 'targets' && result.data?.summary && (() => {
                const s = result.data.summary
                const items = [
                  s.targets_with_errors > 0 && `${number(s.targets_with_errors)} 个目标异常`,
                  (s.targets_with_no_response ?? 0) > 0 && `${number(s.targets_with_no_response)} 个无响应 HTTP`,
                  (s.targets_with_redirect_blocked ?? 0) > 0 && `${number(s.targets_with_redirect_blocked)} 个跨站跳转未跟随`,
                  (s.targets_with_waf ?? 0) > 0 && `${number(s.targets_with_waf)} 个 WAF 拦截`,
                  (s.limited_targets ?? 0) > 0 && `${number(s.limited_targets)} 个采样受限`,
                  (s.targets_with_non_html ?? 0) > 0 && `${number(s.targets_with_non_html)} 个非 HTML`,
                  (s.targets_with_partial_http ?? 0) > 0 && `${number(s.targets_with_partial_http)} 个部分覆盖`,
                ].filter((item): item is string => Boolean(item))
                if (!items.length) return null
                return (
                  <Alert
                    className="inline-alert"
                    style={{ margin: '10px 14px 0' }}
                    type={run?.task_failed ? 'warning' : 'info'}
                    showIcon
                    title={items.join(' · ')}
                    action={
                      <Space size={4}>
                        {s.targets_with_errors > 0 && filter !== 'errors' && <Button size="small" onClick={() => { setFilter('errors'); setPage(1) }}>筛选异常</Button>}
                        {(s.limited_targets ?? 0) > 0 && filter !== 'limited' && <Button size="small" onClick={() => { setFilter('limited'); setPage(1) }}>筛选受限</Button>}
                      </Space>
                    }
                  />
                )
              })()}
              {view === 'targets' ? (
                <>
                  <TargetList rows={rows} paused={run?.status === 'paused'} loading={result.loading} open={openTarget} />
                  <div className="table-pagination">
                    <span role="status" className="wb-num">{number(result.data?.total)} 个目标</span>
                    <Pagination current={page} pageSize={size} total={result.data?.total || 0} showSizeChanger pageSizeOptions={[20, 50, 100]} onChange={(p, s) => { setPage(s !== size ? 1 : p); setSize(s); setTarget('') }} size="small" />
                  </div>
                </>
              ) : view === 'poc' ? (
                <Suspense fallback={<PageSkeleton />}>
                  <FindingsTable key={runId} api={api} runId={runId} polling={polling} openEvidence={openEvidence} onRetest={onRetestFinding} />
                </Suspense>
              ) : (
                <HTTPTable key={runId} api={api} runId={runId} query={query} polling={polling} gallery={view === 'screenshots'} resetKey={resetKey} clearQuery={clearQuery} openEvidence={openEvidence} />
              )}
            </section>
          )}
        </>
      ) : (
        <NoData text="请先创建扫描任务" />
      )}

      <Modal
        open={!!selected}
        centered
        width={1060}
        zIndex={1000}
        footer={null}
        onCancel={() => setTarget('')}
        destroyOnHidden
        keyboard={!evidence}
        title={
          selected && (
            <Space size={10}>
              <CopyValue value={selected.target} />
              {selectedIndex >= 0 && <span className="muted wb-num" style={{ fontWeight: 400, fontSize: 12 }}>{selectedIndex + 1} / {rows.length}</span>}
              <Button size="small" icon={<ArrowUpOutlined />} aria-label="上一个目标" disabled={selectedIndex <= 0} onClick={() => setTarget(rows[selectedIndex - 1].target)} />
              <Button size="small" icon={<ArrowDownOutlined />} aria-label="下一个目标" disabled={selectedIndex < 0 || selectedIndex >= rows.length - 1} onClick={() => setTarget(rows[selectedIndex + 1].target)} />
            </Space>
          )
        }
      >
        <div className="wb-modal-body-scroll">
          {selected && (
            <PageActivity active={active && !evidence}>
              <TargetDetails key={`${runId}-${selected.target}`} api={api} runId={runId} result={selected} openEvidence={openEvidence} />
            </PageActivity>
          )}
        </div>
      </Modal>

      <Suspense fallback={null}>
        {evidence && <EvidenceModal api={api} selection={evidence} runName={run?.name} terminal={!!run && !polling} close={() => setEvidence(undefined)} select={selectEvidence} onRetest={onRetestFinding} />}
        {info && run && <RunInfo api={api} run={run} close={() => setInfo(false)} />}
      </Suspense>
    </>
  )
}
