import { useMemo, useState } from 'react'
import { Button, Input, Segmented, Space, Table, Tag, Tooltip } from 'antd'
import { PlusOutlined, SearchOutlined } from '@ant-design/icons'
import { ApiClient, type Run, formatTime } from './api'
import { NoData, Refresh, Status, number, shortTime } from './ui'
import { useDebouncedValue } from './useLoad'
import { TaskTools } from './TaskTools'

export function RunsPage({ api, runs, loading, reload, openCreate, copyRun, deletedRun, openRun }: { api: ApiClient; runs: Run[]; loading: boolean; reload: () => void; openCreate: () => void; copyRun: (id: string) => void; deletedRun: (id: string) => void; openRun: (id: string) => void }) {
  const [query, setQuery] = useState('')
  const debouncedQuery = useDebouncedValue(query.trim().toLowerCase(), 200)
  const [filter, setFilter] = useState('all')
  const visible = useMemo(() => runs.filter(run => (!debouncedQuery || `${run.name} ${run.id} ${run.targets.join(' ')}`.toLowerCase().includes(debouncedQuery)) && (filter === 'all' || (filter === 'active' ? ['pending', 'running', 'paused'].includes(run.status) : ['completed', 'cancelled', 'partial', 'failed'].includes(run.status)))), [runs, debouncedQuery, filter])
  const totals = useMemo(() => runs.reduce((a, r) => ({ active: a.active + Number(['pending', 'running', 'paused'].includes(r.status)), targets: a.targets + r.target_count, http: a.http + r.http_count, failed: a.failed + r.task_failed }), { active: 0, targets: 0, http: 0, failed: 0 }), [runs])
  const overview = <><div className="page-intro"><div><span className="eyebrow">ASSET DISCOVERY</span><h2>扫描工作台</h2><p>从目标发现到页面证据，持续掌握资产变化。</p></div><span className="muted">最近 {number(runs.length)} 个任务</span></div><div className="metric-grid">{[{ label: '未结束任务', value: totals.active, note: '运行、排队与暂停' }, { label: '扫描目标', value: totals.targets, note: '当前任务列表合计' }, { label: 'HTTP 端点', value: totals.http, note: '已收到响应的端点' }, { label: '失败步骤', value: totals.failed, note: '进入任务查看原始原因' }].map(m => <div className="metric-card" key={m.label}><span>{m.label}</span><b>{loading && !runs.length ? '—' : number(m.value)}</b><small>{m.note}</small></div>)}</div></>
  const columns = [
    { title: '任务名称', key: 'name', width: 245, render: (_: unknown, run: Run) => <div className="name-cell"><button className="text-link strong" onClick={() => openRun(run.id)}>{run.name}</button><span className="cell-secondary mono">{run.targets.slice(0, 2).join(' · ')}{(run.input_count ?? run.targets.length) > 2 && ` +${(run.input_count ?? run.targets.length) - 2}`}</span></div> },
    { title: '状态', dataIndex: 'status', width: 95, render: (status: string) => <Status value={status} /> },
    { title: '模式', dataIndex: 'modes', width: 130, render: (modes: string[]) => <span className="tag-list">{modes.map(mode => <Tag key={mode}>{mode === 'port' ? '端口 + 服务' : 'HTTP'}</Tag>)}</span> },
    { title: '目标', dataIndex: 'target_count', width: 70, align: 'right' as const, render: number },
    { title: '开放端口', dataIndex: 'open_port_count', width: 85, align: 'right' as const, render: number },
    { title: 'HTTP 端点', dataIndex: 'http_count', width: 90, align: 'right' as const, render: number },
    { title: '目标进度', key: 'progress', width: 135, render: (_: unknown, r: Run) => <div><div className="step-progress"><span>{number(r.target_done)} / {number(r.target_count)}</span><span className="progress-track"><i style={{ width: `${r.target_count ? (r.target_done / r.target_count) * 100 : 0}%` }} /></span></div>{r.task_failed > 0 && <span className="cell-secondary error-text">{r.task_failed} 步失败</span>}</div> },
    { title: '创建时间', dataIndex: 'created_at', width: 125, render: (time: string) => <Tooltip title={formatTime(time)}><span className="muted">{shortTime(time)}</span></Tooltip> },
    { title: '', key: 'actions', width: 110, render: (_: unknown, run: Run) => <Space size={0}><Button type="link" size="small" onClick={() => openRun(run.id)}>结果</Button><TaskTools api={api} run={run} copy={copyRun} deleted={deletedRun} compact /></Space> },
  ]
  return <><div className="page-bar"><h1>扫描任务</h1><span className="count-badge">{number(runs.length)}</span><span className="bar-spacer" /><Refresh onClick={reload} loading={loading} /><Button type="primary" icon={<PlusOutlined aria-hidden />} onClick={openCreate}>新建任务</Button></div>{overview}<section className="table-panel"><div className="filter-bar"><Segmented value={filter} onChange={setFilter} options={[{ label: '全部', value: 'all' }, { label: `未结束 ${totals.active}`, value: 'active' }, { label: '已结束', value: 'ended' }]} /><Input prefix={<SearchOutlined />} aria-label="搜索任务" placeholder="搜索任务名称 / 目标" allowClear value={query} onChange={e => setQuery(e.target.value)} className="search-input" /></div><Table size="small" rowKey="id" columns={columns} dataSource={visible} loading={loading && !runs.length} pagination={{ defaultPageSize: 50, showSizeChanger: true, pageSizeOptions: [20, 50, 100], showTotal: total => `${total} 个任务` }} scroll={{ x: 1060 }} locale={{ emptyText: <NoData text="还没有扫描任务" /> }} /></section></>
}
