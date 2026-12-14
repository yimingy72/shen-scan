import { lazy, Suspense, useEffect, useMemo, useState } from 'react'
import { Alert, App as AntApp, Button, Input, InputNumber, Segmented, Space, Table, Tag, Tooltip } from 'antd'
import { CloudServerOutlined, PlayCircleOutlined, SearchOutlined, StopOutlined } from '@ant-design/icons'
import { ApiClient, type CloudConfig, type CloudInstance, type Pool, type Worker, formatTime } from './api'
import { LoadError, NoData, Refresh, Status, number, relativeTime, useLoad, PageSkeleton } from './ui'
import { useDebouncedValue } from './useLoad'
import { SchedulerPanel } from './Scheduler'
import { StoragePanel } from './Storage'
const CloudSettings = lazy(() => import('./CloudSettings').then(m => ({ default: m.CloudSettings })))
const NodeDrawer = lazy(() => import('./WorkerDetails').then(m => ({ default: m.NodeDrawer })))

export type Node = { id: string; name: string; status: string; worker?: Worker; cloud?: CloudInstance; zone: string; type: string; cores: number; memory: number; reason: string }
function combineNodes(workers: Worker[], instances: CloudInstance[]) {
  const byID = new Map<string, Node>()
  const build = (id: string, w?: Worker, c?: CloudInstance): Node => {
    const reason = String(w?.spec?.drain_reason || c?.details.drain_reason || c?.details.reconcile_error || '')
    let status = c?.released ? 'released' : c?.state === 'Unknown' ? 'unknown' : w?.status || 'starting'
    if (!c?.released && (w?.status === 'draining' || c?.drain_started)) status = /interruption|recycling/i.test(reason) ? 'interruption' : 'draining'
    else if (status === 'running' || status === 'ready') status = w?.active_tasks?.length ? 'busy' : 'ready'
    return { id, name: w?.hostname || id, worker: w, cloud: c, status, zone: w?.az || String(c?.details.zone_id || ''), type: String(w?.spec?.instance_type || c?.details.instance_type || ''), cores: Number(w?.spec?.cpu_cores || c?.details.cpu_cores || 0), memory: Number(w?.spec?.memory_mib || c?.details.memory_mib || 0), reason }
  }
  const workersByInstance = new Map(workers.map(w => [w.instance_id, w]))
  for (const c of instances) byID.set(c.instance_id, build(c.instance_id, workersByInstance.get(c.instance_id), c))
  for (const w of workers) if (!byID.has(w.instance_id)) byID.set(w.instance_id, build(w.instance_id, w))
  const rank = ['interruption', 'unknown', 'offline', 'draining', 'starting', 'busy', 'ready', 'released']
  return [...byID.values()].sort((a, b) => rank.indexOf(a.status) - rank.indexOf(b.status) || a.name.localeCompare(b.name))
}

export function WorkersPage({ api, openRun, active = true }: { api: ApiClient; openRun: (id: string) => void; active?: boolean }) {
  const { message, modal } = AntApp.useApp()
  const [tab, setTab] = useState('nodes')
  const [filter, setFilter] = useState('current')
  const [search, setSearch] = useState('')
  const searchValue = useDebouncedValue(search.trim().toLowerCase(), 200)
  const [desired, setDesired] = useState(0)
  const [dirty, setDirty] = useState(false)
  const [saving, setSaving] = useState(false)
  const [maintaining, setMaintaining] = useState('')
  const [selected, setSelected] = useState<string>()
  useEffect(() => { if (!active) setSelected(undefined) }, [active])
  const nodeTab = tab === 'nodes'
  const poolData = useLoad<Pool>(api, '/worker-pool', nodeTab ? 10000 : 0)
  const workerData = useLoad<{ items: Worker[] }>(api, nodeTab ? '/workers' : null, nodeTab ? 10000 : 0)
  const cloudNodes = useLoad<{ items: CloudInstance[] }>(api, ['nodes', 'account', 'resources'].includes(tab) ? '/cloud/aliyun/instances' : null, nodeTab ? 10000 : 0)
  const cloud = useLoad<CloudConfig>(api, ['nodes', 'account', 'resources'].includes(tab) ? '/cloud/aliyun' : null)
  const pool = poolData.data
  useEffect(() => { if (pool && !dirty) setDesired(pool.desired_workers) }, [pool, dirty])
  const nodes = useMemo(() => combineNodes(workerData.data?.items || [], cloudNodes.data?.items || []), [workerData.data, cloudNodes.data])
  const live = useMemo(() => nodes.filter(n => n.status !== 'released'), [nodes])
  const attention = useMemo(() => live.filter(n => ['unknown', 'offline', 'interruption'].includes(n.status)), [live])
  const shown = useMemo(() => nodes.filter(n => (filter === 'history' ? n.status === 'released' : filter === 'attention' ? attention.includes(n) : filter === 'busy' ? n.status === 'busy' : n.status !== 'released') && `${n.name} ${n.id} ${n.zone}`.toLowerCase().includes(searchValue)), [nodes, attention, filter, searchValue])
  // Cloud ownership comes from the instance_id join, never the display name.
  // Wait for a successful inventory read before extending controls to manual nodes.
  const isManualNode = (node: Node) => !!node.worker && !node.cloud && (pool?.provider === 'manual' || (!!cloudNodes.data && !cloudNodes.error))
  const isWaitingPoolStart = (node: Node) =>
    !!node.worker && node.worker.status === 'draining' && !node.worker.maintenance && !!pool && !pool.enabled && (pool.provider === 'manual' || !node.cloud?.drain_started)
  const canSetMaintenance = (node: Node) => {
    if (!node.worker?.session_id) return false
    if (['ready', 'busy'].includes(node.status)) return true
    if (['released', 'interruption', 'unknown'].includes(node.status)) return false
    if (node.status === 'draining') {
      return isManualNode(node) && !node.worker.spec?.termination_at && (!node.reason || node.reason === 'worker pool disabled')
    }
    return !!node.worker.maintenance
  }
  const reload = async () => { await Promise.all([poolData.reload(), workerData.reload(), cloudNodes.reload(), cloud.reload()]) }
  const update = async (enabled: boolean, amount: number) => {
    if (!pool) return
    setSaving(true)
    try {
      await api.request('/worker-pool', { method: 'PATCH', body: JSON.stringify({ desired_workers: amount, enabled, expected_generation: pool.generation }) })
      setDirty(false)
      await reload()
      message.success(pool.provider === 'manual' ? (enabled ? '已启动手动节点接单调度' : '已停止接单，在途任务完成后暂停') : enabled ? `目标数量已设为 ${amount} 台` : '正在排空并释放 Worker')
    } catch (e) {
      message.error(e instanceof Error ? e.message : '更新失败')
      await poolData.reload()
    } finally {
      setSaving(false)
    }
  }
  const setMaintenance = async (node: Node) => {
    const worker = node.worker
    if (!worker) return
    if (!worker.session_id) return
    setMaintaining(worker.id)
    try {
      const result = await api.request<{ maintenance: boolean; active_tasks: number; pool_enabled?: boolean }>(`/workers/${encodeURIComponent(worker.id)}/maintenance`, { method: 'POST', body: JSON.stringify({ enabled: !worker.maintenance, expected_session_id: worker.session_id }) })
      await reload()
      message.success(isManualNode(node)
        ? result.maintenance
          ? `已暂停领取新任务${result.active_tasks ? `，${result.active_tasks} 项在途任务将正常结束` : ''}`
          : result.pool_enabled
            ? '已允许参与扫描，调度开关已同步启动，节点就绪后即可接单'
            : '已允许参与扫描；节点池运行且节点就绪后可领取新任务'
        : result.maintenance ? (result.active_tasks ? `维护已开启，等待 ${result.active_tasks} 项执行结束` : '维护已开启，节点已空闲') : '已恢复领取任务')
    } catch (e) { message.error(e instanceof Error ? e.message : '更新维护状态失败'); await workerData.reload() }
    finally { setMaintaining('') }
  }
  const apply = () => {
    if (pool?.enabled && desired < pool.desired_workers) modal.confirm({ title: `将目标数量缩减到 ${desired} 台？`, content: '多余节点会先回传结果，再释放实例。', okText: '缩减数量', cancelText: '返回', onOk: () => update(true, desired) })
    else void update(true, desired)
  }
  const renderNodeStatus = (n: Node) => {
    if (n.worker?.maintenance) {
      return <Space size={4} wrap><Status value="paused" label="已暂停" />{isManualNode(n) ? <Tag color="blue">已暂停扫描</Tag> : <Tag color="blue">维护</Tag>}</Space>
    }
    if (isWaitingPoolStart(n)) {
      return <Space size={4} wrap><Status value="stopped" label="节点池未启动" />{isManualNode(n) && <Tag color="green">允许参与</Tag>}</Space>
    }
    if (n.status === 'ready') {
      return <Space size={4} wrap><Status value="ready" label="就绪" />{isManualNode(n) && <Tag color="green">允许参与</Tag>}</Space>
    }
    return <Space size={4} wrap><Status value={n.status} />{isManualNode(n) && <Tag color="green">允许参与</Tag>}</Space>
  }
  const renderIdleTaskText = (n: Node) => {
    if (n.worker?.maintenance) return '不参与扫描'
    if (isWaitingPoolStart(n)) return '请先启动上方调度开关'
    if (n.status === 'starting') return '等待注册'
    if (n.status === 'draining' || n.status === 'interruption') return '停止领取任务'
    return '—'
  }
  const columns = [
    { title: '节点', key: 'node', width: 260, render: (_: unknown, n: Node) => <div className="node-name"><span className="node-icon"><CloudServerOutlined /></span><div className="name-cell"><button className="text-link mono" onClick={() => setSelected(n.id)}>{n.name}</button>{n.name !== n.id && <span className="cell-secondary mono">{n.id}</span>}</div></div> },
    { title: '状态', key: 'status', width: 170, render: (_: unknown, n: Node) => renderNodeStatus(n) },
    { title: '当前任务', key: 'task', width: 220, render: (_: unknown, n: Node) => n.worker?.active_tasks?.length ? <div className="name-cell"><button className="text-link" onClick={() => openRun(n.worker!.active_tasks![0].run_id)}>{n.worker.active_tasks[0].run_name}</button><span className="cell-secondary">{n.worker.active_tasks.length} 个执行步骤 · {n.worker.active_tasks.map(t => t.type).filter((v, i, a) => a.indexOf(v) === i).map(t => t === 'port' ? '端口' : t === 'service' ? '服务' : t === 'poc' ? 'PoC' : 'HTTP').join(' / ')}</span></div> : <span className="muted">{renderIdleTaskText(n)}</span> },
    { title: '规格 / 可用区', key: 'spec', width: 165, render: (_: unknown, n: Node) => <div>{n.cores ? `${n.cores} 核 / ${(n.memory / 1024).toFixed(0)} GB` : n.status === 'released' ? '未记录' : '待同步'}<div className="cell-secondary mono">{n.zone || '—'}</div></div> },
    { title: 'CPU / 可用内存', key: 'metrics', width: 155, render: (_: unknown, n: Node) => {
      const m = n.worker?.metrics
      const stale = ['offline', 'released', 'unknown'].includes(n.status)
      return m?.mem_total_mib && !stale ? <div><div className="metric-mini"><span>{m.cpu_percent?.toFixed(1) ?? '—'}%</span><span className="progress-track"><i style={{ width: `${Math.min(100, m.cpu_percent || 0)}%` }} /></span></div><span className="cell-secondary">可用 {Math.round(m.mem_available_mib || 0)} / {Math.round(m.mem_total_mib)} MiB</span></div> : <span className="muted">{stale ? '—' : '待采样'}</span>
    } },
    { title: '最后心跳', key: 'time', width: 100, render: (_: unknown, n: Node) => <Tooltip title={formatTime(n.worker?.last_heartbeat)}><span className="muted">{relativeTime(n.worker?.last_heartbeat)}</span></Tooltip> },
    { title: '', key: 'more', width: 155, render: (_: unknown, n: Node) => <Space size={0}><Button type="link" size="small" onClick={() => setSelected(n.id)}>详情</Button>{canSetMaintenance(n) && <Tooltip title={n.worker!.maintenance ? '允许参与扫描；若手动调度开关未启动将同步开启。' : '暂停只停止领取新任务，在途任务正常结束，不关闭服务器或释放实例。'}><Button type="link" size="small" loading={maintaining === n.worker!.id} disabled={!!maintaining && maintaining !== n.worker!.id} onClick={() => void setMaintenance(n)}>{isManualNode(n) ? n.worker!.maintenance ? '参与扫描' : '暂停扫描' : n.worker!.maintenance ? '恢复调度' : '维护'}</Button></Tooltip>}</Space> },
  ]
  const isManualMode = pool?.provider === 'manual'
  return <><div className="page-bar worker-page-bar"><h1>节点与设置</h1><div className="page-tabs" role="tablist" aria-label="Worker 页面">{[['nodes', '节点'], ['account', '阿里云账号'], ['resources', '资源配置'], ['scheduler', '调度策略'], ['storage', '数据存储']].map(([key, label]) => <button key={key} role="tab" aria-selected={tab === key} onClick={() => setTab(key)}>{label}</button>)}</div><span className="bar-spacer" />{!['scheduler', 'storage'].includes(tab) && <Refresh onClick={() => void reload()} loading={poolData.loading && !pool} />}</div><LoadError error={poolData.error || workerData.error || cloudNodes.error || cloud.error} retry={() => void reload()} />{tab === 'nodes' ? <>{isManualMode ? <section className="pool-toolbar manual-pool-card" aria-label="扫描节点调度开关"><div className="manual-pool-header"><div><div className="manual-pool-title">扫描节点调度开关</div><Status value={pool.enabled ? 'ready' : 'stopped'} label={pool.enabled ? '运行中 — 允许手动节点接单' : '已停止 — 暂停全部接单'} /></div><Tag>手动节点模式</Tag>{!cloud.data?.manual_locked && !cloud.data?.has_credentials && <Button size="small" type="link" onClick={() => setTab('account')}>配置阿里云</Button>}</div><div className="pool-counts"><span>在线 <b>{number(pool.healthy_workers)}</b></span><span>启动中 <b>{number(pool.starting_workers)}</b></span><span>排空 <b>{number(pool.draining_workers)}</b></span>{attention.length > 0 && <button className="text-link amber" onClick={() => setFilter('attention')}>需关注 {attention.length}</button>}</div><span className="bar-spacer" />{pool.enabled ? <Button key="manual-stop" danger icon={<StopOutlined />} disabled={saving} loading={saving} onClick={() => modal.confirm({ title: '停止手动节点接单？', content: '停止派发任务，在途任务正常完成后暂停接单。扫描结果会保留。', okText: '停止接单', cancelText: '返回', okButtonProps: { danger: true }, onOk: () => update(false, pool.desired_workers) })}>停止接单</Button> : <Button key="manual-start" type="primary" icon={<PlayCircleOutlined />} disabled={saving} loading={saving} onClick={() => void update(true, pool.desired_workers)}>启动接单</Button>}</section> : <div className="pool-toolbar"><Status value={pool?.enabled ? 'running' : 'stopped'} label={pool?.enabled ? '节点池运行中' : '节点池已停止'} />{pool && <Tag>阿里云弹性模式</Tag>}<div className="pool-counts"><span>在线 <b>{number(pool?.healthy_workers)}</b></span><span>启动中 <b>{number(pool?.starting_workers)}</b></span><span>排空 <b>{number(pool?.draining_workers)}</b></span>{attention.length > 0 && <button className="text-link amber" onClick={() => setFilter('attention')}>需关注 {attention.length}</button>}</div><span className="bar-spacer" /><label htmlFor="worker-count">目标数量</label><InputNumber id="worker-count" aria-label="目标 Worker 数量" min={0} max={1000} precision={0} value={desired} onChange={v => { setDesired(v || 0); setDirty(true) }} /><Button type="primary" icon={pool?.enabled ? undefined : <PlayCircleOutlined />} disabled={!pool || !pool.configured || saving || (!pool.enabled && desired === 0) || (pool.enabled && desired === pool.desired_workers)} loading={saving} onClick={apply}>{pool?.enabled ? '应用数量' : `启动 ${desired} 台`}</Button>{pool?.enabled && <Button danger icon={<StopOutlined />} disabled={saving} onClick={() => modal.confirm({ title: '停止 Worker 池？', content: '停止领取新任务，回传已有结果后释放全部实例。扫描结果会保留。', okText: '停止并释放', cancelText: '返回', okButtonProps: { danger: true }, onOk: () => update(false, pool.desired_workers) })}>停止</Button>}</div>}{pool?.error && <Alert className="inline-alert" type="warning" showIcon title="调度状态提示" description={pool.error} />}{pool && !isManualMode && !pool.configured && <div className="prerequisite"><span>{cloud.data?.has_credentials ? '云网络尚未就绪' : '尚未配置阿里云账号'}</span><Button size="small" type="link" onClick={() => setTab(cloud.data?.has_credentials ? 'resources' : 'account')}>前往配置</Button></div>}{nodes.some(isManualNode) && <div className="compact-note">手动节点（含主控本机）可在「参与扫描 / 暂停扫描」间独立切换；总调度开关控制全局是否派发任务。暂停只停止领取新任务，在途任务正常结束，不关闭服务或释放主机。</div>}<section className="table-panel"><div className="filter-bar"><Segmented value={filter} onChange={setFilter} options={[{ label: `当前 ${live.length}`, value: 'current' }, { label: `需关注 ${attention.length}`, value: 'attention' }, { label: '扫描中', value: 'busy' }, { label: `已释放 ${nodes.length - live.length}`, value: 'history' }]} /><Input className="search-input" prefix={<SearchOutlined />} aria-label="搜索节点" placeholder="搜索节点 / 实例 ID" allowClear value={search} onChange={e => setSearch(e.target.value)} /></div><Table rowKey="id" size="small" columns={columns} dataSource={shown} loading={workerData.loading && !workerData.data} scroll={{ x: 1060 }} pagination={{ defaultPageSize: 50, showSizeChanger: true, pageSizeOptions: [20, 50, 100], showTotal: n => `${n} 台节点` }} locale={{ emptyText: <NoData text={filter === 'current' ? isManualMode ? (pool?.enabled ? '等待手动扫描节点注册' : '调度开关已停止，点击上方「启动接单」开启派发') : (pool?.enabled ? '等待实例申请和 Agent 注册' : '节点池已停止，设置数量后启动') : '没有符合条件的节点'} /> }} /></section></> : tab === 'scheduler' ? <SchedulerPanel api={api} /> : tab === 'storage' ? <StoragePanel api={api} /> : cloud.data && <Suspense fallback={<PageSkeleton />}><CloudSettings key={`${tab}-${cloud.data.account.revision}-${cloud.data.provider || ''}`} api={api} config={cloud.data} pool={pool} active={cloudNodes.data?.items.some(n => !n.released) || false} tab={tab} reload={reload} onSwitchTab={setTab} /></Suspense>}<Suspense fallback={<PageSkeleton />}>{selected && <NodeDrawer node={nodes.find(n => n.id === selected)} close={() => setSelected(undefined)} openRun={openRun} />}</Suspense></>
}
