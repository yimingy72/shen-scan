import { lazy, Suspense, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import { Alert, App as AntApp, Button, Input, InputNumber, Modal, Segmented, Space, Table, Tag, Tooltip } from 'antd'
import { CloudServerOutlined, PlayCircleOutlined, SearchOutlined, SettingOutlined, StopOutlined } from '@ant-design/icons'
import { ApiClient, type CloudConfig, type CloudInstance, type Pool, type Worker, formatTime } from './api'
import { LoadError, NoData, Refresh, Status, number, relativeTime, useLoad, usePageVisible, PageSkeleton } from './ui'
import { useDebouncedValue } from './useLoad'

const SchedulerPanel = lazy(() => import('./Scheduler').then(m => ({ default: m.SchedulerPanel })))
const StoragePanel = lazy(() => import('./Storage').then(m => ({ default: m.StoragePanel })))
const CloudSettings = lazy(() => import('./CloudSettings').then(m => ({ default: m.CloudSettings })))
const NodeModal = lazy(() => import('./WorkerDetails').then(m => ({ default: m.NodeModal })))

export type Node = {
  id: string
  name: string
  status: string
  worker?: Worker
  cloud?: CloudInstance
  zone: string
  type: string
  cores: number
  memory: number
  reason: string
}

function combineNodes(workers: Worker[], instances: CloudInstance[]) {
  const byID = new Map<string, Node>()
  const build = (id: string, w?: Worker, c?: CloudInstance): Node => {
    const reason = String(w?.spec?.drain_reason || c?.details.drain_reason || c?.details.reconcile_error || '')
    let status = c?.released ? 'released' : c?.state === 'Unknown' ? 'unknown' : w?.status || 'starting'
    if (!c?.released && (w?.status === 'draining' || c?.drain_started)) status = /interruption|recycling/i.test(reason) ? 'interruption' : 'draining'
    else if (status === 'running' || status === 'ready') status = w?.active_tasks?.length ? 'busy' : 'ready'
    return {
      id,
      name: w?.hostname || id,
      worker: w,
      cloud: c,
      status,
      zone: w?.az || String(c?.details.zone_id || ''),
      type: String(w?.spec?.instance_type || c?.details.instance_type || ''),
      cores: Number(w?.spec?.cpu_cores || c?.details.cpu_cores || 0),
      memory: Number(w?.spec?.memory_mib || c?.details.memory_mib || 0),
      reason,
    }
  }
  const workersByInstance = new Map(workers.map(w => [w.instance_id, w]))
  for (const c of instances) byID.set(c.instance_id, build(c.instance_id, workersByInstance.get(c.instance_id), c))
  for (const w of workers) if (!byID.has(w.instance_id)) byID.set(w.instance_id, build(w.instance_id, w))
  const rank = ['interruption', 'unknown', 'offline', 'draining', 'starting', 'busy', 'ready', 'released']
  return [...byID.values()].sort((a, b) => rank.indexOf(a.status) - rank.indexOf(b.status) || a.name.localeCompare(b.name))
}

type ConfigModalTab = 'account' | 'resources' | 'scheduler' | 'storage'

export function WorkersPage({ api, openRun, active = true }: { api: ApiClient; openRun: (id: string) => void; active?: boolean }) {
  const { message, modal } = AntApp.useApp()
  const pageVisible = usePageVisible()
  const [filter, setFilter] = useState('current')
  const [search, setSearch] = useState('')
  const searchValue = useDeferredValue(useDebouncedValue(search.trim().toLowerCase(), 200))
  const [desired, setDesired] = useState(0)
  const [dirty, setDirty] = useState(false)
  const [saving, setSaving] = useState(false)
  const [maintaining, setMaintaining] = useState('')
  const [selected, setSelected] = useState<string>()
  const [configTab, setConfigTab] = useState<ConfigModalTab | null>(null)

  useEffect(() => {
    if (!active) {
      setSelected(undefined)
      setConfigTab(null)
    }
  }, [active])

  const pollMs = active && pageVisible ? 10000 : 0
  const poolData = useLoad<Pool>(api, '/worker-pool', pollMs)
  const workerData = useLoad<{ items: Worker[] }>(api, '/workers', pollMs)
  const cloudNodes = useLoad<{ items: CloudInstance[] }>(api, '/cloud/aliyun/instances', pollMs)
  const cloud = useLoad<CloudConfig>(api, '/cloud/aliyun')

  const pool = poolData.data
  useEffect(() => { if (pool && !dirty) setDesired(pool.desired_workers) }, [pool, dirty])

  const nodes = useMemo(() => combineNodes(workerData.data?.items || [], cloudNodes.data?.items || []), [workerData.data, cloudNodes.data])
  const live = useMemo(() => nodes.filter(n => n.status !== 'released'), [nodes])
  const attention = useMemo(() => live.filter(n => ['unknown', 'offline', 'interruption'].includes(n.status)), [live])
  const shown = useMemo(
    () =>
      nodes.filter(
        n =>
          (filter === 'history'
            ? n.status === 'released'
            : filter === 'attention'
              ? attention.includes(n)
              : filter === 'busy'
                ? n.status === 'busy'
                : n.status !== 'released') &&
          `${n.name} ${n.id} ${n.zone}`.toLowerCase().includes(searchValue),
      ),
    [nodes, attention, filter, searchValue],
  )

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

  const reload = async () => {
    await Promise.all([poolData.reload(), workerData.reload(), cloudNodes.reload(), cloud.reload()])
  }

  const update = async (enabled: boolean, amount: number) => {
    if (!pool) return
    setSaving(true)
    try {
      await api.request('/worker-pool', {
        method: 'PATCH',
        body: JSON.stringify({ desired_workers: amount, enabled, expected_generation: pool.generation }),
      })
      setDirty(false)
      await reload()
      message.success(
        pool.provider === 'manual'
          ? enabled ? '已启动接单调度' : '已暂停接单'
          : enabled ? `目标数量已设为 ${amount} 台` : '正在排空并释放 Worker',
      )
    } catch (e) {
      message.error(e instanceof Error ? e.message : '更新失败')
      await poolData.reload()
    } finally {
      setSaving(false)
    }
  }

  const setMaintenance = async (node: Node) => {
    const worker = node.worker
    if (!worker?.session_id) return
    setMaintaining(worker.id)
    try {
      const result = await api.request<{ maintenance: boolean; active_tasks: number; pool_enabled?: boolean }>(
        `/workers/${encodeURIComponent(worker.id)}/maintenance`,
        {
          method: 'POST',
          body: JSON.stringify({ enabled: !worker.maintenance, expected_session_id: worker.session_id }),
        },
      )
      await reload()
      message.success(result.maintenance ? '已暂停领取新任务' : '已恢复参与扫描')
    } catch (e) {
      message.error(e instanceof Error ? e.message : '更新状态失败')
      await workerData.reload()
    } finally {
      setMaintaining('')
    }
  }

  const apply = () => {
    if (pool?.enabled && desired < pool.desired_workers) {
      modal.confirm({
        title: `将目标数量缩减到 ${desired} 台？`,
        content: '多余节点将在回传结果后释放实例。',
        okText: '缩减数量',
        cancelText: '返回',
        onOk: () => update(true, desired),
      })
    } else {
      void update(true, desired)
    }
  }

  const renderNodeStatus = (n: Node) => {
    if (n.worker?.maintenance) {
      return <Status value="paused" label="已暂停" />
    }
    if (isWaitingPoolStart(n)) {
      return <Status value="stopped" label="待启动接单" />
    }
    if (n.status === 'ready') {
      return <Status value="ready" label="就绪" />
    }
    return <Status value={n.status} />
  }

  const actionsRef = useRef({ setMaintenance, openRun, canSetMaintenance, isManualNode, renderNodeStatus })
  actionsRef.current = { setMaintenance, openRun, canSetMaintenance, isManualNode, renderNodeStatus }

  const columns = useMemo(() => [
    {
      title: '节点',
      key: 'node',
      width: 240,
      render: (_: unknown, n: Node) => (
        <div className="node-name">
          <span className="node-icon"><CloudServerOutlined /></span>
          <div className="name-cell">
            <button className="text-link mono" onClick={() => setSelected(n.id)}>{n.name}</button>
            {n.name !== n.id && <span className="cell-secondary mono">{n.id}</span>}
          </div>
        </div>
      ),
    },
    {
      title: '类型',
      key: 'kind',
      width: 95,
      render: (_: unknown, n: Node) =>
        actionsRef.current.isManualNode(n) ? <Tag>本机</Tag> : <Tag color="blue">阿里云</Tag>,
    },
    {
      title: '状态',
      key: 'status',
      width: 115,
      render: (_: unknown, n: Node) => actionsRef.current.renderNodeStatus(n),
    },
    {
      title: '当前任务',
      key: 'task',
      width: 210,
      render: (_: unknown, n: Node) =>
        n.worker?.active_tasks?.length ? (
          <div className="name-cell">
            <button className="text-link" onClick={() => actionsRef.current.openRun(n.worker!.active_tasks![0].run_id)}>
              {n.worker.active_tasks[0].run_name}
            </button>
            <span className="cell-secondary wb-num">
              {n.worker.active_tasks.length} 步 ·{' '}
              {n.worker.active_tasks
                .map(t => t.type)
                .filter((v, i, a) => a.indexOf(v) === i)
                .map(t => (t === 'port' ? '端口' : t === 'service' ? '服务' : t === 'poc' ? 'PoC' : 'HTTP'))
                .join(' / ')}
            </span>
          </div>
        ) : (
          <span className="muted">—</span>
        ),
    },
    {
      title: 'CPU / 内存',
      key: 'metrics',
      width: 160,
      render: (_: unknown, n: Node) => {
        const m = n.worker?.metrics
        const stale = ['offline', 'released', 'unknown'].includes(n.status)
        return m?.mem_total_mib && !stale ? (
          <div>
            <div className="metric-mini">
              <span>{m.cpu_percent?.toFixed(1) ?? '—'}%</span>
              <span className="progress-track">
                <i style={{ width: `${Math.min(100, m.cpu_percent || 0)}%` }} />
              </span>
            </div>
            <span className="cell-secondary wb-num">
              可用 {Math.round(m.mem_available_mib || 0)} / {Math.round(m.mem_total_mib)} MiB
            </span>
          </div>
        ) : (
          <span className="muted">{stale ? '—' : '待采样'}</span>
        )
      },
    },
    {
      title: '浏览器',
      key: 'browser',
      width: 95,
      render: (_: unknown, n: Node) => {
        const ready = n.worker?.spec?.browser_ready
        if (ready === undefined) return <span className="muted">—</span>
        return (
          <Tooltip title={String(n.worker?.spec?.browser_unavailable_reason || n.worker?.spec?.browser_version || '')}>
            <Tag color={ready ? 'success' : 'warning'}>{ready ? '就绪' : '不可用'}</Tag>
          </Tooltip>
        )
      },
    },
    {
      title: 'Nuclei',
      key: 'nuclei',
      width: 110,
      render: (_: unknown, n: Node) => {
        const rawReady = n.worker?.nuclei_ready ?? n.worker?.spec?.nuclei_ready
        if (rawReady === undefined) return <span className="muted">—</span>
        const ready = Boolean(rawReady)
        const version = n.worker?.nuclei_version || (n.worker?.spec?.nuclei_version ? String(n.worker.spec.nuclei_version) : '')
        return (
          <Tooltip title={ready ? `Nuclei ${version ? `v${version}` : '已就绪'}` : '节点未就绪 nuclei'}>
            <Tag color={ready ? 'success' : 'default'}>{ready ? (version ? `v${version}` : '就绪') : '未就绪'}</Tag>
          </Tooltip>
        )
      },
    },
    {
      title: '最后心跳',
      key: 'time',
      width: 100,
      render: (_: unknown, n: Node) => (
        <Tooltip title={formatTime(n.worker?.last_heartbeat)}>
          <span className="muted">{relativeTime(n.worker?.last_heartbeat)}</span>
        </Tooltip>
      ),
    },
    {
      title: '操作',
      key: 'more',
      width: 145,
      align: 'right' as const,
      render: (_: unknown, n: Node) => (
        <Space size={0}>
          <Button type="link" size="small" onClick={() => setSelected(n.id)}>
            详情
          </Button>
          {actionsRef.current.canSetMaintenance(n) && (
            <Button
              type="link"
              size="small"
              loading={maintaining === n.worker!.id}
              disabled={!!maintaining && maintaining !== n.worker!.id}
              onClick={() => void actionsRef.current.setMaintenance(n)}
            >
              {actionsRef.current.isManualNode(n)
                ? n.worker!.maintenance ? '参与扫描' : '暂停扫描'
                : n.worker!.maintenance ? '恢复调度' : '暂停'}
            </Button>
          )}
        </Space>
      ),
    },
  ], [maintaining])

  const isManualMode = pool?.provider === 'manual'

  return (
    <>
      <div className="page-bar">
        <h1>节点配置</h1>
        <span className="count-badge wb-num">{number(live.length)}</span>
        <span className="bar-spacer" />
        <Refresh onClick={() => void reload()} loading={poolData.loading && !pool} />
        <Button icon={<SettingOutlined />} onClick={() => setConfigTab('account')}>
          云配置
        </Button>
      </div>

      <LoadError error={poolData.error || workerData.error || cloudNodes.error || cloud.error} retry={() => void reload()} />

      <section className="wb-pool-bar" aria-label="节点池调度状态">
        {isManualMode ? (
          <>
            <Status value={pool.enabled ? 'ready' : 'stopped'} label={pool.enabled ? '接单运行中' : '接单已暂停'} />
            <Tag>手动模式</Tag>
            <div className="wb-pool-counts">
              <span>在线 <b>{number(pool.healthy_workers)}</b></span>
              <span>启动中 <b>{number(pool.starting_workers)}</b></span>
              <span>排空 <b>{number(pool.draining_workers)}</b></span>
              {attention.length > 0 && (
                <button className="text-link amber" onClick={() => setFilter('attention')}>
                  需关注 {attention.length}
                </button>
              )}
            </div>
            <span className="bar-spacer" />
            {pool.enabled ? (
              <Button
                size="small"
                danger
                icon={<StopOutlined />}
                disabled={saving}
                loading={saving}
                onClick={() =>
                  modal.confirm({
                    title: '暂停手动节点接单？',
                    content: '停止派发新任务，在途任务正常完成后暂停。',
                    okText: '暂停接单',
                    cancelText: '返回',
                    okButtonProps: { danger: true },
                    onOk: () => update(false, pool.desired_workers),
                  })
                }
              >
                暂停接单
              </Button>
            ) : (
              <Button
                size="small"
                type="primary"
                icon={<PlayCircleOutlined />}
                disabled={saving}
                loading={saving}
                onClick={() => void update(true, pool.desired_workers)}
              >
                启动接单
              </Button>
            )}
          </>
        ) : (
          <>
            <Status value={pool?.enabled ? 'running' : 'stopped'} label={pool?.enabled ? '节点池运行中' : '节点池已停止'} />
            {pool && <Tag>阿里云弹性</Tag>}
            <div className="wb-pool-counts">
              <span>在线 <b>{number(pool?.healthy_workers)}</b></span>
              <span>启动中 <b>{number(pool?.starting_workers)}</b></span>
              <span>排空 <b>{number(pool?.draining_workers)}</b></span>
              {attention.length > 0 && (
                <button className="text-link amber" onClick={() => setFilter('attention')}>
                  需关注 {attention.length}
                </button>
              )}
            </div>
            <span className="bar-spacer" />
            {pool && !pool.configured && (
              <Button size="small" type="link" onClick={() => setConfigTab(cloud.data?.has_credentials ? 'resources' : 'account')}>
                {cloud.data?.has_credentials ? '云网络待就绪 →' : '绑定阿里云账号 →'}
              </Button>
            )}
            <span className="muted">目标</span>
            <InputNumber
              size="small"
              id="worker-count"
              aria-label="目标 Worker 数量"
              min={0}
              max={1000}
              precision={0}
              style={{ width: 68 }}
              value={desired}
              onChange={v => { setDesired(v || 0); setDirty(true) }}
            />
            <Button
              size="small"
              type="primary"
              icon={pool?.enabled ? undefined : <PlayCircleOutlined />}
              disabled={!pool || !pool.configured || saving || (!pool.enabled && desired === 0) || (pool.enabled && desired === pool.desired_workers)}
              loading={saving}
              onClick={apply}
            >
              {pool?.enabled ? '应用' : `启动 ${desired} 台`}
            </Button>
            {pool?.enabled && (
              <Button
                size="small"
                danger
                icon={<StopOutlined />}
                disabled={saving}
                onClick={() =>
                  modal.confirm({
                    title: '停止 Worker 池？',
                    content: '停止领取新任务，回传已有结果后释放全部实例。',
                    okText: '停止并释放',
                    cancelText: '返回',
                    okButtonProps: { danger: true },
                    onOk: () => update(false, pool.desired_workers),
                  })
                }
              >
                停止
              </Button>
            )}
          </>
        )}
      </section>

      {pool?.error && <Alert className="inline-alert" type="warning" showIcon title="调度状态提示" description={pool.error} />}

      <section className="table-panel">
        <div className="filter-bar">
          <Segmented
            value={filter}
            onChange={setFilter}
            options={[
              { label: `当前 ${live.length}`, value: 'current' },
              { label: `需关注 ${attention.length}`, value: 'attention' },
              { label: '扫描中', value: 'busy' },
              { label: `已释放 ${nodes.length - live.length}`, value: 'history' },
            ]}
          />
          <Input
            className="search-input"
            prefix={<SearchOutlined />}
            aria-label="搜索节点"
            placeholder="搜索节点 / 实例 ID"
            allowClear
            value={search}
            onChange={e => setSearch(e.target.value)}
          />
        </div>
        <Table
          rowKey="id"
          size="small"
          columns={columns}
          dataSource={shown}
          loading={workerData.loading && !workerData.data}
          scroll={{ x: 1060 }}
          pagination={{
            defaultPageSize: 50,
            showSizeChanger: true,
            pageSizeOptions: [20, 50, 100],
            showTotal: n => `${n} 台节点`,
          }}
          locale={{
            emptyText: (
              <NoData
                text={
                  filter === 'current'
                    ? isManualMode
                      ? pool?.enabled ? '等待扫描节点注册' : '点击上方「启动接单」开启派发'
                      : pool?.enabled ? '等待实例申请和 Agent 注册' : '设置目标数量后启动'
                    : '没有符合条件的节点'
                }
              />
            ),
          }}
        />
      </section>

      <Modal
        title="节点与云平台配置"
        open={!!configTab}
        centered
        width={940}
        footer={null}
        onCancel={() => setConfigTab(null)}
        destroyOnHidden
      >
        <div className="wb-modal-body-scroll">
          <div className="infra-drawer-nav">
            <Segmented
              value={configTab || 'account'}
              onChange={v => setConfigTab(v as ConfigModalTab)}
              options={[
                { label: '阿里云账号', value: 'account' },
                { label: '资源与网络', value: 'resources' },
                { label: '调度策略', value: 'scheduler' },
                { label: '数据存储', value: 'storage' },
              ]}
            />
          </div>
          {configTab === 'scheduler' ? (
            <Suspense fallback={<PageSkeleton />}>
              <SchedulerPanel api={api} />
            </Suspense>
          ) : configTab === 'storage' ? (
            <Suspense fallback={<PageSkeleton />}>
              <StoragePanel api={api} />
            </Suspense>
          ) : cloud.data ? (
            <Suspense fallback={<PageSkeleton />}>
              <CloudSettings
                key={`${configTab}-${cloud.data.account.revision}-${cloud.data.provider || ''}`}
                api={api}
                config={cloud.data}
                pool={pool}
                active={cloudNodes.data?.items.some(n => !n.released) || false}
                tab={configTab || 'account'}
                reload={reload}
                onSwitchTab={next => setConfigTab(next as ConfigModalTab)}
              />
            </Suspense>
          ) : (
            <PageSkeleton />
          )}
        </div>
      </Modal>

      <Suspense fallback={null}>
        {selected && (
          <NodeModal node={nodes.find(n => n.id === selected)} close={() => setSelected(undefined)} openRun={openRun} />
        )}
      </Suspense>
    </>
  )
}
