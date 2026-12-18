import { Alert, Descriptions, Modal, Table, Tag, Tooltip, Typography } from 'antd'
import { CloudServerOutlined } from '@ant-design/icons'
import { formatTime } from './api'
import { Status } from './ui'
import type { Node } from './Workers'

function ToolResources({ node }: { node: Node }) {
  const m = node.worker?.metrics
  if (m?.tools_processes === undefined) return null
  const historical = ['offline', 'released', 'unknown'].includes(node.status)
  const tools = [
    { key: 'masscan', name: 'Masscan' },
    { key: 'nmap', name: 'Nmap' },
    { key: 'web_probe', name: 'Web 采集' },
    { key: 'fingerprint', name: '指纹引擎' },
    { key: 'httpx', name: 'HTTPx CLI' },
    { key: 'nuclei', name: 'Nuclei' },
    ...(m.browser_processes !== undefined ? [{ key: 'browser', name: '浏览器 / 页面采集' }] : []),
  ]
  return (
    <>
      <div className="filter-bar">
        <strong>{historical ? '工具占用 · 最后记录' : '工具占用'}</strong>
        <span className="muted">{m.tools_processes} 个进程</span>
        <span className="bar-spacer" />
        {!historical && m.admission_paused !== undefined && (
          <Tag color={m.admission_paused ? 'orange' : 'green'}>
            {m.admission_paused ? '暂停接单' : '可接单'}
          </Tag>
        )}
      </div>
      <Table
        size="small"
        rowKey="key"
        pagination={false}
        dataSource={tools}
        columns={[
          { title: '工具', dataIndex: 'name' },
          {
            title: '进程',
            key: 'processes',
            width: 75,
            render: (_: unknown, t: { key: string }) => m[`${t.key}_processes`] ?? '—',
          },
          {
            title: <Tooltip title="工具 RSS 合计，浏览器包含子进程">RSS 内存</Tooltip>,
            key: 'rss',
            width: 120,
            render: (_: unknown, t: { key: string }) =>
              m[`${t.key}_rss_mib`] !== undefined ? `${m[`${t.key}_rss_mib`].toFixed(1)} MiB` : '—',
          },
        ]}
      />
      <Descriptions
        size="small"
        column={2}
        className="metric-caption"
        items={[
          {
            key: 'connections',
            label: '连接预算',
            children:
              m.connection_slots_used !== undefined
                ? `${m.connection_slots_used} / ${m.connection_slots_limit}`
                : '—',
          },
          {
            key: 'upload',
            label: '待上传',
            children:
              m.upload_queued_bytes !== undefined
                ? `${(m.upload_queued_bytes / 1024).toFixed(1)} KiB`
                : '—',
          },
          {
            key: 'agent',
            label: 'Agent RSS',
            children: m.agent_rss_mib !== undefined ? `${m.agent_rss_mib.toFixed(1)} MiB` : '—',
          },
          {
            key: 'peak',
            label: '工具 RSS 峰值',
            children:
              m.peak_tools_rss_mib !== undefined ? `${m.peak_tools_rss_mib.toFixed(1)} MiB` : '—',
          },
        ]}
      />
    </>
  )
}

export function NodeModal({
  node,
  close,
  openRun,
}: {
  node?: Node
  close: () => void
  openRun: (id: string) => void
}) {
  const w = node?.worker
  const m = w?.metrics
  return (
    <Modal
      open={!!node}
      centered
      width={680}
      footer={null}
      onCancel={close}
      title="节点详情"
      destroyOnHidden
    >
      <div className="wb-modal-body-scroll">
        {node && (
          <>
            <div className="node-detail-heading">
              <CloudServerOutlined />
              <h2>{node.name}</h2>
              <Status value={node.status} />
            </div>
            <Typography.Text copyable className="mono muted">
              {node.id}
            </Typography.Text>
            <div className="node-metrics">
              <div>
                <span>CPU</span>
                <b>{m?.cpu_percent !== undefined ? `${m.cpu_percent.toFixed(1)}%` : '—'}</b>
              </div>
              <div>
                <span>可用内存</span>
                <b>
                  {m?.mem_available_mib !== undefined
                    ? `${Math.round(m.mem_available_mib)} MiB`
                    : '—'}
                </b>
              </div>
              <div>
                <span>工具 RSS</span>
                <b>{m?.tools_rss_mib !== undefined ? `${m.tools_rss_mib.toFixed(1)} MiB` : '—'}</b>
              </div>
            </div>
            <div className="muted metric-caption">最后采样：{formatTime(w?.last_heartbeat)}</div>
            <Descriptions
              size="small"
              column={2}
              items={[
                { key: 'zone', label: '可用区', children: node.zone || '—', span: 1 },
                {
                  key: 'spec',
                  label: '规格',
                  children: node.cores
                    ? `${node.cores} 核 / ${(node.memory / 1024).toFixed(0)} GB`
                    : node.status === 'released'
                      ? '未记录'
                      : '待同步',
                  span: 1,
                },
                {
                  key: 'type',
                  label: '实例型号',
                  children: <span className="mono">{node.type || '—'}</span>,
                  span: 2,
                },
                { key: 'agent', label: 'Agent', children: w?.agent_version || '尚未注册', span: 1 },
                { key: 'cloud', label: '云状态', children: node.cloud?.state || '—', span: 1 },
                ...(w?.spec?.browser_ready !== undefined
                  ? [
                      {
                        key: 'browser',
                        label: '页面渲染器',
                        span: 2,
                        children: (
                          <Tooltip title={String(w.spec.browser_unavailable_reason || '')}>
                            <span>
                              <Tag color={w.spec.browser_ready ? 'success' : 'warning'}>
                                {w.spec.browser_ready ? '可用' : '不可用'}
                              </Tag>
                              {String(w.spec.browser_version || '')}
                            </span>
                          </Tooltip>
                        ),
                      },
                    ]
                  : []),
                ...((w?.nuclei_ready !== undefined || w?.spec?.nuclei_ready !== undefined)
                  ? [
                      {
                        key: 'nuclei',
                        label: 'Nuclei 引擎',
                        span: 2,
                        children: (() => {
                          const ready = Boolean(w.nuclei_ready ?? w.spec?.nuclei_ready)
                          const version = w.nuclei_version || (w.spec?.nuclei_version ? String(w.spec.nuclei_version) : '')
                          return (
                            <span>
                              <Tag color={ready ? 'success' : 'default'}>
                                {ready ? 'Nuclei 就绪' : 'Nuclei 未就绪'}
                              </Tag>
                              {version ? `v${version}` : ''}
                            </span>
                          )
                        })(),
                      },
                    ]
                  : []),
                { key: 'created', label: '创建时间', children: formatTime(node.cloud?.created_at), span: 1 },
                { key: 'updated', label: '同步时间', children: formatTime(node.cloud?.updated_at), span: 1 },
              ]}
            />
            {node.reason && (
              <Alert
                className="inline-alert"
                type={node.status === 'unknown' ? 'warning' : 'info'}
                showIcon
                title="节点状态信息"
                description={node.reason}
              />
            )}
            <ToolResources node={node} />
            <h3 className="section-caption">当前执行（{w?.active_tasks?.length || 0}）</h3>
            {w?.active_tasks?.length ? (
              <div className="node-task-list">
                {w.active_tasks.map(task => (
                  <div key={task.id}>
                    <button
                      className="text-link"
                      onClick={() => {
                        close()
                        openRun(task.run_id)
                      }}
                    >
                      {task.run_name}
                    </button>
                    <span className="mono task-targets">
                      {(task.targets?.length ? task.targets : [task.target]).join(' · ')}
                    </span>
                    <Tag>
                      {task.type === 'port'
                        ? '端口扫描'
                        : task.type === 'service'
                          ? '服务指纹'
                          : task.type === 'poc'
                            ? 'PoC 检查'
                            : 'HTTP 指纹'}
                    </Tag>
                  </div>
                ))}
              </div>
            ) : (
              <div className="compact-note">
                {node.status === 'released'
                  ? '实例已释放'
                  : node.status === 'starting'
                    ? '等待 Agent 注册'
                    : '暂无运行中任务'}
              </div>
            )}
          </>
        )}
      </div>
    </Modal>
  )
}
