import { useState } from 'react'
import { Alert, Button, Input, Pagination, Space, Table, Tabs, Tag, Tooltip } from 'antd'
import { ApiClient, type PageData, type PortResult, type TargetResult } from './api'
import { LoadError, NoData, SmallTags, Status, number, useResultLoad } from './ui'
import { HTTPTable, type OpenEvidence } from './HTTPResults'
import { useDebouncedValue } from './useLoad'
import { serviceIdentity, statusCode, queryPath } from './resultHelpers'

function PortTable({ api, runId, result, openEvidence }: { api: ApiClient; runId: string; result: TargetResult; openEvidence: OpenEvidence }) {
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const query = useDebouncedValue(search.trim())
  const [previous, setPrevious] = useState(query)
  if (previous !== query) { setPrevious(query); setPage(1) }
  const data = useResultLoad<PageData<PortResult>>(api, queryPath(runId, 'ports', { target: result.target, q: query, limit: 50, offset: (page - 1) * 50 }), ['pending', 'running'].includes(result.state))
  const serviceIDs = data.data?.items.flatMap(r => r.service_observation_id ? [r.service_observation_id] : []) || []
  const portIDs = data.data?.items.flatMap(r => r.port_observation_id ? [r.port_observation_id] : []) || []
  const columns = [
    { title: '开放端口', dataIndex: 'port', width: 100, render: (port: number) => <span className="mono port-value">{port}<small>/tcp</small></span> },
    { title: '服务', dataIndex: 'service', width: 100, render: (service: string | undefined, row: PortResult) => service ? <Tag>{service}</Tag> : <Tooltip title={row.service_reason}><span className="muted">{row.service_observation_id ? '未识别' : row.service_state === 'skipped_by_policy' ? '未执行识别' : row.service_state === 'deferred' ? '等待端口发现' : ['cancelled','failed'].includes(row.service_state || result.state) ? '未完成' : '待识别'}</span></Tooltip> },
    { title: '产品 / 版本', key: 'product', width: 215, render: (_: unknown, row: PortResult) => <span>{serviceIdentity(row)}</span> },
    { title: 'HTTP / 页面标题', key: 'http', width: 265, render: (_: unknown, row: PortResult) => row.http?.length ? <div className="port-http-list">{row.http.map(h => <button className="text-link" key={h.id} onClick={() => openEvidence(h.id)}>{statusCode(h.status_code)}<span>{h.title || h.url}</span></button>)}</div> : <span className="muted">—</span> },
    { title: '指纹', key: 'tech', width: 170, render: (_: unknown, row: PortResult) => <SmallTags items={[...new Set(row.http?.flatMap(h => h.technologies?.map(t => t.name) || []) || [])]} /> },
    { title: '', key: 'detail', width: 90, render: (_: unknown, row: PortResult) => <Space size={4}>{row.error && <Tooltip title={row.error}><span className="error-text">异常</span></Tooltip>}{row.port_observation_id && <Button size="small" type="link" onClick={() => openEvidence(row.port_observation_id!, portIDs)}>发现证据</Button>}{row.service_observation_id && <Button size="small" type="link" onClick={() => openEvidence(row.service_observation_id!, serviceIDs)}>服务详情</Button>}</Space> },
  ]
  const emptyText = query ? '没有符合条件的端口' : result.port_state === 'completed' ? '本次 TCP 全端口扫描未发现开放端口' : result.port_state === 'not_scanned' ? '该目标未执行端口扫描' : result.port_state === 'failed' ? '端口扫描失败，当前结果不完整' : result.port_state === 'cancelled' ? '端口扫描已取消，当前结果不完整' : '端口扫描尚未完成'
  return <><div className="facet-toolbar"><Input.Search className="search-input" aria-label="搜索端口和服务" placeholder="搜索端口、服务、产品" allowClear value={search} onChange={e => setSearch(e.target.value)} /><span className="muted">{number(data.data?.total)} 个端口</span></div><LoadError error={data.error} retry={() => void data.reload()} /><Table rowKey="port" size="small" columns={columns} dataSource={data.data?.items || []} loading={data.loading && !data.data} pagination={false} scroll={{ x: 880 }} locale={{ emptyText: <NoData text={emptyText} /> }} />{(data.data?.total || 0) > 50 && <div className="table-pagination"><span>{number(data.data?.total)} 个开放端口</span><Pagination size="small" current={page} pageSize={50} total={data.data?.total} showSizeChanger={false} onChange={setPage} /></div>}</>
}

export function TargetDetails({ api, runId, result, openEvidence }: { api: ApiClient; runId: string; result: TargetResult; openEvidence: OpenEvidence }) {
  const [tab, setTab] = useState(result.port_state === 'not_scanned' ? 'http' : 'ports')
  return <div className="target-detail"><div className="target-detail-heading"><span className="mono strong">{result.target}</span>{result.fingerprint_limited && <Tooltip title={`${result.fingerprint_count} 个端口进入指纹队列，其余完整保留端口发现记录`}><Tag color="warning">高开放率 · 指纹受限</Tag></Tooltip>}<span className="muted">{result.port_state === 'not_scanned' ? 'HTTP 指纹' : 'TCP 1–65535'}</span>{result.port_state !== 'not_scanned' && <Status value={result.port_state} label={result.port_state === 'completed' ? '端口扫描完成' : undefined} />}{result.port_coverage === 'partial' && <Tag color="orange">全端口覆盖未完成</Tag>}<span className="bar-spacer" /><span className="muted">步骤 {result.task_done}/{result.task_total}</span></div>{result.failure_reason && <Alert type="warning" showIcon className="inline-alert" title="部分步骤失败，当前结果不完整" description={result.failure_reason} />}<Tabs size="small" activeKey={tab} onChange={setTab} items={[...(result.port_state !== 'not_scanned' ? [{ key: 'ports', label: `开放端口 ${result.open_port_count.toLocaleString()}`, children: <PortTable api={api} runId={runId} result={result} openEvidence={openEvidence} /> }] : []), { key: 'http', label: `HTTP 探测`, children: <HTTPTable api={api} runId={runId} target={result.target} polling={['pending', 'running'].includes(result.state)} defaultStatus={result.http_count ? 'responded' : 'all'} openEvidence={openEvidence} /> }]} destroyOnHidden /></div>
}
