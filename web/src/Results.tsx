import { useEffect, useRef, useState } from 'react'
import type { Key } from 'react'
import { Alert, Button, Descriptions, Drawer, Input, Pagination, Segmented, Select, Space, Table, Tabs, Tag, Tooltip, Typography } from 'antd'
import { ArrowLeftOutlined, CheckOutlined, CopyOutlined, GlobalOutlined, HddOutlined } from '@ant-design/icons'
import { ApiClient, type Asset, type PageData, type PortResult, type Run, type TargetResult, formatTime } from './api'
import { LoadError, NoData, Refresh, SmallTags, Status, isIP, number, useLoad } from './ui'
import { RunActions } from './App'
import { TaskTools } from './TaskTools'
import { FindingsTable, FindingStatus, findingEvidence, triggerLabel } from './Findings'
import { RulePurpose, Severity } from './Library'
import { WebCollectionEvidence } from './WebCollectionEvidence'
import { HTTPScreenshot } from './HTTPScreenshot'
import { activeFingerprintStatus, webResultReasons } from './webCollectionReasons'

type TargetPage = PageData<TargetResult> & { summary: { targets: number; open_ports: number; http_endpoints: number; targets_with_errors: number; limited_targets?: number } }
const serviceIdentity = (row: { service?: string; product?: string; version?: string }) => [row.product, row.service === 'ssh' && ['2.0', '1.99', '1.5'].includes(row.version || '') ? '' : row.version].filter(Boolean).join(' · ') || '—'
const statusCode = (value?: number) => value ? <span className={`http-code ${value >= 500 ? 'red' : value >= 400 ? 'amber' : 'green'}`}>{value}</span> : <span className="muted">—</span>
const queryPath = (runId: string, endpoint: string, values: Record<string, string | number>) => `/runs/${encodeURIComponent(runId)}/${endpoint}?${new URLSearchParams(Object.fromEntries(Object.entries(values).map(([k, v]) => [k, String(v)])))}`

function useResultLoad<T>(api: ApiClient, path: string | null, polling: boolean, interval = polling ? 10000 : 0) {
  const result = useLoad<T>(api, path, interval)
  const previous = useRef<{ path: string | null; polling: boolean } | undefined>(undefined)
  const hasData = result.data !== undefined
  useEffect(() => {
    let cancelled = false
    // StrictMode may clean up and replay this setup. Commit the marker with
    // the reload so a cancelled setup cannot suppress the surviving read.
    queueMicrotask(() => {
      if (cancelled) return
      const before = previous.current
      previous.current = { path, polling }
      // Fence an in-flight live response or a fresh pre-terminal cache through
      // useLoad's existing sequence/abort path, without terminal polling.
      if (path && !polling && ((before?.path === path && before.polling) || (before?.path !== path && hasData))) void result.reload()
    })
    return () => { cancelled = true }
  }, [path, polling, hasData, result.reload])
  return result
}

function HTTPRowEvidence({ api, row }: { api: ApiClient; row: Asset }) {
  const data = useLoad<Asset>(api, `/observations/${encodeURIComponent(row.id)}`)
  const asset = data.data || row
  return <div className="target-detail"><LoadError error={data.error} retry={() => void data.reload()} />{!data.data ? <span className="muted">正在加载收集原因与证据…</span> : <WebCollectionEvidence raw={asset.evidence} finalURL={asset.url} stage={asset.browser} options={asset.web_scan_options} screenshot={asset.screenshot} statusCode={asset.status_code} error={asset.error} progress={asset.http_progress} />}</div>
}

function HTTPTable({ api, runId, target = '', query = '', defaultStatus = 'responded', polling = true, openEvidence }: { api: ApiClient; runId: string; target?: string; query?: string; defaultStatus?: string; polling?: boolean; openEvidence: (id: string) => void }) {
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(50)
  const [responseFilter, setResponseFilter] = useState(defaultStatus)
  const data = useResultLoad<PageData<Asset>>(api, queryPath(runId, 'http', { target, q: query, status: responseFilter, limit: size, offset: (page - 1) * size }), polling)
  useEffect(() => { setPage(1) }, [query, target, runId, responseFilter])
  const columns = [
    ...(!target ? [{ title: '来源目标', dataIndex: 'source_target', width: 165, render: (text: string) => <span className="mono">{text}</span> }] : []),
    { title: 'URL / 连接地址', key: 'url', width: 285, render: (_: unknown, row: Asset) => <div className="name-cell"><button className="text-link mono" onClick={() => openEvidence(row.id)}>{row.url || row.target}</button><span className="cell-secondary mono">{row.ip ? `${row.ip}:${row.port}` : row.status_code ? '未记录连接 IP' : '未建立连接'}{row.protocol ? ` · ${row.protocol.toUpperCase()}` : ''}</span></div> },
    { title: 'HTTP', key: 'code', width: 115, render: (_: unknown, row: Asset) => {
      const stage = row.browser?.js_dom || (row.web_scan_options?.js_dom !== false ? row.browser : undefined)
      return <div>{statusCode(row.status_code)}{stage && !['not_applicable', 'not_selected'].includes(stage.state) && <div><Tag color={stage.state === 'complete' ? 'success' : stage.state === 'pending' && polling ? 'processing' : 'warning'}>{stage.state === 'pending' && !polling ? 'JS/DOM 未完成' : { pending: 'JS/DOM 排队中', complete: 'JS/DOM 完成', partial: 'JS/DOM 部分完成', error: 'JS/DOM 异常' }[stage.state] || stage.state}</Tag></div>}</div>
    } },
    ...(data.data?.items.some(row => row.screenshot) ? [{ title: '首页', key: 'screenshot', width: 112, render: (_: unknown, row: Asset) => !polling && row.screenshot?.state === 'pending' ? <span className="muted">截图未完成</span> : <HTTPScreenshot api={api} asset={row} /> }] : []),
    { title: '页面标题 / Server', key: 'title', width: 230, render: (_: unknown, row: Asset) => <div className="name-cell"><Tooltip title={row.title}><span className="line-clamp">{row.title || (row.error ? '未获得页面' : '无标题')}</span></Tooltip><span className="cell-secondary">{row.server || '—'}</span></div> },
    { title: 'CMS / 框架', key: 'tech', width: 180, render: (_: unknown, row: Asset) => <SmallTags max={3} items={row.technologies?.map(t => [t.name, t.version, t.candidate ? '（候选）' : ''].filter(Boolean).join(' ')) || []} /> },
    { title: '收集状态 / 原因', key: 'error', width: 240, render: (_: unknown, row: Asset) => {
      const active = activeFingerprintStatus(row)
      return <div>{['complete', 'not_selected'].includes(active.state) && <div className="cell-secondary">{active.label}</div>}{webResultReasons(row).map(reason => <div className="cell-secondary amber" key={reason}>{reason}</div>)}{row.error && <div className="cell-secondary amber">{row.error}</div>}<Button type="link" size="small" onClick={() => openEvidence(row.id)}>查看报文</Button></div>
    } },
  ]
  return <><div className="http-response-filter"><Segmented size="small" value={responseFilter} onChange={setResponseFilter} options={[{ value: 'responded', label: '有响应' }, { value: 'no_response', label: '无响应' }, { value: 'all', label: '全部探测' }]} /></div><LoadError error={data.error} retry={() => void data.reload()} /><Table rowKey="id" size="small" columns={columns} dataSource={data.data?.items || []} expandable={{ expandedRowRender: row => <HTTPRowEvidence api={api} row={row} /> }} loading={data.loading && !data.data} scroll={{ x: target ? 1080 : 1260 }} pagination={false} locale={{ emptyText: <NoData text={responseFilter === 'responded' ? '尚未发现有 HTTP 响应的端点' : '没有符合条件的探测记录'} /> }} /><div className="table-pagination"><span>{number(data.data?.total)} 条结果</span><Pagination size="small" total={data.data?.total || 0} current={page} pageSize={size} showSizeChanger pageSizeOptions={[20, 50, 100]} onChange={(p, s) => { setPage(p); setSize(s) }} /></div></>
}

function PortTable({ api, runId, result, openEvidence }: { api: ApiClient; runId: string; result: TargetResult; openEvidence: (id: string) => void }) {
  const [page, setPage] = useState(1)
  const data = useResultLoad<PageData<PortResult>>(api, queryPath(runId, 'ports', { target: result.target, limit: 50, offset: (page - 1) * 50 }), ['pending', 'running'].includes(result.state))
  const columns = [
    { title: '开放端口', dataIndex: 'port', width: 100, render: (port: number) => <span className="mono port-value">{port}<small>/tcp</small></span> },
    { title: '服务', dataIndex: 'service', width: 100, render: (service: string | undefined, row: PortResult) => service ? <Tag>{service}</Tag> : <Tooltip title={row.service_reason}><span className="muted">{row.service_observation_id ? '未识别' : row.service_state === 'skipped_by_policy' ? '未执行识别' : row.service_state === 'deferred' ? '等待端口发现' : ['cancelled','failed'].includes(row.service_state || result.state) ? '未完成' : '待识别'}</span></Tooltip> },
    { title: '产品 / 版本', key: 'product', width: 215, render: (_: unknown, row: PortResult) => <span>{serviceIdentity(row)}</span> },
    { title: 'HTTP / 页面标题', key: 'http', width: 265, render: (_: unknown, row: PortResult) => row.http?.length ? <div className="port-http-list">{row.http.map(h => <button className="text-link" key={h.id} onClick={() => openEvidence(h.id)}>{statusCode(h.status_code)}<span>{h.title || h.url}</span></button>)}</div> : <span className="muted">—</span> },
    { title: '指纹', key: 'tech', width: 170, render: (_: unknown, row: PortResult) => <SmallTags items={[...new Set(row.http?.flatMap(h => h.technologies?.map(t => t.name) || []) || [])]} /> },
    { title: '', key: 'detail', width: 90, render: (_: unknown, row: PortResult) => <Space size={4}>{row.error && <Tooltip title={row.error}><span className="error-text">异常</span></Tooltip>}{row.port_observation_id && <Button size="small" type="link" onClick={() => openEvidence(row.port_observation_id!)}>发现证据</Button>}{row.service_observation_id && <Button size="small" type="link" onClick={() => openEvidence(row.service_observation_id!)}>服务详情</Button>}</Space> },
  ]
  const emptyText = result.port_state === 'completed' ? '本次 TCP 全端口扫描未发现开放端口' : result.port_state === 'not_scanned' ? '该目标未执行端口扫描' : result.port_state === 'failed' ? '端口扫描失败，当前结果不完整' : result.port_state === 'cancelled' ? '端口扫描已取消，当前结果不完整' : '端口扫描尚未完成'
  return <><LoadError error={data.error} retry={() => void data.reload()} /><Table rowKey="port" size="small" columns={columns} dataSource={data.data?.items || []} loading={data.loading && !data.data} pagination={false} scroll={{ x: 880 }} locale={{ emptyText: <NoData text={emptyText} /> }} />{(data.data?.total || 0) > 50 && <div className="table-pagination"><span>{number(data.data?.total)} 个开放端口</span><Pagination size="small" current={page} pageSize={50} total={data.data?.total} showSizeChanger={false} onChange={setPage} /></div>}</>
}

function TargetDetails({ api, runId, result, openEvidence }: { api: ApiClient; runId: string; result: TargetResult; openEvidence: (id: string) => void }) {
  const [tab, setTab] = useState(result.port_state === 'not_scanned' ? 'http' : 'ports')
  return <div className="target-detail"><div className="target-detail-heading"><span className="mono strong">{result.target}</span>{result.fingerprint_limited && <Tooltip title={`${result.fingerprint_count} 个端口进入指纹队列，其余完整保留端口发现记录`}><Tag color="warning">高开放率 · 指纹受限</Tag></Tooltip>}<span className="muted">{result.port_state === 'not_scanned' ? 'HTTP 指纹' : 'TCP 1–65535'}</span>{result.port_state !== 'not_scanned' && <Status value={result.port_state} label={result.port_state === 'completed' ? '端口扫描完成' : undefined} />}{result.port_coverage === 'partial' && <Tag color="orange">全端口覆盖未完成</Tag>}<span className="bar-spacer" /><span className="muted">步骤 {result.task_done}/{result.task_total}</span></div>{result.failure_reason && <Alert type="warning" showIcon className="inline-alert" title="部分步骤失败，当前结果不完整" description={result.failure_reason} />}<Tabs size="small" activeKey={tab} onChange={setTab} items={[...(result.port_state !== 'not_scanned' ? [{ key: 'ports', label: `开放端口 ${number(result.open_port_count)}`, children: <PortTable api={api} runId={runId} result={result} openEvidence={openEvidence} /> }] : []), { key: 'http', label: `HTTP 探测`, children: <HTTPTable api={api} runId={runId} target={result.target} polling={['pending', 'running'].includes(result.state)} defaultStatus={result.http_count ? 'responded' : 'all'} openEvidence={openEvidence} /> }]} destroyOnHidden /></div>
}

const packetEncoder = new TextEncoder()
function formatPacketSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB (${bytes.toLocaleString()} B)`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB (${bytes.toLocaleString()} B)`
}
function formatShortSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`
}

function parsePrimaryDecodedBytes(raw?: string): number | undefined {
  if (!raw) return undefined
  try {
    const parsed = JSON.parse(raw) as { probe?: { response?: { decoded_bytes?: number } } }
    const n = parsed?.probe?.response?.decoded_bytes
    return typeof n === 'number' && n > 0 ? n : undefined
  } catch {
    return undefined
  }
}

function PacketBlockView({ value, truncated, note }: { value: string; truncated?: boolean; note?: string }) {
  const [copied, setCopied] = useState(false)
  const size = packetEncoder.encode(value).length
  const copy = () => {
    const done = () => {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    }
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(value).then(done).catch(() => undefined)
      return
    }
    try {
      const area = document.createElement('textarea')
      area.value = value
      area.style.position = 'fixed'
      area.style.opacity = '0'
      document.body.appendChild(area)
      area.select()
      document.execCommand('copy')
      document.body.removeChild(area)
      done()
    } catch {
      // ignore fallback errors
    }
  }
  return <>
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, marginBottom: 6, flexWrap: 'wrap' }}>
      <Space size={6} wrap>
        <span className="muted mono">大小 {formatPacketSize(size)}</span>
        {truncated && <Tag color="orange">已截断</Tag>}
        {note && <span className="cell-secondary">{note}</span>}
      </Space>
      <Button size="small" icon={copied ? <CheckOutlined /> : <CopyOutlined />} onClick={copy}>{copied ? '已复制' : '复制报文'}</Button>
    </div>
    <pre className="evidence-block">{value}</pre>
  </>
}

function EvidenceDrawer({ api, id, runName, terminal, close }: { api: ApiClient; id?: string; runName?: string; terminal: boolean; close: () => void }) {
  const data = useLoad<Asset>(api, id ? `/observations/${encodeURIComponent(id)}` : null)
  const a = data.data
  const pendingStage = a?.browser?.state === 'pending' || a?.screenshot?.state === 'pending'
  const primaryDecodedBytes = a?.kind === 'http' ? parsePrimaryDecodedBytes(a.evidence) : undefined
  const bodyExcerptBytes = a?.body_excerpt ? packetEncoder.encode(a.body_excerpt).length : 0
  const bodyTruncated = !!(a?.body_excerpt && ((primaryDecodedBytes && bodyExcerptBytes < primaryDecodedBytes) || a?.truncated))
  type EvidenceBlock = { key: string; label: string; value?: string; truncated?: boolean; note?: string }
  const rawBlocks: EvidenceBlock[] = a ? [
    { key: 'receipt', label: '接收凭证', value: a.positive_port_receipt ? JSON.stringify(a.positive_port_receipt, null, 2) : '' },
    { key: 'response', label: '响应报文', value: a.response_raw, truncated: !!a.truncated, note: primaryDecodedBytes ? `原始解码正文 ${formatShortSize(primaryDecodedBytes)}` : undefined },
    { key: 'request', label: '请求报文', value: a.request_raw, truncated: !!a.truncated },
    { key: 'nuclei', label: 'Nuclei 输出', value: findingEvidence(a.evidence).jsonl },
    { key: 'banner', label: '服务 Banner', value: a.banner },
    { key: 'body', label: '响应正文', value: a.body_excerpt, truncated: bodyTruncated, note: primaryDecodedBytes && bodyExcerptBytes < primaryDecodedBytes ? `已截取前 ${formatShortSize(bodyExcerptBytes)} / 共 ${formatShortSize(primaryDecodedBytes)}` : undefined },
    { key: 'headers', label: '响应头', value: a.headers ? JSON.stringify(a.headers, null, 2) : '' },
  ] : []
  const blocks = rawBlocks.filter((x): x is EvidenceBlock & { value: string } => Boolean(x.value))
  return <Drawer open={!!id} onClose={close} title={a?.kind === 'poc' ? 'PoC 检查详情' : a?.kind === 'service' ? '服务识别详情' : a?.kind === 'port' ? '端口发现详情' : 'HTTP 结果详情'} size={840} loading={data.loading && !a} destroyOnHidden><LoadError error={data.error} retry={() => void data.reload()} />{a && <div className="evidence-content">{pendingStage && <Alert type="info" showIcon title={terminal ? "扫描已结束" : "采集阶段记录"} description="此详情保留打开时的采集记录，后续结果可能已更新。关闭详情后可从列表查看最新结果。" />}<div className="evidence-heading"><Typography.Text copyable className="mono evidence-url">{a.url || `${a.ip || a.target}:${a.port}`}</Typography.Text>{a.kind === 'poc' ? <Space><Severity value={a.severity} /><FindingStatus value={a.finding_status} purpose={a.purpose} /></Space> : a.status_code ? statusCode(a.status_code) : <Tag>{a.protocol?.toUpperCase() || 'TCP'}</Tag>}</div><Descriptions size="small" column={2} items={[{ key: 'run', label: '来源任务', children: runName || a.run_id, span: 2 }, { key: 'target', label: '探测目标', children: <span className="mono">{a.target}</span> }, { key: 'ip', label: '连接地址', children: <span className="mono">{a.ip ? `${a.ip}:${a.port}` : a.status_code || a.kind === 'poc' ? '未记录连接 IP' : '未建立连接'}</span> }, ...(a.kind === 'poc' ? [{ key: 'rule', label: '检查规则', children: `${a.rule_name || a.rule_id} · v${a.rule_revision}`, span: 2 }, { key: 'engine', label: '执行引擎', children: a.engine === 'nuclei' ? 'Nuclei' : '原生只读检查' }, { key: 'ruleid', label: '规则 ID', children: a.rule_id }, { key: 'purpose', label: '检查类型', children: <RulePurpose value={a.purpose} /> }, ...(a.verification ? [{ key: 'cve', label: '关联 CVE', children: a.verification.cves.join(' · ') }, { key: 'proof', label: '验证条件', children: a.verification.summary, span: 2 }, { key: 'upstream', label: '审核来源', children: <a href={`${a.verification.source_pin.repository}/blob/${a.verification.source_pin.revision}/${a.verification.source_pin.path}`} target="_blank" rel="noreferrer">{a.verification.source_pin.path} · {a.verification.source_pin.revision.slice(0, 12)}</a>, span: 2 }] : []), ...(a.trigger_reason ? [{ key: 'trigger', label: '触发依据', children: a.matched_products?.length ? `${a.matched_products.join(' / ')} · ${triggerLabel(a.trigger_reason)}` : triggerLabel(a.trigger_reason), span: 2 }] : [])] : a.kind === 'port' ? [{ key: 'port-result', label: '发现结果', children: 'TCP 开放' }, ...(a.positive_port_receipt ? [{ key: 'accepted', label: '凭证接收', children: formatTime(a.positive_port_receipt.accepted_at) }, { key: 'source-attempt', label: '执行版本', children: a.positive_port_receipt.source_attempt_no }, { key: 'source-batch', label: '结果批次', children: a.positive_port_receipt.batch_seq }] : [])] : a.kind === 'http' ? [{ key: 'title', label: '页面标题', children: a.title || '—', span: 2 }, { key: 'server', label: 'Server', children: a.server || '—' }] : [{ key: 'service', label: '服务', children: a.service || '未识别' }, { key: 'product', label: '产品 / 版本', children: serviceIdentity(a) }]), { key: 'time', label: '发现时间', children: formatTime(a.observed_at) }]} />{a.kind === 'poc' && a.evidence && <Alert type="info" showIcon title="检查依据" description={findingEvidence(a.evidence).summary} />}{a.error && <Alert type="warning" showIcon title="探测异常" description={a.error} />}{a.truncated && <Alert type="info" showIcon title="报文超过采集上限，已标记截断" />}{a.kind === 'http' && <><HTTPScreenshot api={api} asset={a} detail /><WebCollectionEvidence raw={a.evidence} finalURL={a.url} stage={a.browser} options={a.web_scan_options} screenshot={a.screenshot} statusCode={a.status_code} error={a.error} progress={a.http_progress} /></>}{!!a.technologies?.length && <div className="fingerprint-evidence"><h3>指纹与识别依据</h3>{a.technologies.map((t, i) => <details className="verification-check" key={`${t.name}-${i}`}><summary><Tag color={t.candidate ? 'warning' : undefined}>{t.name}{t.version && ` ${t.version}`}{t.candidate && ' · 候选'}</Tag></summary>{(t.rule_ids?.length || t.rule_id) && <div className="compact-note mono">来源规则：{(t.rule_ids || [t.rule_id]).join(' · ')}</div>}<pre className="evidence-block">{t.evidence || '未记录识别依据'}</pre></details>)}</div>}{!!a.checks?.length && <div><h3 className="section-caption">逐请求验证证据 · {a.checks.length} 次请求</h3>{a.checks.map((check, index) => <details className="verification-check" key={index}><summary>{index + 1}. {check.request_raw.split('\r\n')[0]}</summary><PacketBlockView value={check.request_raw} /><PacketBlockView value={check.response_raw} /></details>)}</div>}{blocks.length ? <Tabs size="small" items={blocks.map(block => ({ key: block.key, label: `${block.label} (${formatShortSize(packetEncoder.encode(block.value).length)})`, children: <PacketBlockView value={block.value} truncated={block.truncated} note={block.note} /> }))} /> : <div className="compact-note">{a.kind === 'port' ? '端口发现记录不包含 HTTP 报文。' : '这条历史结果未保存原始报文。'}</div>}</div>}</Drawer>
}

export function ResultsPage({ api, runs, runId, selectRun, reloadRuns, copyRun, deletedRun, active = true }: { api: ApiClient; runs: Run[]; runId: string; selectRun: (id: string) => void; reloadRuns: () => void; copyRun: (id: string) => void; deletedRun: (id: string) => void; active?: boolean }) {
  const [view, setView] = useState('targets')
  const [filter, setFilter] = useState('')
  const [query, setQuery] = useState('')
  const [draft, setDraft] = useState('')
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(50)
  const [expanded, setExpanded] = useState<Key[]>([])
  const [evidence, setEvidence] = useState<string>()
  const [info, setInfo] = useState(false)
  useEffect(() => { if (!active) { setEvidence(undefined); setInfo(false) } }, [active])
  const single = useLoad<Run>(api, runId && !runs.some(r => r.id === runId) ? `/runs/${encodeURIComponent(runId)}` : null)
  const run = runs.find(r => r.id === runId) || single.data
  const polling = !run || ['pending', 'running', 'paused'].includes(run.status)
  const infoData = useLoad<Run>(api, info && runId ? `/runs/${encodeURIComponent(runId)}` : null)
  const result = useResultLoad<TargetPage>(api, runId ? queryPath(runId, 'results', { q: query, filter, limit: size, offset: (page - 1) * size }) : null, polling, polling && view === 'targets' ? 10000 : 0)
  useEffect(() => {
    if (!active || runId || !runs.length) return
    selectRun((runs.find(r => r.status === 'running') || runs.find(r => r.open_port_count || r.http_count) || runs[0]).id)
  }, [active, runId, runs, selectRun])
  useEffect(() => { setPage(1); setExpanded([]); setEvidence(undefined); setQuery(''); setDraft(''); setFilter(''); setView('targets'); setInfo(false) }, [runId])
  const toggle = (target: string) => setExpanded(keys => keys.includes(target) ? keys.filter(k => k !== target) : [...keys, target])
  const rows = result.data?.items || []
  const columns = [
    { title: 'IP / 域名', key: 'target', width: 220, render: (_: unknown, row: TargetResult) => <div className="name-cell"><button className="text-link target-name mono" onClick={() => toggle(row.target)}>{isIP(row.target) ? <HddOutlined /> : <GlobalOutlined />}{row.target}</button>{!isIP(row.target) && <span className="cell-secondary mono">{row.ips.join(' · ') || (row.http_count ? '未记录连接 IP' : '尚无连接结果')}</span>}</div> },
    { title: '开放端口', key: 'ports', width: 275, render: (_: unknown, row: TargetResult) => row.open_port_count ? <div className="ports-cell"><span className="port-count">{number(row.open_port_count)} 个</span><div className="port-chips">{row.ports.slice(0, 12).map(port => <button key={port} onClick={() => toggle(row.target)}>{port}</button>)}{row.open_port_count > 12 && <button onClick={() => toggle(row.target)}>+{row.open_port_count - 12}</button>}</div></div> : <span className="muted">{row.port_state === 'not_scanned' ? '未执行端口扫描' : row.port_state === 'completed' ? '未发现开放端口' : row.port_state === 'failed' ? '扫描失败' : row.port_state === 'cancelled' ? '已取消' : '尚未发现'}</span> },
    { title: '服务 / 产品', key: 'services', width: 180, render: (_: unknown, row: TargetResult) => <div className="name-cell"><SmallTags items={row.services} max={3} /><Tooltip title={row.products?.join(' · ')}><span className="cell-secondary product-summary">{row.products?.join(' · ')}</span></Tooltip></div> },
    { title: 'HTTP 端点 / 页面标题', key: 'http', width: 210, render: (_: unknown, row: TargetResult) => <div className="name-cell"><span>{row.http_count ? `${number(row.http_count)} 个 HTTP 端点` : '—'}</span><Tooltip title={row.titles.join(' · ')}><span className="cell-secondary line-clamp">{row.titles.join(' · ')}</span></Tooltip></div> },
    { title: 'CMS / 框架', key: 'tech', width: 165, render: (_: unknown, row: TargetResult) => <SmallTags items={row.technologies} max={4} /> },
    { title: '进度', key: 'status', width: 110, render: (_: unknown, row: TargetResult) => <div>{row.fingerprint_limited && <Tooltip title={`识别队列 ${row.fingerprint_count} / ${row.open_port_count} 个端口；开放端口完整保留`}><Tag color="warning">指纹受限</Tag></Tooltip>}<Status value={run?.status === 'paused' && ['running', 'pending'].includes(row.state) ? 'paused' : row.state} /><div className="cell-secondary">{row.task_done}/{row.task_total} 步{(row.task_failed > 0) && <Tooltip title={`${row.error_count} 条探测异常 · ${row.task_failed} 步失败`}><span className="error-text"> · 失败</span></Tooltip>}</div></div> },
  ]
  const summary = result.data?.summary
  return <><div className="page-bar results-bar"><h1>扫描结果</h1><Select className="run-picker" showSearch optionFilterProp="label" aria-label="选择扫描任务" placeholder="选择扫描任务" value={runId || undefined} onChange={selectRun} options={[...runs, ...(run && !runs.some(r => r.id === run.id) ? [run] : [])].map(r => ({ label: r.name, value: r.id }))} />{run && <Status value={run.status} />}<span className="bar-spacer" />{run && <RunActions api={api} run={run} changed={() => { reloadRuns(); void result.reload() }} />}{run && <TaskTools key={run.id} api={api} run={run} copy={copyRun} deleted={deletedRun} />}<Button type="text" onClick={() => setInfo(true)} disabled={!run}>任务信息</Button><Refresh onClick={() => { void result.reload(); reloadRuns() }} loading={result.loading} /></div>{run && <div className="result-summary"><span>目标 <b>{number(summary?.targets ?? run.target_count)}</b></span><span>已完成 <b>{number(run.target_done)}</b></span><span>开放端口 <b>{number(summary?.open_ports ?? run.open_port_count)}</b></span><span>HTTP 端点 <b>{number(summary?.http_endpoints ?? run.http_count)}</b></span>{run.poc_enabled && <><span>漏洞验证 <b>{number(run.verification_finding_count)}</b></span>{!!run.check_match_count && <span>其他检查 <b>{number(run.check_match_count)}</b></span>}<span>发现检查 <b>{number(run.discovery_match_count)}</b><span className="muted"> / 已检查 {number(run.poc_checked_count)}</span></span></>}{!!summary?.targets_with_errors && <span className="error-text">执行失败的目标 <b>{summary.targets_with_errors}</b></span>}{!!summary?.limited_targets && <span className="amber">指纹受限 <b>{summary.limited_targets}</b></span>}<span className="bar-spacer" /><span>{run.modes.includes('port') ? 'TCP 全端口 · 服务指纹' : 'HTTP 指纹'}{run.modes.length === 2 ? ' · HTTP 指纹' : ''}</span></div>}<LoadError error={result.error || single.error} retry={() => void result.reload()} />{runId ? <section className="table-panel"><div className="filter-bar result-filters"><Segmented value={view} onChange={setView} options={[{ label: '按目标查看', value: 'targets' }, { label: 'HTTP 端点', value: 'http' }, ...(run?.poc_enabled ? [{ label: `PoC 检查 ${number(run.finding_count)}`, value: 'poc' }] : [])]} />{view === 'targets' && <Select className="result-filter" aria-label="筛选结果" value={filter} onChange={v => { setFilter(v); setPage(1) }} options={[{ value: '', label: '全部目标' }, { value: 'ports', label: '发现开放端口' }, { value: 'http', label: '有 HTTP 响应' }, { value: 'errors', label: '执行失败' }, { value: 'limited', label: '指纹受限' }, { value: 'empty', label: '未发现开放端口' }]} />}{view !== 'poc' && <Input.Search className="result-search" placeholder="搜索 IP、域名、服务或指纹" aria-label="搜索扫描结果" value={draft} allowClear onChange={e => { setDraft(e.target.value); if (!e.target.value) { setQuery(''); setPage(1) } }} onSearch={v => { setQuery(v.trim()); setPage(1) }} />}</div>{view === 'targets' ? <><Table rowKey="target" size="small" columns={columns} dataSource={rows} loading={result.loading && !result.data} pagination={false} scroll={{ x: 1120 }} expandable={{ expandedRowKeys: expanded, onExpandedRowsChange: keys => setExpanded([...keys]), expandedRowRender: row => <TargetDetails api={api} runId={runId} result={row} openEvidence={setEvidence} /> }} locale={{ emptyText: <NoData text="没有符合条件的目标" /> }} /><div className="table-pagination"><span>{number(result.data?.total)} 个目标</span><Pagination current={page} pageSize={size} total={result.data?.total || 0} showSizeChanger pageSizeOptions={[20, 50, 100]} onChange={(p, s) => { setPage(p); setSize(s); setExpanded([]) }} size="small" /></div></> : view === 'poc' ? <FindingsTable key={runId} api={api} runId={runId} polling={polling} openEvidence={setEvidence} /> : <HTTPTable api={api} runId={runId} query={query} polling={polling} openEvidence={setEvidence} />}</section> : <NoData text="请先创建扫描任务" />}<EvidenceDrawer api={api} id={evidence} runName={run?.name} terminal={!!run && !polling} close={() => setEvidence(undefined)} /><Drawer title="任务信息" size={560} open={info} onClose={() => setInfo(false)}>{run && <><h2 className="drawer-run-name">{run.name}</h2><Descriptions size="small" column={1} items={[{ key: 'id', label: '任务 ID', children: <Typography.Text copyable className="mono">{run.id}</Typography.Text> }, { key: 'mode', label: '扫描模式', children: run.modes.map(m => m === 'port' ? 'TCP 全端口 + 服务指纹' : 'HTTP + CMS / 框架').join(' · ') }, ...(run.modes.includes('http') ? [{ key: 'web-options', label: 'HTTP 方式', children: (infoData.data?.web_scan_options || run.web_scan_options) ? Object.entries(infoData.data?.web_scan_options || run.web_scan_options || {}).filter(([, on]) => on).map(([key]) => ({ passive: '被动指纹', active: '主动指纹', js_dom: 'JS / DOM', screenshot: '首页截图' })[key as 'passive' | 'active' | 'js_dom' | 'screenshot']).join(' · ') || '仅基础采集' : '历史任务策略' }] : []), { key: 'steps', label: '执行步骤', children: `${run.task_done} 完成 / ${run.task_total} 总计 · ${run.task_failed} 失败` }, { key: 'created', label: '创建时间', children: formatTime(run.created_at) }, { key: 'updated', label: '更新时间', children: formatTime(run.updated_at) }]} />{run.error && <Alert type="error" title={run.error} />}<h3 className="section-caption">原始输入（{run.input_count ?? run.targets.length} 条）</h3><LoadError error={infoData.error} retry={() => void infoData.reload()} /><pre className="target-input-list">{infoData.data?.targets.join('\n') ?? (infoData.loading ? '加载中…' : '')}</pre></>}</Drawer></>
}
