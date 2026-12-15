import { memo, useMemo, useState } from 'react'
import { Button, Input, Pagination, Segmented, Select, Space, Table, Tag, Tooltip } from 'antd'
import { SearchOutlined } from '@ant-design/icons'
import { ApiClient, type Asset, type PageData } from './api'
import { HTTPScreenshot } from './HTTPScreenshot'
import { LoadError, NoData, Refresh, SmallTags, number, useResultLoad } from './ui'
import { useDebouncedValue } from './useLoad'
import { prefetchEvidenceModal } from './prefetch'
import { activeFingerprintStatus, webResultReasons } from './webCollectionReasons'
import { domStateLabel, errorNames, queryPath, screenshotQuality, statusCode, WAFBadge } from './resultHelpers'

export type OpenEvidence = (id: string, ids?: string[], tab?: string) => void
const codeOptions = Array.from({ length: 500 }, (_, i) => ({ value: String(i + 100), label: String(i + 100) }))
const shotOptions = [{ value: '', label: '全部截图状态' }, ...Object.entries({ complete: '完整截图', partial: '部分截图', blank: '疑似空白', missing: '无图', pending: '排队中', error: '截图失败', non_html: '非 HTML', not_applicable: '不适用', not_selected: '未开启' }).map(([value, label]) => ({ value, label }))]

const HTTPCard = memo(function HTTPCard({ api, asset, terminal, open }: { api: ApiClient; asset: Asset; terminal: boolean; open: () => void }) {
  const quality = screenshotQuality(asset, terminal)
  return <article className="screenshot-card">
    <HTTPScreenshot api={api} asset={asset} card terminal={terminal} onPreview={open} />
    <div className="screenshot-card-body"><div className="card-status"><span className={`status-dot ${quality.tone}`}>{quality.label}</span>{statusCode(asset.status_code)}</div>
      <button className="text-link strong line-clamp" onClick={open}>{asset.title || '无页面标题'}</button>
      <Tooltip title={asset.url}><button className="text-link mono ellipsis" onClick={open}>{asset.url || asset.target}</button></Tooltip>
      <SmallTags items={asset.technologies?.map(t => t.name) || []} max={3} /><WAFBadge asset={asset} />
    </div>
  </article>
})

export const HTTPTable = memo(function HTTPTable({ api, runId, target = '', query = '', defaultStatus = 'all', polling = true, gallery = false, resetKey = 0, clearQuery, openEvidence }: { api: ApiClient; runId: string; target?: string; query?: string; defaultStatus?: string; polling?: boolean; gallery?: boolean; resetKey?: number; clearQuery?: () => void; openEvidence: OpenEvidence }) {
  const [state, setState] = useState({ page: 1, size: 50, status: defaultStatus, code: '', screenshot: '', waf: '', error_kind: '' })
  const [search, setSearch] = useState('')
  const [previousReset, setPreviousReset] = useState(resetKey)
  if (previousReset !== resetKey) { setPreviousReset(resetKey); setState(s => ({ page: 1, size: s.size, status: defaultStatus, code: '', screenshot: '', waf: '', error_kind: '' })); setSearch('') }
  const localQuery = useDebouncedValue(search.trim())
  const q = target ? localQuery : query
  // A filter change gets a new page cursor immediately, with no request for the old page.
  const identity = `${runId}:${target}:${q}`
  const [previous, setPrevious] = useState(identity)
  if (previous !== identity) { setPrevious(identity); setState(s => ({ ...s, page: 1 })) }
  const { page, size, ...facets } = state
  const data = useResultLoad<PageData<Asset>>(api, queryPath(runId, 'http', { target, q, ...facets, limit: size, offset: (page - 1) * size }), polling)
  const rows = data.data?.items || []
  const ids = useMemo(() => rows.map(a => a.id), [data.data])
  const update = (key: keyof typeof facets, value: string) => setState(s => ({ ...s, [key]: value, page: 1 }))
  const hasFilters = facets.status !== defaultStatus || !!facets.code || !!facets.screenshot || !!facets.waf || !!facets.error_kind || !!search || !!query
  const columns = useMemo(() => [
    { title: '端点 / 来源', key: 'url', width: 300, render: (_: unknown, a: Asset) => <div className="name-cell"><button className="text-link mono" onMouseEnter={prefetchEvidenceModal} onFocus={prefetchEvidenceModal} onClick={() => openEvidence(a.id, ids)}>{a.url || a.target}</button><span className="cell-secondary mono">{a.ip ? `${a.ip}:${a.port}` : '未建立连接'}{!target && a.source_target !== a.ip ? ` · ${a.source_target || a.target}` : ''}</span></div> },
    { title: 'HTTP / 防护', key: 'code', width: 152, render: (_: unknown, a: Asset) => <div className="name-cell">{statusCode(a.status_code)}<WAFBadge asset={a} /></div> },
    { title: '首页', key: 'shot', width: 132, render: (_: unknown, a: Asset) => <HTTPScreenshot api={api} asset={a} terminal={!polling} onPreview={() => openEvidence(a.id, ids, 'screenshot')} /> },
    { title: '标题 / Server', key: 'title', width: 250, render: (_: unknown, a: Asset) => <div className="name-cell"><button className="text-link line-clamp" onMouseEnter={prefetchEvidenceModal} onFocus={prefetchEvidenceModal} onClick={() => openEvidence(a.id, ids)}>{a.title || (a.status_code ? '无标题' : '未取得页面')}</button><span className="cell-secondary">{a.server || '—'}</span></div> },
    { title: '指纹', key: 'tech', width: 195, render: (_: unknown, a: Asset) => <SmallTags max={3} items={a.technologies?.map(t => `${t.name}${t.version ? ` ${t.version}` : ''}${t.candidate ? '（候选）' : ''}`) || []} /> },
    { title: '收集状态 / 原因', key: 'error', width: 240, render: (_: unknown, a: Asset) => {
      const active = activeFingerprintStatus(a)
      const dom = a.browser?.js_dom
      return <div className="name-cell"><span className="cell-secondary">{active.label}</span>{webResultReasons(a).map(reason => <span className="cell-secondary amber" key={reason}>{reason}</span>)}{a.error && <Tooltip title={a.error}><span className="amber line-clamp">{a.error}</span></Tooltip>}{dom && !['not_selected', 'not_applicable'].includes(dom.state) && <Tag color={dom.state === 'complete' ? 'success' : 'warning'}>DOM · {domStateLabel(dom.state, polling)}</Tag>}<Button type="link" size="small" onMouseEnter={prefetchEvidenceModal} onFocus={prefetchEvidenceModal} onClick={() => openEvidence(a.id, ids, 'execution')}>收集原因与证据</Button></div>
    } },
  ], [api, ids, openEvidence, polling, target])
  return <div className="http-results">
    <div className="facet-toolbar"><Segmented size="small" value={facets.status} onChange={value => update('status', value)} options={[{ value: 'all', label: '全部探测' }, { value: 'responded', label: '有响应' }, { value: 'no_response', label: '无响应' }]} />
      <Select aria-label="HTTP 状态码" className="facet-select" value={facets.code} showSearch optionFilterProp="label" onChange={v => update('code', v)} options={[{ value: '', label: '全部状态码' }, ...['1xx', '2xx', '3xx', '4xx', '5xx'].map(value => ({ value, label: value })), ...codeOptions]} />
      <Select aria-label="截图状态" className="facet-select" value={facets.screenshot} onChange={v => update('screenshot', v)} options={shotOptions} />
      <Select aria-label="WAF 指纹" className="facet-select" value={facets.waf} onChange={v => update('waf', v)} options={[{ value: '', label: '全部防护状态' }, { value: 'yes', label: '有 WAF / 防护指纹' }, { value: 'no', label: '无 WAF 指纹' }]} />
      <Select aria-label="异常类型" className="facet-select" value={facets.error_kind} onChange={v => update('error_kind', v)} options={[{ value: '', label: '全部异常类型' }, ...['none', 'timeout', 'browser', 'network', 'other'].map(value => ({ value, label: errorNames[value] }))]} />
      {target && <Input aria-label="搜索此目标的 HTTP 结果" placeholder="端口、标题、指纹" prefix={<SearchOutlined />} allowClear value={search} onChange={e => setSearch(e.target.value)} className="search-input" />}
      <Refresh onClick={() => void data.reload()} loading={data.loading} />
      {hasFilters && <Button type="text" onClick={() => { setState({ page: 1, size, status: defaultStatus, code: '', screenshot: '', waf: '', error_kind: '' }); setSearch(''); clearQuery?.() }}>清空筛选</Button>}
    </div>
    {hasFilters && <div className="filter-summary" role="status"><span>筛选结果 · {number(data.data?.total)} 条</span><Space size={4} wrap>{facets.code && <Tag closable onClose={() => update('code', '')}>HTTP {facets.code}</Tag>}{facets.screenshot && <Tag closable onClose={() => update('screenshot', '')}>{shotOptions.find(o => o.value === facets.screenshot)?.label}</Tag>}{facets.waf && <Tag closable onClose={() => update('waf', '')}>WAF {facets.waf === 'yes' ? '有' : '无'}</Tag>}{facets.error_kind && <Tag closable onClose={() => update('error_kind', '')}>{errorNames[facets.error_kind]}</Tag>}</Space></div>}
    <LoadError error={data.error} retry={() => void data.reload()} />
    {gallery ? <div className="screenshot-grid" aria-busy={data.loading}>{rows.length ? rows.map(a => <HTTPCard key={a.id} api={api} asset={a} terminal={!polling} open={() => openEvidence(a.id, ids, 'screenshot')} />) : <NoData text={data.loading ? '正在加载截图索引…' : '没有符合条件的截图记录'} />}</div>
      : <Table rowKey="id" size="small" columns={columns} dataSource={rows} loading={data.loading} scroll={{ x: 1180 }} pagination={false} locale={{ emptyText: <NoData text="没有符合条件的 HTTP 记录" /> }} />}
    <div className="table-pagination"><span role="status">{number(data.data?.total)} 条结果 · 每次仅加载 {size} 条</span><Pagination size="small" total={data.data?.total || 0} current={page} pageSize={size} showSizeChanger pageSizeOptions={[20, 50, 100]} onChange={(p, s) => setState(v => ({ ...v, page: s !== size ? 1 : p, size: s }))} /></div>
  </div>
})
