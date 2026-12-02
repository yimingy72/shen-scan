import { useState } from 'react'
import { App, Button, Drawer, Input, Pagination, Select, Space, Table, Tabs, Tag, Tooltip, Typography } from 'antd'
import { DownloadOutlined, ImportOutlined } from '@ant-design/icons'
import { ApiClient, type LibraryRule } from './api'
import { LoadError, NoData, number, useLoad } from './ui'

export interface Upstream { source_id: string; revision: string; path: string; sha256: string }
export interface OriginalRule extends Omit<LibraryRule, 'engine'> {
  catalog_sanitized_fields?: string[]
  purpose_class?: string; purpose_reasons?: string[]; execution_risk_flags?: string[]; auto_run_eligible?: boolean; engine: string; upstream?: Upstream; capabilities?: string[]; default_disabled_reason?: string; runtime_reason?: string; execution_available?: boolean
}
export function saveBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob); const link = document.createElement('a'); link.href = url; link.download = filename; link.click(); window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
export async function downloadSource(api: ApiClient, id: string) {
  saveBlob(`shen-${id}-upstream.zip`, await api.blob(`/library/sources/${encodeURIComponent(id)}/export`))
}
export function UpstreamCatalog({ api, open, close, imported }: { api: ApiClient; open: boolean; close: () => void; imported: () => void }) {
  const { message } = App.useApp()
  const [purposeClass, setPurposeClass] = useState(''); const [query, setQuery] = useState(''); const [purpose, setPurpose] = useState(''); const [page, setPage] = useState(1)
  const [selected, setSelected] = useState(''); const [busy, setBusy] = useState(false); const [importing, setImporting] = useState(false)
  const prefix = '/library/sources/nuclei-templates'
  const data = useLoad<{ items: OriginalRule[]; total: number; revision: string }>(api, open ? `${prefix}/catalog?${new URLSearchParams({ q: query, purpose, purpose_class: purposeClass, limit: '50', offset: String((page - 1) * 50) })}` : null)
  const detail = useLoad<OriginalRule>(api, selected ? `${prefix}/catalog/${encodeURIComponent(selected)}?revision=${encodeURIComponent(data.data?.revision || '')}` : null)
  const download = async () => { setBusy(true); try { await downloadSource(api, 'nuclei-templates') } catch (e) { message.error(e instanceof Error ? e.message : '下载失败') } finally { setBusy(false) } }
  const raw = async () => {
    if (!detail.data?.upstream) return
    try { const ref = detail.data.upstream; const blob = await api.blob(`${prefix}/files/raw?${new URLSearchParams({ revision: ref.revision, path: ref.path })}`); saveBlob(ref.path.split('/').pop() || 'template.yaml', blob) }
    catch (e) { message.error(e instanceof Error ? e.message : '下载失败') }
  }
  const importFingerprint = async () => {
    if (detail.data?.nuclei?.execution_profile !== 'fingerprint-http-v1' || detail.data.kind !== 'http') return
    setImporting(true)
    try {
      const original = { ...detail.data, enabled: false }
      delete original.catalog_sanitized_fields
      await api.request('/library/import', { method: 'POST', body: JSON.stringify({ format: 'json', content: JSON.stringify(original) }) })
      message.success('已保留来源与原文导入 HTTP 指纹库，默认禁用'); imported()
    } catch (e) { message.error(e instanceof Error ? e.message : '导入失败') } finally { setImporting(false) }
  }
  return <><Drawer title="Nuclei 上游原库" open={open} onClose={close} size={1180}>
    <div className="filter-bar"><Select aria-label="上游规则用途" value={purpose} onChange={v => { setPurpose(v); setPage(1) }} style={{ width: 145 }} options={[{ value: '', label: '全部用途' }, { value: 'discovery', label: '产品发现' }, { value: 'verification', label: '漏洞模板' }, { value: 'check', label: '其他检查' }]} /><Select aria-label="模板分类" value={purposeClass} onChange={v => { setPurposeClass(v); setPage(1) }} style={{ width: 140 }} options={[{value: '', label: '全部分类'}, {value: 'fingerprint', label: '产品识别'}, {value: 'vulnerability', label: '漏洞检查'}, {value: 'mixed', label: '混合用途'}, {value: 'unknown', label: '用途未确认'}]} /><Input.Search aria-label="搜索上游规则" placeholder="名称、ID、标签、产品" onSearch={v => { setQuery(v.trim()); setPage(1) }} allowClear className="result-search" /><span className="bar-spacer" /><Button icon={<DownloadOutlined />} loading={busy} disabled={!data.data?.revision} onClick={() => void download()}>下载原库 ZIP</Button></div>
    <div className="compact-note">此处保留已同步的上游原文。兼容的产品识别模板可在原文详情中导入指纹库，默认禁用；漏洞与其他检查按各自执行范围处理。</div>
    <LoadError error={data.error} retry={() => void data.reload()} />
    <Table<OriginalRule> rowKey="id" size="small" tableLayout="fixed" dataSource={data.data?.items || []} loading={data.loading && !data.data} pagination={false} scroll={{ x: 1000 }} locale={{ emptyText: <NoData text="请先完成 Nuclei 规则源更新" /> }} columns={[
      { title: '原始规则', key: 'name', width: 320, render: (_, rule) => <div className="name-cell"><button className="text-link strong" onClick={() => setSelected(rule.id)}>{rule.name}</button><Tooltip title={rule.id}><span className="cell-secondary mono line-clamp">{rule.id}</span></Tooltip></div> },
      { title: '用途 / 级别', key: 'kind', width: 150, render: (_, rule) => <Space size={3} wrap><Tooltip title={rule.purpose_reasons?.join(' · ')}><Tag>{rule.purpose_class === 'mixed' ? '混合用途' : rule.purpose_class === 'unknown' ? '用途未确认' : rule.purpose === 'discovery' ? '识别' : rule.purpose === 'verification' ? '漏洞' : '检查'}</Tag></Tooltip><Tag color={['critical', 'high'].includes(rule.severity) ? 'error' : rule.severity === 'medium' ? 'warning' : undefined}>{rule.severity}</Tag></Space> },
      { title: '关联产品', key: 'products', width: 160, render: (_, rule) => <Tooltip title={rule.applies_to?.join(' · ')}><span className="line-clamp">{rule.applies_to?.join(' · ') || '未声明'}</span></Tooltip> },
      { title: '来源路径', key: 'path', width: 240, render: (_, rule) => <Tooltip title={rule.upstream?.path}><span className="mono line-clamp">{rule.upstream?.path || '—'}</span></Tooltip> },
      { title: '状态', key: 'policy', width: 140, render: (_, rule) => <Tooltip title={[rule.runtime_reason, ...(rule.execution_risk_flags || [])].filter(Boolean).join(' · ') || (rule.purpose === 'discovery' ? '可导入 HTTP 产品识别库，启用后参与指纹识别' : '执行范围由对应检查策略决定')}><Tag>{rule.execution_available ? rule.purpose === 'discovery' ? '可导入识别库' : '可按策略执行' : '已同步 · 仅目录'}</Tag></Tooltip> },
      { title: '', key: 'detail', width: 70, render: (_, rule) => <Button type="link" size="small" onClick={() => setSelected(rule.id)}>原文</Button> },
    ]} />
    <div className="table-pagination"><span>{number(data.data?.total)} 条原始规则 <span className="mono muted">{data.data?.revision.slice(0, 12)}</span></span><Pagination size="small" current={page} pageSize={50} total={data.data?.total || 0} showSizeChanger={false} onChange={setPage} /></div>
  </Drawer><Drawer title={detail.data?.name || '原始模板'} open={!!selected} onClose={() => setSelected('')} size={850} loading={detail.loading && !detail.data}>
    <LoadError error={detail.error} retry={() => void detail.reload()} />{detail.data && <><div className="rule-source-toolbar"><Typography.Text className="mono" copyable>{detail.data.nuclei?.template_id || detail.data.id}</Typography.Text><Space>{detail.data.kind === 'http' && detail.data.nuclei?.execution_profile === 'fingerprint-http-v1' && <Button icon={<ImportOutlined />} loading={importing} onClick={() => void importFingerprint()}>导入 HTTP 指纹库</Button>}<Button icon={<DownloadOutlined />} onClick={() => void raw()}>下载原文</Button></Space></div><div className="compact-note mono">{detail.data.upstream?.path}</div><Space wrap>{detail.data.nuclei?.protocols?.map(value => <Tag key={value}>{value}</Tag>)}{detail.data.nuclei?.default_disabled_reason && <Tag color="warning">{detail.data.nuclei.default_disabled_reason}</Tag>}</Space><Tabs items={[{ key: 'yaml', label: 'YAML 原文', children: <Input.TextArea aria-label="上游 YAML 原文" className="mono rule-code" value={detail.data.template} readOnly rows={30} spellCheck={false} /> }, { key: 'metadata', label: '元信息', children: <pre className="evidence-block">{JSON.stringify({ upstream: detail.data.upstream, nuclei: detail.data.nuclei }, null, 2)}</pre> }]} /></>}
  </Drawer></>
}
