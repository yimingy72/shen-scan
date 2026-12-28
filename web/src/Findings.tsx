import { useState } from 'react'
import { App, Button, Dropdown, Input, Pagination, Segmented, Select, Space, Table, Tag, Tooltip } from 'antd'
import { DownloadOutlined, SearchOutlined } from '@ant-design/icons'
import { ApiClient, type Asset, type PageData, type RunOverview } from './api'
import { LoadError, NoData, number, saveBlob, useResultLoad } from './ui'
import { useDebouncedValue } from './useLoad'
import { RulePurpose, Severity, severityNames } from './RuleBadges'

export function findingEvidence(value = '') {
  const marker = value.indexOf('; JSONL: ')
  return marker < 0 ? { summary: value, jsonl: '' } : { summary: value.slice(0, marker), jsonl: value.slice(marker + 9) }
}
export function triggerLabel(reason = '') {
  const labels: Record<string, string> = {
    http_technology: 'HTTP 指纹匹配',
    service_product: '端口产品匹配',
    service_fingerprint_match: '端口服务指纹匹配',
    explicit_direct_rule: '定向指定规则',
    explicit_unbound_rule: '手动选择通用检查',
    legacy_all_enabled: '历史任务规则策略',
  }
  return reason.split('+').map(value => labels[value] || value).join(' + ')
}
export function FindingStatus({ value, purpose }: { value?: string; purpose?: string }) {
  return <Tag color={value === 'matched' ? 'warning' : value === 'error' ? 'error' : value === 'incomplete' ? 'gold' : undefined}>{value === 'matched' ? (purpose === 'verification' ? '已验证' : '发现') : value === 'error' ? '检测错误' : value === 'incomplete' ? '证据不足' : value === 'not_matched' ? (purpose === 'verification' ? '未证实' : '未命中') : '待确认'}</Tag>
}

type FindingsResponse = PageData<Asset> & {
  severity_counts?: Record<'critical' | 'high' | 'medium' | 'low' | 'info', number>
  summary: { matched: number; not_matched: number; error: number; incomplete?: number; verification_matched: number; discovery_matched: number }
}

const severityBadgeMeta: { key: 'critical' | 'high' | 'medium' | 'low' | 'info'; label: string; color: string }[] = [
  { key: 'critical', label: '严重 Critical', color: 'error' },
  { key: 'high', label: '高危 High', color: 'volcano' },
  { key: 'medium', label: '中危 Medium', color: 'warning' },
  { key: 'low', label: '低危 Low', color: 'processing' },
  { key: 'info', label: '信息 Info', color: 'default' },
]

export function FindingsTable({ api, runId, polling, openEvidence, onRetest }: { api: ApiClient; runId: string; polling: boolean; openEvidence: (id: string, ids?: string[]) => void; onRetest?: (a: Asset) => void }) {
  const { message } = App.useApp()
  const [status, setStatus] = useState('matched')
  const [severity, setSeverity] = useState('')
  const [purpose, setPurpose] = useState('')
  const [productDraft, setProductDraft] = useState('')
  const [draft, setDraft] = useState('')
  const query = useDebouncedValue(draft.trim())
  const product = useDebouncedValue(productDraft.trim())
  const [page, setPage] = useState(1)
  const [exporting, setExporting] = useState(false)

  const overview = useResultLoad<RunOverview>(api, `/runs/${encodeURIComponent(runId)}/overview`, polling)
  const data = useResultLoad<FindingsResponse>(api, `/runs/${encodeURIComponent(runId)}/findings?${new URLSearchParams({ status, severity, purpose, q: query, product, limit: '50', offset: String((page - 1) * 50) })}`, polling)
  const ids = data.data?.items.map(a => a.id) || []
  const checked = data.data ? data.data.summary.matched + data.data.summary.not_matched + data.data.summary.error + (data.data.summary.incomplete || 0) : 0
  const pocStage = overview.data?.stages?.find(s => s.stage === 'poc')
  const pocSummary = overview.data?.poc_summary
  const sevCounts = data.data?.severity_counts
  const emptyText = checked ? (status === 'matched' ? '当前没有命中项；可查看未命中、证据不足和检测错误' : '没有符合条件的检查记录') : polling ? '等待符合关联指纹的端点产生检查结果' : '本任务没有 PoC 检查记录；未匹配规则的端点会跳过'

  const exportFindings = async (format: 'json' | 'csv' | 'markdown') => {
    setExporting(true)
    try {
      const blob = await api.blob(`/runs/${encodeURIComponent(runId)}/findings/export?format=${format}`)
      saveBlob(`scan-${runId}-findings.${format === 'markdown' ? 'md' : format}`, blob)
    } catch (e) {
      message.error(e instanceof Error ? e.message : '导出失败')
    } finally {
      setExporting(false)
    }
  }

  const columns = [
    { title: '检查项 / 模板', key: 'rule', width: 265, render: (_: unknown, a: Asset) => <div className="name-cell"><button className="text-link strong" onClick={() => openEvidence(a.id, ids)}>{a.rule_name || a.rule_id || '未知规则'}</button><span><RulePurpose value={a.purpose} /></span><span className="cell-secondary mono">{a.template_id || a.rule_id} · v{a.rule_revision}</span></div> },
    { title: '命中目标', key: 'url', width: 280, render: (_: unknown, a: Asset) => <div className="name-cell"><span className="mono line-clamp">{a.matched_at || a.url || (a.ip && a.port ? `${a.ip}:${a.port}` : a.target)}</span><span className="cell-secondary mono">来源 {a.source_target || a.target}</span></div> },
    { title: '关联产品', key: 'product', width: 145, render: (_: unknown, a: Asset) => <span className="tag-list">{a.matched_products?.length ? a.matched_products.slice(0, 2).map(p => <Tag key={p} color="blue">{p}</Tag>) : a.matched_product ? <Tag color="blue">{a.matched_product}</Tag> : <span className="muted">—</span>}</span> },
    { title: '级别', dataIndex: 'severity', width: 75, render: (v: string) => <Severity value={v} /> },
    { title: '状态', dataIndex: 'finding_status', width: 90, render: (v: string, a: Asset) => <FindingStatus value={v} purpose={a.purpose} /> },
    {
      title: '协议 / 引擎',
      key: 'engine',
      width: 120,
      render: (_: unknown, a: Asset) => {
        const proto = (a.protocol || '').toLowerCase()
        const urlLower = (a.url || '').toLowerCase()
        const badge =
          proto === 'ssl' || a.execution_profile === 'ssl-basic-v1' || urlLower.startsWith('ssl://')
            ? { label: 'SSL', color: 'geekblue' }
            : proto === 'dns' || a.execution_profile === 'dns-basic-v1' || urlLower.startsWith('dns://')
              ? { label: 'DNS', color: 'gold' }
              : proto === 'tcp' || a.execution_profile === 'tcp-basic-v1' || urlLower.startsWith('tcp://')
                ? { label: 'TCP', color: 'purple' }
                : { label: 'HTTP', color: 'cyan' }
        return (
          <Space size={4}>
            <Tag color={badge.color}>{badge.label}</Tag>
            <Tag>{a.engine === 'nuclei' ? 'Nuclei' : '原生'}</Tag>
          </Space>
        )
      },
    },
    { title: '依据 / 匹配详情', key: 'evidence', width: 245, render: (_: unknown, a: Asset) => <div className="name-cell"><Tooltip title={a.error || findingEvidence(a.evidence).summary}><span className={`line-clamp ${a.error ? 'error-text' : 'muted'}`}>{a.error || findingEvidence(a.evidence).summary || '—'}</span></Tooltip>{(a.matcher_name || a.trigger_reason) && <span className="cell-secondary line-clamp">{[a.matcher_name ? `Matcher: ${a.matcher_name}` : '', a.trigger_reason ? triggerLabel(a.trigger_reason) : ''].filter(Boolean).join(' · ')}</span>}</div> },
    {
      title: '操作',
      key: 'details',
      width: 130,
      render: (_: unknown, a: Asset) => (
        <Space size={2}>
          <Button size="small" type="link" onClick={() => openEvidence(a.id, ids)}>详情</Button>
          {onRetest && a.rule_id && (
            <Button size="small" type="link" onClick={() => onRetest(a)}>一键复测</Button>
          )}
        </Space>
      ),
    },
  ]
  return <>
    <div className="finding-summary" style={{ flexWrap: 'wrap', gap: '8px 16px' }}>
      <span>PoC 阶段进度：<b>{number(pocStage?.completed || 0)}</b> / {number(pocStage?.total || 0)} 已完成{pocStage ? `（运行 ${number(pocStage.running)} · 排队 ${number(pocStage.queued)}${pocStage.failed ? ` · 失败 ${number(pocStage.failed)}` : ''}）` : ''}{pocSummary ? ` · 冻结 ${number(pocSummary.poc_rules_count)} 条规则` : ''}</span>
      <span className="bar-spacer" />
      <Space size={4} wrap aria-label="严重度统计">
        {severityBadgeMeta.map(item => (
          <Tag
            key={item.key}
            color={severity === item.key ? 'blue' : item.color}
            style={{ cursor: 'pointer' }}
            onClick={() => { setSeverity(prev => prev === item.key ? '' : item.key); setPage(1) }}
          >
            {item.label} {number(sevCounts?.[item.key] ?? 0)}
          </Tag>
        ))}
      </Space>
    </div>
    <div className="filter-bar" style={{ flexWrap: 'wrap' }}>
      <Segmented value={status} onChange={v => { setStatus(v); setPage(1) }} options={[{ label: `命中 ${number(data.data?.summary.matched)}`, value: 'matched' }, { label: `检测错误 ${number(data.data?.summary.error)}`, value: 'error' }, { label: `未命中 ${number(data.data?.summary.not_matched)}`, value: 'not_matched' }, { label: `证据不足 ${number(data.data?.summary.incomplete)}`, value: 'incomplete' }, { label: '全部', value: 'all' }]} />
      <Select aria-label="结果类型" value={purpose} onChange={value => { setPurpose(value); setPage(1) }} style={{ width: 135 }} options={[{ value: '', label: '全部检查' }, { value: 'verification', label: '漏洞验证' }, { value: 'discovery', label: '发现检查' }, { value: 'check', label: '其他检查' }]} />
      <Select aria-label="风险级别" value={severity} onChange={v => { setSeverity(v); setPage(1) }} style={{ width: 115 }} options={[{ label: '全部级别', value: '' }, ...Object.entries(severityNames).map(([value, label]) => ({ value, label }))]} />
      <Input aria-label="筛选产品" placeholder="按产品筛选" value={productDraft} allowClear onChange={e => { setProductDraft(e.target.value); setPage(1) }} style={{ width: 145 }} />
      <Input className="result-search" prefix={<SearchOutlined />} aria-label="搜索漏洞发现" placeholder="搜索模板 ID、名称、URL、CVE" value={draft} allowClear onChange={e => { setDraft(e.target.value); setPage(1) }} style={{ maxWidth: 250 }} />
      <Dropdown menu={{ items: [{ key: 'markdown', label: '导出 Markdown 报告' }, { key: 'csv', label: '导出漏洞结果 CSV' }, { key: 'json', label: '导出漏洞结果 JSON' }], onClick: ({ key }) => void exportFindings(key === 'markdown' ? 'markdown' : key === 'csv' ? 'csv' : 'json') }}>
        <Button size="small" icon={<DownloadOutlined />} loading={exporting}>导出</Button>
      </Dropdown>
    </div>
    {(severity || purpose || query || product) && (
      <div className="filter-summary">
        <span>筛选已启用 · {number(data.data?.total)} 条结果</span>
        <Button type="text" size="small" onClick={() => { setSeverity(''); setPurpose(''); setDraft(''); setProductDraft(''); setPage(1) }}>清空筛选</Button>
      </div>
    )}
    <LoadError error={data.error} retry={() => void data.reload()} />
    <Table rowKey="id" size="small" tableLayout="fixed" columns={columns} dataSource={data.data?.items || []} loading={data.loading && !data.data} pagination={false} scroll={{ x: 1245 }} locale={{ emptyText: <NoData text={emptyText} /> }} />
    <div className="table-pagination"><span>{number(data.data?.total)} 条记录</span><Pagination size="small" current={page} pageSize={50} total={data.data?.total || 0} showSizeChanger={false} onChange={setPage} /></div>
  </>
}
