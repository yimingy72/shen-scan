import { useEffect, useState } from 'react'
import { Alert, App, Button, Input, Modal, Pagination, Select, Space, Table, Tabs, Tag, Tooltip, Typography } from 'antd'
import { CheckCircleOutlined, DownloadOutlined, ImportOutlined } from '@ant-design/icons'
import { ApiClient, type LibraryRule } from './api'
import { LoadError, NoData, number, saveBlob, useLoad } from './ui'
export { saveBlob } from './ui'
import { useDebouncedValue } from './useLoad'
import { Severity, severityNames } from './RuleBadges'

export interface Upstream { source_id: string; revision: string; path: string; sha256: string }
export interface OriginalRule extends Omit<LibraryRule, 'engine'> {
  catalog_sanitized_fields?: string[]
  purpose_class?: string; purpose_reasons?: string[]; execution_risk_flags?: string[]; auto_run_eligible?: boolean; engine: string; upstream?: Upstream; capabilities?: string[]; default_disabled_reason?: string; runtime_reason?: string; execution_available?: boolean
}
export async function downloadSource(api: ApiClient, id: string) {
  saveBlob(`shen-${id}-upstream.zip`, await api.blob(`/library/sources/${encodeURIComponent(id)}/export`))
}

const purposeClassLabels: Record<string, { label: string; color?: string }> = {
  fingerprint: { label: '产品识别', color: 'cyan' },
  vulnerability: { label: '漏洞证据', color: 'volcano' },
  mixed: { label: '混合用途', color: 'gold' },
  unknown: { label: '待确认', color: undefined },
  invalid: { label: '无效模板', color: 'error' },
}

const ALL_PROTOCOLS = new Set(['http-basic-v1', 'tcp-basic-v1', 'ssl-basic-v1', 'dns-basic-v1'])

function isUpstreamRuleCompatible(rule: Pick<OriginalRule, 'http_basic_compatible' | 'tcp_basic_compatible' | 'ssl_basic_compatible' | 'dns_basic_compatible' | 'compatible' | 'compatible_profile' | 'execution_profile' | 'nuclei'>) {
  return Boolean(
    rule.compatible ||
    rule.http_basic_compatible ||
    rule.tcp_basic_compatible ||
    rule.ssl_basic_compatible ||
    rule.dns_basic_compatible ||
    ALL_PROTOCOLS.has(rule.compatible_profile || '') ||
    ALL_PROTOCOLS.has(rule.execution_profile || '') ||
    ALL_PROTOCOLS.has(rule.nuclei?.compatible_profile || '') ||
    ALL_PROTOCOLS.has(rule.nuclei?.execution_profile || ''),
  )
}

function upstreamRuleProfile(rule: Pick<OriginalRule, 'http_basic_compatible' | 'tcp_basic_compatible' | 'ssl_basic_compatible' | 'dns_basic_compatible' | 'compatible_profile' | 'execution_profile' | 'nuclei'>) {
  return (
    rule.compatible_profile ||
    rule.execution_profile ||
    rule.nuclei?.compatible_profile ||
    rule.nuclei?.execution_profile ||
    (rule.ssl_basic_compatible
      ? 'ssl-basic-v1'
      : rule.dns_basic_compatible
        ? 'dns-basic-v1'
        : rule.tcp_basic_compatible
          ? 'tcp-basic-v1'
          : rule.http_basic_compatible
            ? 'http-basic-v1'
            : '')
  )
}

function protocolBadge(prof: string) {
  switch (prof) {
    case 'tcp-basic-v1':
      return { label: 'TCP', color: 'purple' }
    case 'ssl-basic-v1':
      return { label: 'SSL', color: 'geekblue' }
    case 'dns-basic-v1':
      return { label: 'DNS', color: 'gold' }
    default:
      return { label: 'HTTP', color: 'cyan' }
  }
}

export function NucleiUpstreamCatalogPanel({
  api,
  active = true,
  mode = 'all',
  onPromoted,
  onQuickScan,
}: {
  api: ApiClient
  active?: boolean
  mode?: 'all' | 'poc'
  onPromoted: () => void
  onQuickScan?: (ruleId: string, rule?: OriginalRule) => void
}) {
  const { message } = App.useApp()
  const [purposeClass, setPurposeClass] = useState('')
  const [severity, setSeverity] = useState('')
  const [compatible, setCompatible] = useState(mode === 'poc' ? 'true' : '')
  const [execProfile, setExecProfile] = useState('')
  const [productDraft, setProductDraft] = useState('')
  const [draft, setDraft] = useState('')
  const query = useDebouncedValue(draft.trim())
  const product = useDebouncedValue(productDraft.trim())
  const [purpose, setPurpose] = useState('')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState('')
  const [selectedRows, setSelectedRows] = useState<OriginalRule[]>([])
  const [promoteProducts, setPromoteProducts] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [promoting, setPromoting] = useState(false)
  const [batchModal, setBatchModal] = useState<{ open: boolean; enable: boolean } | null>(null)
  const [batchFallbackProducts, setBatchFallbackProducts] = useState<string[]>([])

  const prefix = '/library/sources/nuclei-templates'
  const params = new URLSearchParams({
    q: query,
    purpose: mode === 'poc' ? '' : purpose,
    purpose_class: purposeClass,
    severity,
    compatible,
    ...(execProfile ? { execution_profile: execProfile } : {}),
    product,
    ...(mode === 'poc' ? { exclude_kind: 'http' } : {}),
    limit: '50',
    offset: String((page - 1) * 50),
  })
  const data = useLoad<{ items: OriginalRule[]; total: number; revision: string }>(api, active ? `${prefix}/catalog?${params}` : null)
  const detail = useLoad<OriginalRule>(api, selected ? `${prefix}/catalog/${encodeURIComponent(selected)}?revision=${encodeURIComponent(data.data?.revision || '')}` : null)

  useEffect(() => {
    if (detail.data) {
      setPromoteProducts(detail.data.applies_to || [])
    } else {
      setPromoteProducts([])
    }
  }, [detail.data])

  useEffect(() => {
    setSelectedRows([])
  }, [query, purpose, purposeClass, severity, compatible, execProfile, product, page])

  const download = async () => {
    setBusy(true)
    try { await downloadSource(api, 'nuclei-templates') } catch (e) { message.error(e instanceof Error ? e.message : '下载失败') } finally { setBusy(false) }
  }
  const raw = async () => {
    if (!detail.data?.upstream) return
    try { const ref = detail.data.upstream; const blob = await api.blob(`${prefix}/files/raw?${new URLSearchParams({ revision: ref.revision, path: ref.path })}`); saveBlob(ref.path.split('/').pop() || 'template.yaml', blob) }
    catch (e) { message.error(e instanceof Error ? e.message : '下载失败') }
  }
  const importFingerprint = async () => {
    if (detail.data?.nuclei?.execution_profile !== 'fingerprint-http-v1' || detail.data.kind !== 'http') return
    setPromoting(true)
    try {
      const original = { ...detail.data, enabled: false }
      delete original.catalog_sanitized_fields
      await api.request('/library/import', { method: 'POST', body: JSON.stringify({ format: 'json', content: JSON.stringify(original) }) })
      message.success('已保留来源与原文导入 HTTP 指纹库，默认禁用')
      onPromoted()
    } catch (e) { message.error(e instanceof Error ? e.message : '导入失败') } finally { setPromoting(false) }
  }

  const promotePoCs = async (items: { rule_id: string; applies_to?: string[]; enabled: boolean }[], skipExisting = false, fallbackAppliesTo?: string[], batchEnable?: boolean) => {
    setPromoting(true)
    try {
      const res = await api.request<{ count: number; promoted?: number; updated?: number; skipped?: number; skipped_count?: number; errors?: { rule_id?: string; error: string }[] }>(`${prefix}/catalog/promote`, {
        method: 'POST',
        body: JSON.stringify({
          revision: data.data?.revision || undefined,
          skip_existing: skipExisting,
          enable: batchEnable,
          applies_to: fallbackAppliesTo?.length ? fallbackAppliesTo : undefined,
          items,
        }),
      })
      const enabledFlag = batchEnable ?? items[0]?.enabled
      const promotedCount = res.promoted ?? res.count
      const updatedCount = res.updated ?? 0
      const skippedCount = res.skipped_count ?? res.skipped ?? 0
      const baseMsg = items.length === 1
        ? (enabledFlag ? '已加入并启用 PoC 模板' : '已加入 PoC 库（默认禁用）')
        : `已入库 ${promotedCount} 条${updatedCount ? `（更新 ${updatedCount} 条）` : ''}${skippedCount ? `（跳过 ${skippedCount} 条已存在）` : ''}${enabledFlag ? '并启用' : '（默认禁用）'}`
      if (res.errors?.length) {
        message.warning(`${baseMsg}；另有 ${res.errors.length} 条失败：${res.errors[0].error}`)
      } else {
        message.success(baseMsg)
      }
      setSelectedRows([])
      setBatchModal(null)
      onPromoted()
      void data.reload()
      if (selected) setSelected('')
    } catch (e) {
      message.error(e instanceof Error ? e.message : '加入 PoC 库失败')
    } finally {
      setPromoting(false)
    }
  }

  const clearFilters = () => {
    setPurpose('')
    setPurposeClass('')
    setSeverity('')
    setCompatible('')
    setProductDraft('')
    setDraft('')
    setPage(1)
  }

  return <>
    <div className="filter-bar" style={{ flexWrap: 'wrap' }}>
      {mode === 'all' && (
        <Select aria-label="上游规则用途" value={purpose} onChange={v => { setPurpose(v); setPage(1) }} style={{ width: 130 }} options={[{ value: '', label: '全部用途' }, { value: 'discovery', label: '产品发现' }, { value: 'verification', label: '漏洞模板' }, { value: 'check', label: '其他检查' }]} />
      )}
      <Select aria-label="兼容状态" value={compatible} onChange={v => { setCompatible(v); setPage(1) }} style={{ width: 195 }} options={[{ value: '', label: '全部兼容性' }, { value: 'true', label: '兼容（HTTP / TCP / SSL / DNS）' }, { value: 'false', label: '暂不支持执行' }]} />
      <Select aria-label="协议通道" value={execProfile} onChange={v => { setExecProfile(v); if (v) setCompatible('true'); setPage(1) }} style={{ width: 175 }} options={[{ value: '', label: '全部协议' }, { value: 'http-basic-v1', label: 'HTTP (http-basic-v1)' }, { value: 'tcp-basic-v1', label: 'TCP (tcp-basic-v1)' }, { value: 'ssl-basic-v1', label: 'SSL (ssl-basic-v1)' }, { value: 'dns-basic-v1', label: 'DNS (dns-basic-v1)' }]} />
      <Select aria-label="风险级别" value={severity} onChange={v => { setSeverity(v); setPage(1) }} style={{ width: 115 }} options={[{ value: '', label: '全部级别' }, ...Object.entries(severityNames).map(([value, label]) => ({ value, label }))]} />
      <Select aria-label="模板分类" value={purposeClass} onChange={v => { setPurposeClass(v); setPage(1) }} style={{ width: 130 }} options={[{ value: '', label: '全部分类' }, ...(mode === 'all' ? [{ value: 'fingerprint', label: '产品识别' }] : []), { value: 'vulnerability', label: '漏洞检查' }, { value: 'mixed', label: '混合用途' }, { value: 'unknown', label: '用途未确认' }]} />
      <Input aria-label="筛选产品" placeholder="关联产品" value={productDraft} allowClear onChange={e => { setProductDraft(e.target.value); setPage(1) }} style={{ width: 130 }} />
      <Input.Search aria-label="搜索上游规则" placeholder="名称、ID、CVE、标签或路径" value={draft} onChange={e => setDraft(e.target.value)} onSearch={v => { setDraft(v.trim()); setPage(1) }} allowClear className="result-search" style={{ maxWidth: 260 }} />
      {(purpose || purposeClass || severity || compatible || execProfile || product || query) && <Button type="link" size="small" onClick={() => { setExecProfile(''); clearFilters() }}>清空</Button>}
      <Button icon={<DownloadOutlined />} loading={busy} disabled={!data.data?.revision} onClick={() => void download()}>下载原库 ZIP</Button>
    </div>
    {!!selectedRows.length && (
      <div className="library-selection">
        <span>已选 <b>{number(selectedRows.length)}</b> 条兼容模板（最多 100 条）</span>
        <Button size="small" type="text" onClick={() => setSelectedRows([])}>清空选择</Button>
        <span className="bar-spacer" />
        <Button size="small" loading={promoting} onClick={() => { setBatchFallbackProducts([]); setBatchModal({ open: true, enable: false }) }}>批量审核入库</Button>
        <Button size="small" type="primary" loading={promoting} onClick={() => { setBatchFallbackProducts([]); setBatchModal({ open: true, enable: true }) }}>批量入库并启用</Button>
      </div>
    )}
    <LoadError error={data.error} retry={() => void data.reload()} />
    <Table<OriginalRule>
      rowKey="id"
      size="small"
      tableLayout="fixed"
      rowSelection={{
        selectedRowKeys: selectedRows.map(r => r.id),
        onChange: (_, rows) => setSelectedRows(rows.filter(Boolean).slice(0, 100)),
        getCheckboxProps: r => ({
          disabled: r.kind !== 'poc' || !isUpstreamRuleCompatible(r) || !!r.promoted,
          'aria-label': `选择上游模板 ${r.name}`,
        }),
      }}
      dataSource={data.data?.items || []}
      loading={data.loading && !data.data}
      pagination={false}
      scroll={{ x: 1180 }}
      locale={{ emptyText: <NoData text="没有匹配的上游模板（请确认已完成 Nuclei 规则源同步或调整筛选条件）" /> }}
      columns={[
        {
          title: '上游模板', key: 'name', width: 290, render: (_, rule) => (
            <div className="name-cell">
              <button className="text-link strong" onClick={() => setSelected(rule.id)}>{rule.name}</button>
              <Space size={4} wrap>
                {rule.cves?.slice(0, 2).map(cve => <Tag key={cve} color="magenta">{cve}</Tag>)}
                {rule.promoted && <Tag color="success">已入库</Tag>}
              </Space>
              <Tooltip title={rule.upstream?.path || rule.id}><span className="cell-secondary mono line-clamp">{rule.template_id || rule.id} · {rule.upstream?.path || '—'}</span></Tooltip>
            </div>
          ),
        },
        {
          title: '用途 / 级别 / 风险', key: 'kind', width: 175, render: (_, rule) => {
            const cls = purposeClassLabels[rule.purpose_class || 'unknown'] || { label: rule.purpose_class || '未知' }
            return (
              <Space size={4} wrap>
                <Tooltip title={rule.purpose_reasons?.join(' · ')}><Tag color={cls.color}>{cls.label}</Tag></Tooltip>
                <Severity value={rule.severity} />
                {rule.execution_risk_flags?.slice(0, 2).map(flag => <Tag key={flag} color="warning">{flag}</Tag>)}
              </Space>
            )
          },
        },
        {
          title: '关联产品', key: 'products', width: 155, render: (_, rule) => rule.applies_to?.length ? (
            <Tooltip title={rule.applies_to.join(' · ')}><span className="tag-list">{rule.applies_to.slice(0, 2).map(p => <Tag key={p}>{p}</Tag>)}{rule.applies_to.length > 2 && <Tag>+{rule.applies_to.length - 2}</Tag>}</span></Tooltip>
          ) : <span className="muted">未声明（审核时指定）</span>,
        },
        {
          title: '协议 / 兼容性', key: 'compat', width: 205, render: (_, rule) => {
            const prof = upstreamRuleProfile(rule)
            const compat = isUpstreamRuleCompatible(rule)
            const badge = protocolBadge(prof)
            return rule.kind === 'http' ? (
              <Tag color="cyan">HTTP 指纹模板（隔离）</Tag>
            ) : compat ? (
              <Space size={4}>
                <Tag color={badge.color}>{badge.label}</Tag>
                <Tooltip title={rule.applies_to?.length ? `符合 ${prof} 静态只读子集，可安全入库执行` : '模板语法兼容，可由标签推断或审核指定产品后入库'}>
                  <Tag color="success" icon={<CheckCircleOutlined />}>兼容 · 可审核入库</Tag>
                </Tooltip>
              </Space>
            ) : (
              <Tooltip title={rule.compatibility_reason || rule.runtime_reason || '超出 http/tcp/ssl/dns 静态只读安全范围'}>
                <Tag>不支持 · 仅目录</Tag>
              </Tooltip>
            )
          },
        },
        {
          title: '状态', key: 'policy', width: 120, render: (_, rule) => (
            <Tag>{rule.promoted ? '已加入 PoC 库' : 'pending_review'}</Tag>
          ),
        },
        {
          title: '操作', key: 'detail', width: 230, render: (_, rule) => (
            <Space size={4}>
              <Button type="link" size="small" onClick={() => setSelected(rule.id)}>预览与审核</Button>
              {rule.kind === 'poc' && isUpstreamRuleCompatible(rule) && onQuickScan && (
                <Button type="link" size="small" onClick={() => onQuickScan(rule.id, rule)}>单漏洞检测</Button>
              )}
              {rule.kind === 'poc' && isUpstreamRuleCompatible(rule) && !rule.promoted && (
                <Tooltip title={rule.applies_to?.length ? '直接加入并启用该 PoC 模板' : '缺少产品绑定，请点击“预览与审核”指定关联产品'}>
                  <Button
                    type="link"
                    size="small"
                    disabled={!rule.applies_to?.length || promoting}
                    onClick={() => void promotePoCs([{ rule_id: rule.id, applies_to: rule.applies_to, enabled: true }])}
                  >
                    加入并启用
                  </Button>
                </Tooltip>
              )}
            </Space>
          ),
        },
      ]}
    />
    <div className="table-pagination"><span>{number(data.data?.total)} 条原始规则 <span className="mono muted">{data.data?.revision.slice(0, 12)}</span></span><Pagination size="small" current={page} pageSize={50} total={data.data?.total || 0} showSizeChanger={false} onChange={setPage} /></div>
    <Modal
      title={detail.data?.name || '原始模板审核'}
      open={!!selected}
      centered
      width={860}
      footer={null}
      onCancel={() => setSelected('')}
      destroyOnHidden
      loading={detail.loading && !detail.data}
    >
      <div className="wb-modal-body-scroll">
      <LoadError error={detail.error} retry={() => void detail.reload()} />
      {detail.data && <>
        <div className="rule-source-toolbar" style={{ flexWrap: 'wrap' }}>
          <Space wrap>
            <Typography.Text className="mono" copyable>{detail.data.nuclei?.template_id || detail.data.id}</Typography.Text>
            <Severity value={detail.data.severity} />
            {detail.data.cves?.map(cve => <Tag key={cve} color="magenta">{cve}</Tag>)}
            {detail.data.promoted && <Tag color="success">已入库</Tag>}
          </Space>
          <Space wrap>
            {detail.data.kind === 'http' && detail.data.nuclei?.execution_profile === 'fingerprint-http-v1' && (
              <Button icon={<ImportOutlined />} loading={promoting} onClick={() => void importFingerprint()}>导入 HTTP 指纹库</Button>
            )}
            {detail.data.kind === 'poc' && isUpstreamRuleCompatible(detail.data) && !detail.data.promoted && (
              <>
                <Button
                  icon={<ImportOutlined />}
                  loading={promoting}
                  disabled={!promoteProducts.length}
                  onClick={() => void promotePoCs([{ rule_id: detail.data!.id, applies_to: promoteProducts, enabled: false }])}
                >
                  加入 PoC 库（默认禁用）
                </Button>
                <Button
                  type="primary"
                  icon={<CheckCircleOutlined />}
                  loading={promoting}
                  disabled={!promoteProducts.length}
                  onClick={() => void promotePoCs([{ rule_id: detail.data!.id, applies_to: promoteProducts, enabled: true }])}
                >
                  加入并启用 PoC
                </Button>
              </>
            )}
            <Button icon={<DownloadOutlined />} onClick={() => void raw()}>下载原文</Button>
          </Space>
        </div>
        <div className="compact-note mono">{detail.data.upstream?.path} · SHA-256 {detail.data.upstream?.sha256?.slice(0, 16)}…</div>
        {detail.data.kind === 'poc' && (() => {
          const compat = isUpstreamRuleCompatible(detail.data)
          const prof = upstreamRuleProfile(detail.data)
          const profDesc: Record<string, string> = {
            'http-basic-v1': 'http-basic-v1 兼容性校验通过（GET/HEAD、≤3 静态同源请求）',
            'tcp-basic-v1': 'tcp-basic-v1 兼容性校验通过（静态只读 TCP/Network 探测，受控代理执行）',
            'ssl-basic-v1': 'ssl-basic-v1 兼容性校验通过（静态只读 SSL/TLS 配置核查，受控代理执行）',
            'dns-basic-v1': 'dns-basic-v1 兼容性校验通过（只读公开域名 DNS 记录核查，禁止 AXFR/ANY）',
          }
          return (
            <Alert
              className="inline-alert"
              showIcon
              type={compat ? 'success' : 'warning'}
              title={compat ? (profDesc[prof] || `${prof} 兼容性校验通过`) : '该模板超出安全只读执行范围，仅保留目录浏览'}
              description={compat ? (detail.data.execution_risk_flags?.length ? `风险标记：${detail.data.execution_risk_flags.join(', ')}（入库后需显式手动指定或复核）` : '无高危执行标记；入库并启用后可按指纹精准匹配执行') : (detail.data.compatibility_reason || detail.data.runtime_reason)}
            />
          )
        })()}
        {detail.data.kind === 'poc' && isUpstreamRuleCompatible(detail.data) && !detail.data.promoted && (
          <div className="fp-provenance-box" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
              <strong>关联产品绑定（applies_to，必填）</strong>
              <span className="muted">PoC 仅对命中对应产品的 HTTP / 端口服务资产派发，绝不无条件遍历目标</span>
            </div>
            <Select
              mode="tags"
              tokenSeparators={[',']}
              aria-label="绑定关联产品"
              placeholder="输入或确认产品名，例如 ssh、redis、mysql、minio、grafana"
              value={promoteProducts}
              onChange={vals => setPromoteProducts(vals.map(v => v.trim()).filter(Boolean))}
              style={{ width: '100%' }}
            />
          </div>
        )}
        <Space wrap style={{ marginBottom: 8 }}>{detail.data.nuclei?.protocols?.map(value => <Tag key={value}>{value}</Tag>)}{detail.data.nuclei?.default_disabled_reason && <Tag color="warning">{detail.data.nuclei.default_disabled_reason}</Tag>}</Space>
        <Tabs items={[{ key: 'yaml', label: 'YAML 原文', children: <Input.TextArea aria-label="上游 YAML 原文" className="mono rule-code" value={detail.data.template} readOnly rows={20} spellCheck={false} /> }, { key: 'metadata', label: '元信息与兼容性详情', children: <pre className="evidence-block">{JSON.stringify({ upstream: detail.data.upstream, nuclei: detail.data.nuclei, http_basic_compatible: detail.data.http_basic_compatible, compatibility_reason: detail.data.compatibility_reason, purpose_reasons: detail.data.purpose_reasons }, null, 2)}</pre> }]} />
      </>}
      </div>
    </Modal>
    <Modal
      title={batchModal?.enable ? '确认批量入库并启用 PoC 模板' : '确认批量审核入库（默认禁用）'}
      open={Boolean(batchModal?.open)}
      centered
      width={640}
      onCancel={() => setBatchModal(null)}
      destroyOnHidden
      footer={
        <Space>
          <Button onClick={() => setBatchModal(null)}>取消</Button>
          <Button
            type="primary"
            loading={promoting}
            onClick={() => void promotePoCs(
              selectedRows.map(r => ({
                rule_id: r.id,
                applies_to: r.applies_to?.length ? r.applies_to : (batchFallbackProducts.length ? batchFallbackProducts : undefined),
                enabled: Boolean(batchModal?.enable),
              })),
              true,
              batchFallbackProducts,
              Boolean(batchModal?.enable),
            )}
          >
            {batchModal?.enable ? '确认入库并启用' : '确认入库'}
          </Button>
        </Space>
      }
    >
      {(() => {
        const protoCounts = selectedRows.reduce<Record<string, number>>((acc, r) => {
          const label = protocolBadge(upstreamRuleProfile(r)).label
          acc[label] = (acc[label] || 0) + 1
          return acc
        }, {})
        const missingAppliesTo = selectedRows.filter(r => !r.applies_to?.length).length
        return (
          <Space orientation="vertical" style={{ width: '100%' }} size={12}>
            <Alert
              type="info"
              showIcon
              title={`即将处理 ${selectedRows.length} 条兼容上游模板`}
              description={
                <Space wrap size={6}>
                  {Object.entries(protoCounts).map(([label, cnt]) => <Tag key={label} color="blue">{label} {cnt} 条</Tag>)}
                  <span>{batchModal?.enable ? '入库后立即启用' : '入库后保持禁用'}</span>
                </Space>
              }
            />
            <div>
              <div style={{ marginBottom: 4, fontSize: 13 }}>
                共享/回退关联产品（applies_to，可选）
                {missingAppliesTo > 0 && <span className="muted"> · {missingAppliesTo} 条无显式产品将优先使用后端标签推断或此处回退</span>}
              </div>
              <Select
                mode="tags"
                tokenSeparators={[',']}
                aria-label="批量共享关联产品"
                placeholder="留空则优先保留每条模板自身及后端自动推断标签，也可统一指定如 nginx、ssl/tls、dns"
                value={batchFallbackProducts}
                onChange={vals => setBatchFallbackProducts(vals.map(v => v.trim()).filter(Boolean))}
                style={{ width: '100%' }}
              />
            </div>
            <div style={{ maxHeight: 200, overflowY: 'auto', border: '1px solid var(--ant-color-border-secondary, #f0f0f0)', borderRadius: 6, padding: 8 }}>
              {selectedRows.slice(0, 12).map(r => (
                <div key={r.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 12, padding: '3px 0' }}>
                  <span className="mono">{r.name || r.id}</span>
                  <Space size={4}>
                    <Tag color={protocolBadge(upstreamRuleProfile(r)).color}>{protocolBadge(upstreamRuleProfile(r)).label}</Tag>
                    <Tag>{r.applies_to?.length ? r.applies_to.slice(0, 2).join(',') : '自动推断/共享'}</Tag>
                  </Space>
                </div>
              ))}
              {selectedRows.length > 12 && <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>……其余 {selectedRows.length - 12} 条</div>}
            </div>
          </Space>
        )
      })()}
    </Modal>
  </>
}

export function UpstreamCatalog({ api, open, close, imported, onQuickScan }: { api: ApiClient; open: boolean; close: () => void; imported: () => void; onQuickScan?: (ruleId: string, rule?: OriginalRule) => void }) {
  return (
    <Modal title="Nuclei 上游原库" open={open} centered width={1120} footer={null} onCancel={close} destroyOnHidden>
      <div className="wb-modal-body-scroll">
        <NucleiUpstreamCatalogPanel api={api} active={open} mode="all" onPromoted={imported} onQuickScan={onQuickScan} />
      </div>
    </Modal>
  )
}
