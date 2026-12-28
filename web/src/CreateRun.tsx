import { useEffect, useMemo, useState } from 'react'
import { Alert, Button, Checkbox, Form, Input, InputNumber, Modal, Segmented, Select, Switch, Tag, Upload } from 'antd'
import { ImportOutlined } from '@ant-design/icons'
import { ApiClient, type LibraryRule, type Run, type ScanSpeed, type WebScanOptions } from './api'
import { LoadError, number, useLoad } from './ui'
import type { LibraryPageData } from './Library'
import type { OriginalRule } from './UpstreamCatalog'

export function parseTargets(text: string) {
  const ignored = new Set(['target', 'targets', 'ip', 'domain', 'url', '目标'])
  return [...new Set(text.split(/[\r\n,;\t]+/).map(item => item.trim().replace(/^['"]|['"]$/g, '')).filter(item => item && !ignored.has(item.toLowerCase())))]
}

export const SCAN_SPEED_OPTIONS = [
  { value: 'safe', label: '标准 · 10k PPS / 10 RPS' },
  { value: 'fast-nomiss', label: '高速不漏扫 · 20k PPS / 自适应 25 RPS' },
  { value: 'custom', label: '自定义' },
] as const

export const HTTP_RATE_PROFILE_OPTIONS = [
  { value: 'safe', label: '安全 · 10 RPS / 1 并发' },
  { value: 'fast-nomiss', label: '自适应 · 最高 25 RPS / 2 并发' },
] as const

export const SCAN_MODE_OPTIONS = [
  { value: 'port', title: '端口扫描', hint: 'TCP 1–65535 · 含服务指纹' },
  { value: 'http', title: 'HTTP 指纹', hint: '含 CMS / 框架识别' },
] as const

export const WEB_SCAN_OPTION_ITEMS = [
  ['passive', '被动指纹', '匹配响应头、HTML 和图标'],
  ['active', '主动指纹', '按规则请求特定路径'],
  ['js_dom', 'JS / DOM', '浏览器运行时识别'],
  ['screenshot', '首页截图', '在结果列表预览页面'],
] as const

type CreateRunValues = ScanSpeed & {
  scan_purpose: 'discovery' | 'direct'
  name: string
  targets: string
  modes: ('port' | 'service' | 'http')[]
  poc_enabled: boolean
  poc_dispatch_mode: 'fingerprint' | 'direct'
  poc_rule_ids: string[]
  web_scan_options: WebScanOptions
}

export type PocOptionMeta = Pick<
  LibraryRule,
  'id' | 'name' | 'purpose' | 'applies_to' | 'severity' | 'template_id' | 'execution_profile' | 'compatible_profile' | 'tcp_basic_compatible' | 'http_basic_compatible' | 'ssl_basic_compatible' | 'dns_basic_compatible' | 'compatible'
> & { engine?: string; nuclei?: { template_id?: string; execution_profile?: string; compatible_profile?: string }; upstream_catalog?: boolean }

type PocProtocolProfile = 'http-basic-v1' | 'tcp-basic-v1' | 'ssl-basic-v1' | 'dns-basic-v1' | 'native'

function pocRuleProfile(r: PocOptionMeta): PocProtocolProfile {
  const profile = r.compatible_profile || r.execution_profile || r.nuclei?.compatible_profile || r.nuclei?.execution_profile
  if (profile === 'tcp-basic-v1' || r.tcp_basic_compatible) return 'tcp-basic-v1'
  if (profile === 'ssl-basic-v1' || r.ssl_basic_compatible) return 'ssl-basic-v1'
  if (profile === 'dns-basic-v1' || r.dns_basic_compatible) return 'dns-basic-v1'
  if (profile === 'http-basic-v1' || r.http_basic_compatible || r.engine === 'nuclei') return 'http-basic-v1'
  return 'native'
}

function isTcpPocRule(r: PocOptionMeta): boolean {
  return pocRuleProfile(r) === 'tcp-basic-v1'
}

function isSslPocRule(r: PocOptionMeta): boolean {
  return pocRuleProfile(r) === 'ssl-basic-v1'
}

function isDnsPocRule(r: PocOptionMeta): boolean {
  return pocRuleProfile(r) === 'dns-basic-v1'
}

function isHostPortTarget(target: string): boolean {
  if (!target || target.includes('://') || target.includes('/')) return false
  const ipv6Match = /^\[[^\]]+\]:(\d{1,5})$/.exec(target)
  if (ipv6Match) {
    const port = Number(ipv6Match[1])
    return port >= 1 && port <= 65535
  }
  const idx = target.lastIndexOf(':')
  if (idx <= 0 || target.indexOf(':') !== idx) return false
  const port = Number(target.slice(idx + 1))
  return Number.isInteger(port) && port >= 1 && port <= 65535
}

function isBareIPTarget(target: string): boolean {
  const trimmed = target.trim()
  if (!trimmed) return false
  return /^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/.test(trimmed) || /^\[?[0-9a-fA-F:]+\]?$/.test(trimmed)
}

function formatPocOptionLabel(r: PocOptionMeta) {
  const sev = r.severity ? `[${r.severity.toUpperCase()}] ` : ''
  const profile = pocRuleProfile(r)
  const protoTag =
    profile === 'tcp-basic-v1'
      ? '[TCP] '
      : profile === 'ssl-basic-v1'
        ? '[SSL] '
        : profile === 'dns-basic-v1'
          ? '[DNS] '
          : profile === 'http-basic-v1'
            ? '[HTTP] '
            : '[原生] '
  const originTag = r.upstream_catalog ? '上游 Nuclei 兼容' : '已入库'
  const productPart = r.applies_to?.length ? r.applies_to.slice(0, 2).join('/') : '不限指纹'
  const tplID = r.template_id || r.nuclei?.template_id
  return `${protoTag}${sev}${r.name}${tplID ? ` (${tplID})` : ''} · ${productPart} · ${originTag}`
}

export function CreateRun({
  open,
  api,
  close,
  created,
  source,
  initialName,
  initialTargets,
  initialModes,
  initialScanPurpose,
  initialPocRuleIDs,
  initialPocRules,
}: {
  open: boolean
  api: ApiClient
  close: () => void
  created: (run: Run) => void
  source?: Run
  initialName?: string
  initialTargets?: string[]
  initialModes?: ('port' | 'service' | 'http')[]
  initialScanPurpose?: 'discovery' | 'direct'
  initialPocRuleIDs?: string[]
  initialPocRules?: PocOptionMeta[]
}) {
  const [form] = Form.useForm<CreateRunValues>()
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const text = Form.useWatch('targets', form) || ''
  const targets = useMemo(() => parseTargets(text), [text])
  const domainCount = targets.filter(item => !/^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/.test(item) && !isHostPortTarget(item)).length
  const scanPurpose = (Form.useWatch('scan_purpose', form) || 'discovery') as 'discovery' | 'direct'
  const modes = Form.useWatch('modes', form) || []
  const speed = Form.useWatch('scan_speed_profile', form)
  const pocEnabled = !!Form.useWatch('poc_enabled', form)
  const pocDispatchMode = (Form.useWatch('poc_dispatch_mode', form) || 'fingerprint') as 'fingerprint' | 'direct'
  const selectedRuleIDs = Form.useWatch('poc_rule_ids', form) || []
  const [pocSearch, setPocSearch] = useState('')
  const [pocQuery, setPocQuery] = useState('')
  useEffect(() => { const timer = window.setTimeout(() => setPocQuery(pocSearch.trim()), 250); return () => clearTimeout(timer) }, [pocSearch])
  useEffect(() => {
    if (!open || source) return
    if (initialName === undefined && initialTargets === undefined && initialModes === undefined && initialScanPurpose === undefined && initialPocRuleIDs === undefined) return
    const nextPurpose = initialScanPurpose || 'discovery'
    form.setFieldsValue({
      scan_purpose: nextPurpose,
      ...(initialName !== undefined ? { name: initialName.slice(0, 120) } : {}),
      ...(initialTargets !== undefined ? { targets: initialTargets.join('\n') } : {}),
      ...(nextPurpose === 'direct'
        ? { modes: initialModes?.length ? initialModes : ['http'], poc_enabled: true, poc_dispatch_mode: 'direct' }
        : initialModes?.length ? { modes: initialModes } : {}),
      ...(initialPocRuleIDs !== undefined ? { poc_rule_ids: initialPocRuleIDs } : {}),
    })
  }, [open, source, initialName, initialTargets, initialModes, initialScanPurpose, initialPocRuleIDs, form])
  const needPocList = open && (pocEnabled || scanPurpose === 'direct')
  const pocCountData = useLoad<LibraryPageData>(api, open ? '/library?kind=poc&enabled=true&limit=1' : null)
  const pocRules = useLoad<LibraryPageData>(api, needPocList ? `/library?kind=poc&limit=100&q=${encodeURIComponent(pocQuery)}` : null)
  const catalogPocRules = useLoad<{ items: OriginalRule[]; total: number }>(
    api,
    needPocList && (scanPurpose === 'direct' || pocDispatchMode === 'direct')
      ? `/library/sources/nuclei-templates/catalog?compatible=true&exclude_kind=http&limit=100&q=${encodeURIComponent(pocQuery)}`
      : null,
  )
  const enabledPocCount = pocCountData.data?.poc_counts?.enabled ?? pocCountData.data?.total ?? 0
  const httpEnabledCount = pocCountData.data?.poc_counts?.http_basic_enabled ?? 0
  const tcpEnabledCount = pocCountData.data?.poc_counts?.tcp_basic_enabled ?? 0
  const sslEnabledCount = pocCountData.data?.poc_counts?.ssl_basic_enabled ?? 0
  const dnsEnabledCount = pocCountData.data?.poc_counts?.dns_basic_enabled ?? 0
  const [knownPocMeta, setKnownPocMeta] = useState<Record<string, PocOptionMeta>>({})
  useEffect(() => {
    const incoming: PocOptionMeta[] = [
      ...(initialPocRules || []),
      ...(pocRules.data?.items || []),
      ...(catalogPocRules.data?.items || []).map(r => ({ ...r, upstream_catalog: true })),
    ]
    if (!incoming.length) return
    setKnownPocMeta(prev => {
      let next: Record<string, PocOptionMeta> | null = null
      for (const item of incoming) {
        if (!item?.id) continue
        const existing = prev[item.id]
        const incomingProf = pocRuleProfile(item)
        const existingProf = existing ? pocRuleProfile(existing) : undefined
        if (!existing || (item.name && !existing.name) || (incomingProf !== 'http-basic-v1' && existingProf === 'http-basic-v1')) {
          if (!next) next = { ...prev }
          next[item.id] = item
        }
      }
      return next || prev
    })
  }, [initialPocRules, pocRules.data, catalogPocRules.data])
  const { mergedPocOptions, pocMetaByID } = useMemo(() => {
    const map = new Map<string, { value: string; label: string }>()
    const meta = new Map<string, PocOptionMeta>()
    for (const [id, item] of Object.entries(knownPocMeta)) {
      meta.set(id, item)
    }
    for (const item of initialPocRules || []) {
      if (item?.id) meta.set(item.id, item)
    }
    for (const r of pocRules.data?.items || []) {
      const compatible =
        r.compatible !== false &&
        (r.http_basic_compatible !== false || isTcpPocRule(r) || isSslPocRule(r) || isDnsPocRule(r))
      if (scanPurpose === 'direct' && !compatible) continue
      if (scanPurpose === 'discovery' && pocDispatchMode === 'fingerprint' && !r.enabled) continue
      map.set(r.id, { value: r.id, label: formatPocOptionLabel(r) })
      meta.set(r.id, r)
    }
    if (scanPurpose === 'direct' || pocDispatchMode === 'direct') {
      for (const r of catalogPocRules.data?.items || []) {
        const compatible = Boolean(
          r.compatible || r.http_basic_compatible || r.tcp_basic_compatible || r.ssl_basic_compatible || r.dns_basic_compatible || isTcpPocRule(r) || isSslPocRule(r) || isDnsPocRule(r),
        )
        if (!compatible || map.has(r.id)) continue
        const enriched = { ...r, upstream_catalog: true }
        map.set(r.id, { value: r.id, label: formatPocOptionLabel(enriched) })
        meta.set(r.id, enriched)
      }
    }
    for (const id of selectedRuleIDs) {
      if (!map.has(id)) {
        const known = meta.get(id)
        map.set(id, { value: id, label: known ? formatPocOptionLabel(known) : id })
      }
    }
    return { mergedPocOptions: [...map.values()], pocMetaByID: meta }
  }, [knownPocMeta, initialPocRules, pocRules.data, catalogPocRules.data, scanPurpose, pocDispatchMode, selectedRuleIDs])
  const fallbackTCPIntent = useMemo(
    () => (modes.includes('service') || modes.includes('port')) && !modes.includes('http'),
    [modes],
  )
  const hasSelectedTCP = useMemo(
    () =>
      selectedRuleIDs.some(id => {
        const item = pocMetaByID.get(id)
        return item ? isTcpPocRule(item) : fallbackTCPIntent
      }) || (!selectedRuleIDs.length && fallbackTCPIntent),
    [selectedRuleIDs, pocMetaByID, fallbackTCPIntent],
  )
  const hasSelectedSSL = useMemo(
    () =>
      selectedRuleIDs.some(id => {
        const item = pocMetaByID.get(id)
        return item ? isSslPocRule(item) : false
      }),
    [selectedRuleIDs, pocMetaByID],
  )
  const hasSelectedDNS = useMemo(
    () =>
      selectedRuleIDs.some(id => {
        const item = pocMetaByID.get(id)
        return item ? isDnsPocRule(item) : false
      }),
    [selectedRuleIDs, pocMetaByID],
  )
  const hasSelectedHTTP = useMemo(
    () =>
      selectedRuleIDs.some(id => {
        const item = pocMetaByID.get(id)
        return item ? !isTcpPocRule(item) && !isSslPocRule(item) && !isDnsPocRule(item) : !fallbackTCPIntent
      }),
    [selectedRuleIDs, pocMetaByID, fallbackTCPIntent],
  )
  const bareIPCount = useMemo(() => targets.filter(isBareIPTarget).length, [targets])

  const submit = async (values: CreateRunValues) => {
    setSaving(true); setError('')
    try {
      const parsedTargets = parseTargets(values.targets)
      const isDirect = values.scan_purpose === 'direct'
      let effectiveModes: ('port' | 'service' | 'http')[] = values.modes
      if (isDirect) {
        const submitFallbackTCP =
          (values.modes?.includes('service') || values.modes?.includes('port')) && !values.modes?.includes('http')
        const ids = values.poc_rule_ids || []
        const tcpSelected =
          ids.some(id => {
            const item = pocMetaByID.get(id)
            return item ? isTcpPocRule(item) : submitFallbackTCP
          }) || (!ids.length && submitFallbackTCP)
        const sslSelected = ids.some(id => {
          const item = pocMetaByID.get(id)
          return item ? isSslPocRule(item) : false
        })
        const dnsSelected = ids.some(id => {
          const item = pocMetaByID.get(id)
          return item ? isDnsPocRule(item) : false
        })
        const httpSelected = ids.some(id => {
          const item = pocMetaByID.get(id)
          return item ? !isTcpPocRule(item) && !isSslPocRule(item) && !isDnsPocRule(item) : !submitFallbackTCP
        })
        const allHostPort = parsedTargets.length > 0 && parsedTargets.every(isHostPortTarget)
        const modeSet = new Set<'port' | 'service' | 'http'>()
        if (tcpSelected) {
          modeSet.add(allHostPort ? 'service' : 'port')
        }
        if (sslSelected) {
          modeSet.add(allHostPort ? 'service' : 'http')
        }
        if (dnsSelected || httpSelected || modeSet.size === 0) {
          modeSet.add('http')
        }
        effectiveModes = [...modeSet]
      }
      const effectivePocEnabled = isDirect ? true : !!values.poc_enabled
      const effectiveDispatchMode: 'fingerprint' | 'direct' = isDirect
        ? 'direct'
        : effectivePocEnabled && values.poc_dispatch_mode === 'direct'
          ? 'direct'
          : 'fingerprint'
      const webOpts = effectiveModes.includes('http') ? (
        isDirect
          ? { passive: true, active: false, js_dom: false, screenshot: false, fingerprint_mode: source?.web_scan_options?.fingerprint_mode || 'fast-v1' }
          : {
              ...values.web_scan_options,
              ...((values.web_scan_options?.passive || values.web_scan_options?.active) ? { fingerprint_mode: source?.web_scan_options?.fingerprint_mode || 'fast-v1' } : {}),
            }
      ) : undefined
      const result = await api.request<Run>('/runs', {
        method: 'POST',
        body: JSON.stringify({
          name: values.name.trim(),
          targets: parseTargets(values.targets),
          modes: effectiveModes,
          scan_speed_profile: values.scan_speed_profile,
          ...(values.scan_speed_profile === 'custom' ? { port_rate_pps: values.port_rate_pps, port_wait_seconds: values.port_wait_seconds, http_rate_profile: values.http_rate_profile } : {}),
          ...(webOpts ? { web_scan_options: webOpts } : {}),
          poc_enabled: effectivePocEnabled,
          ...(effectivePocEnabled ? { poc_dispatch_mode: effectiveDispatchMode } : {}),
          poc_rule_ids: effectivePocEnabled ? values.poc_rule_ids || [] : [],
        }),
      })
      form.resetFields(); created(result)
    } catch (reason) { setError(reason instanceof Error ? reason.message : '创建任务失败') } finally { setSaving(false) }
  }
  const importFile = async (file: File) => {
    if (file.size > 4 * 1024 * 1024) { setError('文件不能超过 4 MB'); return false }
    try { form.setFieldValue('targets', await file.text()); setError('') } catch { setError('读取文件失败') }
    return false
  }
  return (
    <Modal
      title={source ? '复制为新扫描任务' : '新建扫描任务'}
      open={open}
      centered
      width={620}
      footer={null}
      onCancel={() => { if (!saving) close() }}
      closable={!saving}
      mask={{ closable: !saving }}
      keyboard={!saving}
      destroyOnHidden
    >
      <Form
        form={form}
        layout="vertical"
        onFinish={submit}
        initialValues={{
          scan_purpose: source?.poc_dispatch_mode === 'direct' ? 'direct' : (initialScanPurpose || 'discovery'),
          name: source ? `${source.name} · 复扫`.slice(0, 120) : (initialName ?? '').slice(0, 120),
          targets: source?.targets.join('\n') ?? (initialTargets?.join('\n') || ''),
          modes: (initialScanPurpose === 'direct' || source?.poc_dispatch_mode === 'direct') ? (initialModes?.length ? initialModes : ['http']) : (source?.modes ?? (initialModes?.length ? initialModes : ['port', 'http'])),
          scan_speed_profile: source?.scan_speed?.scan_speed_profile || 'safe',
          port_rate_pps: source?.scan_speed?.port_rate_pps || 20000,
          port_wait_seconds: source?.scan_speed?.port_wait_seconds || 5,
          http_rate_profile: source?.scan_speed?.http_rate_profile || 'fast-nomiss',
          poc_enabled: initialScanPurpose === 'direct' || source?.poc_dispatch_mode === 'direct',
          poc_dispatch_mode: (initialScanPurpose === 'direct' || source?.poc_dispatch_mode === 'direct') ? 'direct' : 'fingerprint',
          poc_rule_ids: initialPocRuleIDs || [],
          web_scan_options: source?.web_scan_options || { passive: true, active: true, js_dom: false, screenshot: false },
        }}
        onValuesChange={changed => {
          if (changed.scan_purpose === 'direct') {
            form.setFieldsValue({ modes: initialModes?.length ? initialModes : ['http'], poc_enabled: true, poc_dispatch_mode: 'direct' })
          } else if (changed.scan_purpose === 'discovery') {
            form.setFieldsValue({ modes: initialModes?.length ? initialModes : ['port', 'http'], poc_enabled: false, poc_dispatch_mode: 'fingerprint', poc_rule_ids: [] })
          }
          if (changed.modes && changed.modes.length === 0) {
            form.setFieldsValue({ poc_enabled: false, poc_dispatch_mode: 'fingerprint', poc_rule_ids: [] })
          }
        }}
        requiredMark={false}
      >
        <div className="wb-modal-body-scroll">
          <LoadError error={error} />
          <Form.Item name="scan_purpose" label="扫描类型">
            <Segmented
              block
              options={[
                { label: '资产测绘', value: 'discovery' },
                { label: '单漏洞 / 指定漏洞检测', value: 'direct' },
              ]}
            />
          </Form.Item>
          <Form.Item name="name" label="任务名称" rules={[{ required: true, whitespace: true, message: '请输入任务名称' }]}>
            <Input maxLength={120} placeholder={scanPurpose === 'direct' ? '例如：CVE 定向漏洞验证' : '例如：生产环境巡检'} />
          </Form.Item>
          <div className="field-heading">
            <span>扫描目标</span>
            <Upload accept=".txt,.csv" showUploadList={false} beforeUpload={importFile}>
              <Button type="text" size="small" icon={<ImportOutlined />}>导入 TXT / CSV</Button>
            </Upload>
          </div>
          <Form.Item name="targets" rules={[{ required: true, whitespace: true, message: '请输入扫描目标' }]}>
            <Input.TextArea
              className="mono"
              rows={4}
              placeholder={
                hasSelectedDNS && !hasSelectedTCP && !hasSelectedSSL && !hasSelectedHTTP
                  ? 'example.com\nsub.example.org\nhttps://portal.example.com/'
                  : hasSelectedTCP || hasSelectedSSL
                    ? '192.0.2.10:443\nexample.com:6379\n192.0.2.0/24\nhttps://example.com:8443/'
                    : '192.0.2.10\n192.0.2.0/24\nexample.com\nhttps://example.com:8443/'
              }
            />
          </Form.Item>
          <div className="form-summary">
            {targets.length
              ? `${number(targets.length)} 条输入 · ${number(domainCount)} 个域名 / URL`
              : hasSelectedDNS && !hasSelectedTCP && !hasSelectedSSL && !hasSelectedHTTP
                ? 'DNS 模板仅支持公开域名或带域名的 URL（拒绝裸 IP 与内网保留域），每行一个'
                : hasSelectedTCP || hasSelectedSSL
                  ? '支持 IP:端口、主机:端口、IP、CIDR、域名和 URL，每行一个'
                  : '支持 IP、CIDR、域名和 URL，每行一个'}
          </div>
          {scanPurpose === 'direct' && hasSelectedDNS && bareIPCount > 0 && (
            <div className="form-validation">DNS 模板（dns-basic-v1）不支持裸 IP 目标，请改用公开域名</div>
          )}
          <Form.Item name="scan_speed_profile" label="扫描速度">
            <Select options={[...SCAN_SPEED_OPTIONS]} />
          </Form.Item>
          {speed === 'custom' && (
            <div className="two-fields">
              <Form.Item name="port_rate_pps" label="端口速率 (PPS)" rules={[{ required: true, message: '请输入 1000–20000 PPS' }]}>
                <InputNumber min={1000} max={20000} step={1000} style={{ width: '100%' }} />
              </Form.Item>
              <Form.Item name="port_wait_seconds" label="接收等待 (秒)" rules={[{ required: true, message: '请选择接收等待时间' }]}>
                <Select options={[2, 3, 4, 5].map(value => ({ value, label: `${value} 秒` }))} />
              </Form.Item>
              <Form.Item name="http_rate_profile" label="单 IP HTTP 策略" rules={[{ required: true, message: '请选择 HTTP 策略' }]}>
                <Select options={[...HTTP_RATE_PROFILE_OPTIONS]} />
              </Form.Item>
            </div>
          )}
          {scanPurpose === 'direct' ? (
            <div className="poc-choice">
              <div className="field-heading" style={{ marginBottom: 4 }}>
                <span>
                  <strong>指定漏洞模板（1–20 条）</strong> <Tag color="purple">定向直接检测</Tag>
                </span>
                <span className="muted">已选 {selectedRuleIDs.length}/20 条 · 跳过指纹命中门禁</span>
              </div>
              <LoadError error={pocRules.error || catalogPocRules.error} retry={() => { void pocRules.reload(); void catalogPocRules.reload() }} />
              <Form.Item name="poc_rule_ids" style={{ marginBottom: 6 }}>
                <Select
                  mode="multiple"
                  showSearch
                  aria-label="选择漏洞模板"
                  placeholder="搜索已入库或上游 Nuclei 兼容 HTTP / TCP / SSL / DNS 漏洞模板（名称 / CVE / 产品）"
                  filterOption={false}
                  onSearch={setPocSearch}
                  loading={pocRules.loading || catalogPocRules.loading}
                  maxTagCount={3}
                  optionFilterProp="label"
                  options={mergedPocOptions}
                />
              </Form.Item>
              <div className="muted">
                {hasSelectedDNS && !hasSelectedHTTP && !hasSelectedTCP && !hasSelectedSSL
                  ? '对公开域名目标执行只读 DNS 模板核查（禁止 AXFR/ANY），受单目标频控与域名守卫约束。'
                  : (hasSelectedTCP || hasSelectedSSL) && !hasSelectedHTTP && !hasSelectedDNS
                    ? '对 IP:端口、主机:端口或网段开放端口执行受控 TCP/SSL 代理只读探测，不更改全局 PoC 启用状态，仍受目标守卫与速率限制保护。'
                    : '支持 HTTP / TCP / SSL / DNS 多协议只读模板任意组合直检（1–20 条），不更改全局 PoC 启用状态，仍受目标守卫与速率限制保护。'}
              </div>
              {selectedRuleIDs.length === 0 && (
                <div className="form-validation">请至少选择 1 条漏洞模板（最多 20 条）</div>
              )}
              {selectedRuleIDs.length > 20 && (
                <div className="form-validation">单次定向检测最多选择 20 条模板</div>
              )}
            </div>
          ) : (
            <>
              <Form.Item name="modes" label="扫描模式" rules={[{ required: true, message: '请选择至少一种扫描模式' }]}>
                <Checkbox.Group className="mode-options">
                  {SCAN_MODE_OPTIONS.map(opt => (
                    <Checkbox key={opt.value} value={opt.value}>
                      <strong>{opt.title}</strong>
                      <span>{opt.hint}</span>
                    </Checkbox>
                  ))}
                </Checkbox.Group>
              </Form.Item>
              {modes.includes('http') && (
                <div className="web-scan-options">
                  <div className="field-heading">
                    <span>HTTP 扫描方式</span>
                    <span className="muted">基础采集始终执行</span>
                  </div>
                  <div className="web-scan-grid">
                    {WEB_SCAN_OPTION_ITEMS.map(([key, label, hint]) => (
                      <Form.Item key={key} name={['web_scan_options', key]} valuePropName="checked" noStyle>
                        <Checkbox><strong>{label}</strong><span>{hint}</span></Checkbox>
                      </Form.Item>
                    ))}
                  </div>
                </div>
              )}
              <div className="poc-choice">
                <div className="field-heading" style={{ marginBottom: 4 }}>
                  <span>
                    <strong>漏洞验证 (PoC)</strong> <Tag color={pocEnabled ? 'blue' : undefined}>{pocEnabled ? '已开启' : '默认关闭'}</Tag>
                  </span>
                  <Form.Item name="poc_enabled" valuePropName="checked" noStyle>
                    <Switch size="small" aria-label="漏洞验证 (PoC)" disabled={!modes.length} />
                  </Form.Item>
                </div>
                <div className="muted">
                  {pocCountData.loading && !pocCountData.data
                    ? '正在统计已启用 PoC 模板…'
                    : `当前已启用 ${number(enabledPocCount)} 条兼容 PoC（HTTP ${number(httpEnabledCount)} · TCP ${number(tcpEnabledCount)} · SSL ${number(sslEnabledCount)} · DNS ${number(dnsEnabledCount)}）；将按 HTTP / TLS / DNS / 端口服务特征精准匹配派发`}
                </div>
                {!pocCountData.loading && !pocCountData.error && enabledPocCount === 0 && pocDispatchMode !== 'direct' && (
                  <Alert className="inline-alert" type="info" showIcon title="暂无已启用的可执行 PoC 模板（可切为“指定模板直检”选用兼容模板）" />
                )}
                {pocEnabled && (
                  <>
                    <Form.Item name="poc_dispatch_mode" style={{ margin: '8px 0 6px' }}>
                      <Segmented
                        size="small"
                        options={[
                          { label: '按命中指纹匹配', value: 'fingerprint' },
                          { label: '指定模板直接检测', value: 'direct' },
                        ]}
                      />
                    </Form.Item>
                    <LoadError error={pocRules.error || catalogPocRules.error} retry={() => { void pocRules.reload(); void catalogPocRules.reload() }} />
                    <Form.Item name="poc_rule_ids" noStyle>
                      <Select
                        mode="multiple"
                        aria-label="选择 PoC 规则"
                        placeholder={
                          pocDispatchMode === 'direct'
                            ? '请选择 1–20 条指定 PoC 模板（支持已入库与上游兼容）'
                            : `留空则按指纹自动匹配（${number(enabledPocCount)} 条已启用）`
                        }
                        filterOption={false}
                        onSearch={setPocSearch}
                        loading={pocRules.loading || catalogPocRules.loading}
                        maxTagCount={3}
                        optionFilterProp="label"
                        options={mergedPocOptions}
                      />
                    </Form.Item>
                    {pocDispatchMode === 'direct' && (selectedRuleIDs.length === 0 || selectedRuleIDs.length > 20) && (
                      <div className="form-validation">直接检测模式需选择 1–20 条漏洞模板</div>
                    )}
                  </>
                )}
              </div>
              {domainCount > 0 && !modes.includes('http') && (
                <div className="form-validation">输入包含域名 / URL，请选择 HTTP 指纹</div>
              )}
            </>
          )}
        </div>
        <div className="modal-actions">
          <Button onClick={close} disabled={saving}>取消</Button>
          <Button
            type="primary"
            htmlType="submit"
            loading={saving}
            disabled={
              scanPurpose === 'direct'
                ? selectedRuleIDs.length === 0 || selectedRuleIDs.length > 20
                : (domainCount > 0 && !modes.includes('http')) ||
                  (pocEnabled && pocDispatchMode === 'direct' && (selectedRuleIDs.length === 0 || selectedRuleIDs.length > 20))
            }
          >
            创建任务
          </Button>
        </div>
      </Form>
    </Modal>
  )
}
