import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Alert,
  App as AntApp,
  Button,
  Checkbox,
  Input,
  InputNumber,
  Modal,
  Select,
  Skeleton,
  Space,
  Switch,
  Tag,
} from 'antd'
import { SafetyCertificateOutlined, SendOutlined } from '@ant-design/icons'
import {
  ApiClient,
  type LibraryOverviewData,
  type Run,
  type WebScanOptions,
} from '../api'
import {
  HTTP_RATE_PROFILE_OPTIONS,
  SCAN_MODE_OPTIONS,
  SCAN_SPEED_OPTIONS,
  WEB_SCAN_OPTION_ITEMS,
} from '../CreateRun'
import type { LibraryPageData } from '../Library'
import { LoadError, clearLoadCache, number } from '../ui'
import { IcwApiClient, icwErrorText } from './icwApi'
import { buildAppHash } from './route'
import {
  buildDefaultScanTaskName,
  buildSelectedTargets,
  defaultBucketSelection,
  extractFromIcpRecords,
  extractFromSubdomainResults,
  parseTargetLines,
  recommendedModesForTargets,
  validateSendToScanTargets,
  type BucketSelection,
  type SendToScanExtraction,
} from './sendToScanHelpers'
import type { IcpRow, SubdomainResultItem } from './icwTypes'

export type SendToScanSource =
  | {
      kind: 'collection'
      runId: string
      title: string
      icpRecords?: IcpRow[]
      selectionLabel?: string
    }
  | {
      kind: 'subdomain'
      runId: string
      title: string
      items?: SubdomainResultItem[]
      selectionLabel?: string
    }

const MAX_BOUNDED_SUBDOMAIN_ROWS = 20000

async function loadSubdomainResultsBounded(
  icw: IcwApiClient,
  runId: string,
  signal: AbortSignal,
): Promise<{ items: SubdomainResultItem[]; truncated: boolean }> {
  const items: SubdomainResultItem[] = []
  let cursor = 0
  let total = 0
  while (items.length < MAX_BOUNDED_SUBDOMAIN_ROWS) {
    const response = await icw.getSubdomainResults(
      runId,
      2000,
      cursor,
      0,
      '',
      'all',
      '',
      'all',
      signal,
    )
    total = response.total
    if (!response.items.length) break
    const nextCursor = response.items.reduce((acc, item) => Math.max(acc, item.id), cursor)
    items.push(...response.items)
    if (nextCursor <= cursor) break
    cursor = nextCursor
    if (items.length >= total || response.items.length < 2000) break
  }
  const capped = items.slice(0, MAX_BOUNDED_SUBDOMAIN_ROWS)
  return { items: capped, truncated: total > capped.length }
}

export function SendToScanModal({
  open,
  icw,
  api,
  source,
  onClose,
  onCreated,
}: {
  open: boolean
  icw: IcwApiClient
  api?: ApiClient
  source: SendToScanSource | null
  onClose: () => void
  onCreated?: (run: Run) => void
}) {
  const { message } = AntApp.useApp()
  const ownedClientRef = useRef<ApiClient | null>(null)
  const getApiClient = () => {
    if (api) return api
    if (!ownedClientRef.current) {
      ownedClientRef.current = new ApiClient('/api')
    }
    return ownedClientRef.current
  }

  useEffect(() => {
    return () => {
      ownedClientRef.current?.dispose()
      ownedClientRef.current = null
    }
  }, [])

  const [loadingSource, setLoadingSource] = useState(false)
  const [sourceError, setSourceError] = useState('')
  const [truncatedNotice, setTruncatedNotice] = useState(false)
  const [rawIcpRecords, setRawIcpRecords] = useState<IcpRow[]>([])
  const [rawSubdomainItems, setRawSubdomainItems] = useState<SubdomainResultItem[]>([])

  const [includeWildcard, setIncludeWildcard] = useState(false)
  const [buckets, setBuckets] = useState<BucketSelection>({
    urls: false,
    domains: false,
    publicIps: false,
  })
  const [targetsText, setTargetsText] = useState('')
  const [manuallyEdited, setManuallyEdited] = useState(false)
  const [showProtectedDetails, setShowProtectedDetails] = useState(false)

  const [name, setName] = useState('')
  const [modes, setModes] = useState<('port' | 'http')[]>(['http'])
  const [modesCustomized, setModesCustomized] = useState(false)
  const [speedProfile, setSpeedProfile] = useState<'safe' | 'fast-nomiss' | 'custom'>('safe')
  const [portRatePps, setPortRatePps] = useState(20000)
  const [portWaitSeconds, setPortWaitSeconds] = useState(5)
  const [httpRateProfile, setHttpRateProfile] = useState<'safe' | 'fast-nomiss'>('fast-nomiss')
  const [webScanOptions, setWebScanOptions] = useState<WebScanOptions>({
    passive: true,
    active: true,
    js_dom: false,
    screenshot: false,
  })
  const [pocEnabled, setPocEnabled] = useState(false)
  const [pocRuleIds, setPocRuleIds] = useState<string[]>([])
  const [pocSearch, setPocSearch] = useState('')
  const [pocOverview, setPocOverview] = useState<{
    loading: boolean
    compatibleEnabled: number
    totalEnabled: number
    error: string
  }>({ loading: false, compatibleEnabled: 0, totalEnabled: 0, error: '' })
  const [pocRules, setPocRules] = useState<{
    loading: boolean
    items: LibraryPageData['items']
    error: string
  }>({ loading: false, items: [], error: '' })

  const [submitting, setSubmitting] = useState(false)
  const [submitError, setSubmitError] = useState('')
  const [reloadNonce, setReloadNonce] = useState(0)

  const extraction: SendToScanExtraction = useMemo(() => {
    if (!source) {
      return {
        kind: 'collection',
        urls: [],
        domains: [],
        publicIps: [],
        wildcardHosts: [],
        wildcardCount: 0,
        protectedIps: [],
        protectedUrls: [],
        invalidEntries: [],
      }
    }
    if (source.kind === 'collection') {
      return extractFromIcpRecords(rawIcpRecords)
    }
    return extractFromSubdomainResults(rawSubdomainItems, { includeWildcard })
  }, [source, rawIcpRecords, rawSubdomainItems, includeWildcard])

  useEffect(() => {
    if (!open || !source) return
    const controller = new AbortController()
    const client = getApiClient()

    setSourceError('')
    setSubmitError('')
    setTruncatedNotice(false)
    setIncludeWildcard(false)
    setManuallyEdited(false)
    setShowProtectedDetails(false)
    setModesCustomized(false)
    setName(buildDefaultScanTaskName(source.title))
    setSpeedProfile('safe')
    setPortRatePps(20000)
    setPortWaitSeconds(5)
    setHttpRateProfile('fast-nomiss')
    setWebScanOptions({ passive: true, active: true, js_dom: false, screenshot: false })
    setPocEnabled(false)
    setPocRuleIds([])
    setPocSearch('')

    setPocOverview({ loading: true, compatibleEnabled: 0, totalEnabled: 0, error: '' })
    void client
      .request<LibraryOverviewData>('/library/overview', { signal: controller.signal })
      .then((overview) => {
        if (controller.signal.aborted) return
        const compatibleEnabled =
          overview.poc_templates?.http_basic_enabled !== undefined || overview.poc_templates?.tcp_basic_enabled !== undefined
            ? (overview.poc_templates?.http_basic_enabled ?? 0) + (overview.poc_templates?.tcp_basic_enabled ?? 0)
            : (overview.poc_templates?.library_enabled ?? 0)
        const totalEnabled = overview.poc_templates?.library_enabled ?? compatibleEnabled
        setPocOverview({ loading: false, compatibleEnabled, totalEnabled, error: '' })
      })
      .catch((err) => {
        if (controller.signal.aborted) return
        setPocOverview({
          loading: false,
          compatibleEnabled: 0,
          totalEnabled: 0,
          error: err instanceof Error ? err.message : '加载 PoC 统计失败',
        })
      })

    const applyLoaded = (nextExtraction: SendToScanExtraction) => {
      const nextBuckets = defaultBucketSelection(nextExtraction)
      const nextTargets = buildSelectedTargets(nextExtraction, nextBuckets)
      setBuckets(nextBuckets)
      setTargetsText(nextTargets.join('\n'))
      setModes(recommendedModesForTargets(nextTargets))
    }

    if (source.kind === 'collection') {
      if (source.icpRecords) {
        setLoadingSource(false)
        setRawSubdomainItems([])
        setRawIcpRecords(source.icpRecords)
        applyLoaded(extractFromIcpRecords(source.icpRecords))
      } else {
        setLoadingSource(true)
        setRawIcpRecords([])
        setRawSubdomainItems([])
        void icw
          .getQuery(source.runId, controller.signal)
          .then((q) => {
            if (controller.signal.aborted) return
            const recs = q.icp_records ?? []
            setRawIcpRecords(recs)
            applyLoaded(extractFromIcpRecords(recs))
          })
          .catch((err) => {
            if (controller.signal.aborted) return
            setSourceError(icwErrorText(err))
          })
          .finally(() => {
            if (!controller.signal.aborted) setLoadingSource(false)
          })
      }
    } else if (source.items) {
      setLoadingSource(false)
      setRawIcpRecords([])
      setRawSubdomainItems(source.items)
      applyLoaded(extractFromSubdomainResults(source.items, { includeWildcard: false }))
    } else {
      setLoadingSource(true)
      setRawIcpRecords([])
      setRawSubdomainItems([])
      void loadSubdomainResultsBounded(icw, source.runId, controller.signal)
        .then(({ items, truncated }) => {
          if (controller.signal.aborted) return
          setRawSubdomainItems(items)
          setTruncatedNotice(truncated)
          applyLoaded(extractFromSubdomainResults(items, { includeWildcard: false }))
        })
        .catch((err) => {
          if (controller.signal.aborted) return
          setSourceError(icwErrorText(err))
        })
        .finally(() => {
          if (!controller.signal.aborted) setLoadingSource(false)
        })
    }

    return () => controller.abort()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, source, icw, reloadNonce])

  useEffect(() => {
    if (!open || !pocEnabled) return
    const controller = new AbortController()
    const timer = window.setTimeout(() => {
      setPocRules((prev) => ({ ...prev, loading: true, error: '' }))
      void getApiClient()
        .request<LibraryPageData>(
          `/library?kind=poc&enabled=true&limit=200&q=${encodeURIComponent(pocSearch.trim())}`,
          { signal: controller.signal },
        )
        .then((res) => {
          if (controller.signal.aborted) return
          setPocRules({ loading: false, items: res.items ?? [], error: '' })
        })
        .catch((err) => {
          if (controller.signal.aborted) return
          setPocRules({
            loading: false,
            items: [],
            error: err instanceof Error ? err.message : '加载 PoC 模板失败',
          })
        })
    }, 200)
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, pocEnabled, pocSearch])

  const syncFromBuckets = (nextBuckets: BucketSelection, nextExtraction: SendToScanExtraction) => {
    const nextTargets = buildSelectedTargets(nextExtraction, nextBuckets)
    setTargetsText(nextTargets.join('\n'))
    setManuallyEdited(false)
    if (!modesCustomized) {
      setModes(recommendedModesForTargets(nextTargets))
    }
  }

  const handleToggleBucket = (key: keyof BucketSelection, checked: boolean) => {
    const nextBuckets = { ...buckets, [key]: checked }
    setBuckets(nextBuckets)
    syncFromBuckets(nextBuckets, extraction)
  }

  const handleToggleWildcard = (checked: boolean) => {
    setIncludeWildcard(checked)
    if (!source || source.kind !== 'subdomain') return
    const nextExtraction = extractFromSubdomainResults(rawSubdomainItems, {
      includeWildcard: checked,
    })
    const nextBuckets: BucketSelection = {
      urls: buckets.urls || (checked && nextExtraction.urls.length > 0 && extraction.urls.length === 0),
      domains:
        buckets.domains ||
        (checked && nextExtraction.domains.length > 0 && extraction.domains.length === 0),
      publicIps:
        buckets.publicIps ||
        (checked && nextExtraction.publicIps.length > 0 && extraction.publicIps.length === 0),
    }
    setBuckets(nextBuckets)
    syncFromBuckets(nextBuckets, nextExtraction)
  }

  const parsedTargets = useMemo(() => parseTargetLines(targetsText), [targetsText])
  const validation = useMemo(
    () => validateSendToScanTargets(parsedTargets, modes),
    [parsedTargets, modes],
  )

  const protectedSkippedList = useMemo(
    () => [...extraction.protectedIps, ...extraction.protectedUrls],
    [extraction.protectedIps, extraction.protectedUrls],
  )

  const handleStripBlockedFromTextarea = () => {
    const blockedSet = new Set([
      ...validation.blockedTargets.map((b) => b.target),
      ...validation.invalidTargets,
    ])
    const cleaned = parsedTargets.filter((t) => !blockedSet.has(t))
    setTargetsText(cleaned.join('\n'))
    setManuallyEdited(true)
  }

  const handleModesChange = (nextValues: Array<string | number>) => {
    const nextModes = nextValues.filter((v): v is 'port' | 'http' => v === 'port' || v === 'http')
    setModesCustomized(true)
    setModes(nextModes)
    if (nextModes.length === 0) {
      setPocEnabled(false)
      setPocRuleIds([])
    }
  }

  const handleSubmit = async () => {
    if (!source || !validation.canSubmit || !name.trim()) return
    setSubmitting(true)
    setSubmitError('')
    try {
      const httpEnabled = modes.includes('http')
      const webOpts = httpEnabled
        ? {
            ...webScanOptions,
            ...(webScanOptions.passive || webScanOptions.active
              ? { fingerprint_mode: 'fast-v1' }
              : {}),
          }
        : undefined
      const payload = {
        name: name.trim().slice(0, 120),
        targets: validation.targets,
        modes,
        scan_speed_profile: speedProfile,
        ...(speedProfile === 'custom'
          ? {
              port_rate_pps: portRatePps,
              port_wait_seconds: portWaitSeconds,
              http_rate_profile: httpRateProfile,
            }
          : {}),
        ...(webOpts ? { web_scan_options: webOpts } : {}),
        poc_enabled: modes.length > 0 && pocEnabled,
        poc_rule_ids: modes.length > 0 && pocEnabled ? pocRuleIds : [],
      }
      const created = await getApiClient().request<Run>('/runs', {
        method: 'POST',
        body: JSON.stringify(payload),
      })
      clearLoadCache()
      message.success(`扫描任务「${created.name}」已创建`)
      onCreated?.(created)
      onClose()
      window.location.hash = buildAppHash('scans', { runId: created.id })
    } catch (err) {
      setSubmitError(err instanceof Error ? err.message : '创建扫描任务失败')
    } finally {
      setSubmitting(false)
    }
  }

  const hasHttpMode = modes.includes('http')
  const submitDisabled =
    loadingSource ||
    !!sourceError ||
    !name.trim() ||
    !validation.canSubmit ||
    (hasHttpMode && pocEnabled && (pocRules.loading || !!pocRules.error))

  return (
    <Modal
      title="一键送扫至资产测绘"
      open={open}
      centered
      width={680}
      footer={null}
      onCancel={() => {
        if (!submitting) onClose()
      }}
      closable={!submitting}
      mask={{ closable: !submitting }}
      keyboard={!submitting}
      destroyOnHidden
    >
      <div className="wb-modal-body-scroll">
        {source && (
          <div className="intel-readiness-box" style={{ marginBottom: 12 }}>
            <div className="intel-readiness-row">
              <span>
                <strong>{source.kind === 'collection' ? '企业采集 → ICP 域名' : '子域名收集结果'}</strong>
                <span className="muted" style={{ marginLeft: 8 }}>
                  {source.title}
                </span>
              </span>
              {source.selectionLabel && <Tag color="blue">{source.selectionLabel}</Tag>}
            </div>
            {truncatedNotice && (
              <div className="muted" style={{ fontSize: 11, marginTop: 6 }}>
                结果数量较大，已安全截取前 {number(MAX_BOUNDED_SUBDOMAIN_ROWS)} 条用于预检送扫。
              </div>
            )}
          </div>
        )}

        <LoadError error={sourceError} retry={() => setReloadNonce((n) => n + 1)} />
        <LoadError error={submitError} />

        {loadingSource ? (
          <Skeleton active paragraph={{ rows: 8 }} />
        ) : (
          <div className="wb-modal-form">
            <div>
              <div className="field-heading">
                <span>扫描任务名称</span>
              </div>
              <Input
                aria-label="扫描任务名称"
                maxLength={120}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="例如：[情报] 示例科技有限公司"
              />
              {!name.trim() && (
                <div className="form-validation" style={{ marginTop: 6, marginBottom: 0 }}>
                  请输入任务名称
                </div>
              )}
            </div>

            <div>
              <div className="field-heading">
                <span>目标分桶筛选</span>
                <span className="muted wb-num" style={{ fontSize: 12 }}>
                  已选 {number(validation.targets.length)} 条待送扫
                </span>
              </div>

              {source?.kind === 'subdomain' ? (
                <div className="intel-readiness-box">
                  <Space wrap size={[12, 8]}>
                    <Checkbox
                      checked={buckets.urls}
                      disabled={extraction.urls.length === 0}
                      onChange={(e) => handleToggleBucket('urls', e.target.checked)}
                    >
                      已探测 URL（{number(extraction.urls.length)}）
                    </Checkbox>
                    <Checkbox
                      checked={buckets.domains}
                      disabled={extraction.domains.length === 0}
                      onChange={(e) => handleToggleBucket('domains', e.target.checked)}
                    >
                      有效域名（{number(extraction.domains.length)}）
                    </Checkbox>
                    <Checkbox
                      checked={buckets.publicIps}
                      disabled={extraction.publicIps.length === 0}
                      onChange={(e) => handleToggleBucket('publicIps', e.target.checked)}
                    >
                      解析公网 IP（{number(extraction.publicIps.length)}）
                    </Checkbox>
                  </Space>
                  {extraction.wildcardCount > 0 && (
                    <div className="intel-readiness-hint">
                      <Checkbox
                        checked={includeWildcard}
                        onChange={(e) => handleToggleWildcard(e.target.checked)}
                      >
                        包含泛解析子域名（默认排除 {number(extraction.wildcardHosts.length)} 个）
                      </Checkbox>
                    </div>
                  )}
                </div>
              ) : (
                <div className="intel-readiness-box">
                  <Checkbox
                    checked={buckets.domains}
                    disabled={extraction.domains.length === 0}
                    onChange={(e) => handleToggleBucket('domains', e.target.checked)}
                  >
                    已去重 ICP 备案域名（{number(extraction.domains.length)}）
                  </Checkbox>
                </div>
              )}
            </div>

            {protectedSkippedList.length > 0 && (
              <Alert
                type="warning"
                showIcon
                icon={<SafetyCertificateOutlined />}
                title={`已自动跳过 ${number(protectedSkippedList.length)} 个受目标守卫保护的内网/保留 IP，避免整批创建被拦截`}
                description={
                  <div>
                    <button
                      type="button"
                      className="text-link"
                      onClick={() => setShowProtectedDetails((v) => !v)}
                    >
                      {showProtectedDetails ? '收起跳过详情' : '查看跳过详情'}
                    </button>
                    {showProtectedDetails && (
                      <div className="tag-list" style={{ marginTop: 8 }}>
                        {protectedSkippedList.slice(0, 30).map((item) => (
                          <Tag key={`${item.kind}:${item.target}`} color="orange">
                            {item.target} · {item.label}
                          </Tag>
                        ))}
                        {protectedSkippedList.length > 30 && (
                          <Tag>另有 {number(protectedSkippedList.length - 30)} 条</Tag>
                        )}
                      </div>
                    )}
                  </div>
                }
              />
            )}

            {extraction.invalidEntries.length > 0 && (
              <div className="muted" style={{ fontSize: 12 }}>
                已忽略 {number(extraction.invalidEntries.length)} 条非 HTTP/HTTPS 或格式异常条目。
              </div>
            )}

            <div>
              <div className="field-heading">
                <span>待送扫目标预览（可编辑）</span>
                {manuallyEdited && (
                  <button
                    type="button"
                    className="text-link"
                    onClick={() => syncFromBuckets(buckets, extraction)}
                  >
                    按当前分桶重置
                  </button>
                )}
              </div>
              <Input.TextArea
                aria-label="待送扫目标"
                className="mono"
                rows={4}
                value={targetsText}
                onChange={(e) => {
                  setTargetsText(e.target.value)
                  setManuallyEdited(true)
                }}
                placeholder="每行一个目标（URL、域名或公网 IP）"
              />
              <div className="form-summary" style={{ marginTop: 6, marginBottom: 0 }}>
                {validation.targets.length
                  ? `共 ${number(validation.targets.length)} 条目标 · URL ${number(validation.urlCount)} · 域名 ${number(validation.domainCount)} · IPv4 ${number(validation.ipv4Count)}${validation.ipv6Count ? ` · IPv6 ${number(validation.ipv6Count)}` : ''}`
                  : '暂无待送扫目标'}
              </div>
            </div>

            {validation.errors.length > 0 && (
              <Alert
                type="error"
                showIcon
                title="送扫参数需调整"
                description={
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    {validation.errors.map((err) => (
                      <span key={err}>{err}</span>
                    ))}
                    {(validation.blockedTargets.length > 0 || validation.invalidTargets.length > 0) && (
                      <div>
                        <Button size="small" onClick={handleStripBlockedFromTextarea}>
                          自动剔除受保护/无效目标
                        </Button>
                      </div>
                    )}
                  </div>
                }
              />
            )}

            <div className="two-fields">
              <div>
                <div className="field-heading">
                  <span>扫描速度</span>
                </div>
                <Select
                  aria-label="扫描速度"
                  style={{ width: '100%' }}
                  value={speedProfile}
                  onChange={(val) => setSpeedProfile(val)}
                  options={[...SCAN_SPEED_OPTIONS]}
                />
              </div>
              <div>
                <div className="field-heading">
                  <span>扫描模式</span>
                  {validation.requiresHttp && !hasHttpMode && (
                    <button
                      type="button"
                      className="text-link"
                      onClick={() => handleModesChange([...new Set([...modes, 'http'])])}
                    >
                      自动补全 HTTP
                    </button>
                  )}
                </div>
                <Checkbox.Group
                  style={{ display: 'flex', gap: 12, paddingTop: 5 }}
                  value={modes}
                  onChange={handleModesChange}
                >
                  {SCAN_MODE_OPTIONS.map((opt) => (
                    <Checkbox key={opt.value} value={opt.value}>
                      {opt.title}
                    </Checkbox>
                  ))}
                </Checkbox.Group>
              </div>
            </div>

            {speedProfile === 'custom' && (
              <div className="intel-readiness-box">
                <div className="two-fields">
                  <div>
                    <div className="field-heading">
                      <span>端口速率 (PPS)</span>
                    </div>
                    <InputNumber
                      min={1000}
                      max={20000}
                      step={1000}
                      style={{ width: '100%' }}
                      value={portRatePps}
                      onChange={(v) => setPortRatePps(Number(v) || 20000)}
                    />
                  </div>
                  <div>
                    <div className="field-heading">
                      <span>端口接收等待 (秒)</span>
                    </div>
                    <Select
                      style={{ width: '100%' }}
                      value={portWaitSeconds}
                      onChange={(v) => setPortWaitSeconds(v)}
                      options={[2, 3, 4, 5].map((value) => ({ value, label: `${value} 秒` }))}
                    />
                  </div>
                  <div>
                    <div className="field-heading">
                      <span>单 IP HTTP 策略</span>
                    </div>
                    <Select
                      style={{ width: '100%' }}
                      value={httpRateProfile}
                      onChange={(v) => setHttpRateProfile(v)}
                      options={[...HTTP_RATE_PROFILE_OPTIONS]}
                    />
                  </div>
                </div>
              </div>
            )}

            {hasHttpMode && (
              <div className="web-scan-options" style={{ marginBottom: 0 }}>
                <div className="field-heading">
                  <span>HTTP 扫描方式</span>
                  <span className="muted">基础采集始终执行</span>
                </div>
                <div className="web-scan-grid">
                  {WEB_SCAN_OPTION_ITEMS.map(([key, label, hint]) => (
                    <Checkbox
                      key={key}
                      checked={!!webScanOptions[key]}
                      onChange={(e) =>
                        setWebScanOptions((prev) => ({
                          ...prev,
                          [key]: e.target.checked,
                        }))
                      }
                    >
                      <strong>{label}</strong>
                      <span>{hint}</span>
                    </Checkbox>
                  ))}
                </div>
              </div>
            )}

            <div className="poc-choice" style={{ margin: 0 }}>
              <div className="field-heading" style={{ marginBottom: 4 }}>
                <span>
                  <strong>漏洞验证 (PoC)</strong>{' '}
                  <Tag color={pocEnabled ? 'blue' : undefined}>
                    {pocEnabled ? '已开启' : '默认关闭'}
                  </Tag>
                </span>
                <Switch
                  size="small"
                  aria-label="漏洞验证 (PoC)"
                  checked={pocEnabled}
                  disabled={modes.length === 0}
                  onChange={(checked) => {
                    setPocEnabled(checked)
                    if (!checked) setPocRuleIds([])
                  }}
                />
              </div>
              <div className="muted" style={{ fontSize: 12 }}>
                {pocOverview.loading
                  ? '正在统计已启用兼容 PoC 模板…'
                  : pocOverview.error
                    ? 'PoC 概览暂不可用（不影响创建扫描任务）'
                    : `当前已启用 ${number(pocOverview.compatibleEnabled)} 条兼容 PoC${
                        pocOverview.totalEnabled !== pocOverview.compatibleEnabled
                          ? `（共 ${number(pocOverview.totalEnabled)} 条已启用）`
                          : ''
                      }；仅对命中对应产品的 HTTP / 端口服务资产精准派发`}
              </div>
              {!pocOverview.loading && !pocOverview.error && pocOverview.compatibleEnabled === 0 && (
                <Alert
                  className="inline-alert"
                  type="info"
                  showIcon
                  title="当前暂无已启用的可执行 PoC 模板"
                />
              )}
              {pocEnabled && modes.length > 0 && (
                <>
                  <LoadError error={pocRules.error} />
                  <Select
                    mode="multiple"
                    aria-label="选择 PoC 规则"
                    placeholder={`留空则按指纹自动匹配（${number(pocOverview.compatibleEnabled)} 条已启用）`}
                    filterOption={false}
                    onSearch={setPocSearch}
                    loading={pocRules.loading}
                    maxTagCount={3}
                    value={pocRuleIds}
                    onChange={setPocRuleIds}
                    optionFilterProp="label"
                    options={pocRules.items.map((r) => ({
                      value: r.id,
                      label: `${r.purpose === 'verification' ? '验证' : r.purpose === 'check' ? '检查' : '发现'} · ${r.name}${
                        r.applies_to?.length ? ` · ${r.applies_to.join(' / ')}` : ' · 手动指定'
                      }${r.engine === 'nuclei' ? ' · Nuclei' : ''}`,
                    }))}
                  />
                </>
              )}
            </div>

          </div>
        )}
      </div>
      {!loadingSource && (
        <div className="modal-actions">
          <Button onClick={onClose} disabled={submitting}>
            取消
          </Button>
          <Button
            type="primary"
            icon={<SendOutlined />}
            loading={submitting}
            disabled={submitDisabled}
            onClick={() => void handleSubmit()}
          >
            提交扫描任务（{number(validation.targets.length)}）
          </Button>
        </div>
      )}
    </Modal>
  )
}
