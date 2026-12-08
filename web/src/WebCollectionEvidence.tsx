import { useState } from 'react'
import { Button, Descriptions, Space, Tag, Typography } from 'antd'
import { CheckOutlined, CopyOutlined } from '@ant-design/icons'
import type { Asset, WebScanOptions, WebStage } from './api'
import { activeFingerprintStatus, webResultReasons, webStopReason } from './webCollectionReasons'

type Response = {
  url?: string
  status_code?: number
  request_raw?: string
  header_raw?: string
  body?: string
  body_storage?: string
  body_sha256?: string
  encoded_bytes?: number
  decoded_bytes?: number
  completeness?: string
  error?: string
}
type Redirect = { from_url: string; to_url?: string; status_code: number; outcome: string; attempt_index: number }
type Supplement = { url: string; outcome: string; reused?: boolean; error?: string; response?: Response; rule_results?: { rule_id: string; rule_revision: number; outcome: string }[]; storage?: { request_truncated?: boolean; headers_truncated?: boolean } }
type Envelope = {
  probe: { web_scan_options?: WebScanOptions; execution_profile?: string; capability_gaps?: string[]; sdk_result?: unknown; enrichment_profile?: string; input_url?: string; requests: number; attempts?: Response[]; redirects?: Redirect[] }
  fingerprint?: { matches?: { name: string; engine: string; candidate?: boolean; candidate_reason?: string }[]; active?: { complete: boolean; requests: number; completed_rule_ids?: string[]; remaining_rule_ids?: string[]; stop_reason?: string; rules?: { rule_id: string; status: string; requests: number; error?: string }[]; responses?: Response[] } }
  requests_budget_used?: number; supplements?: Supplement[]
  supplement_plan?: { omitted_rules_count?: number }
  storage?: { headers_omitted?: boolean; omitted_supplements?: number; omitted_technologies?: number }
  browser?: { waf?: { waf_vendor?: string; waf_challenge?: boolean; blocked_by_waf?: boolean; signals?: string[]; dom?: string; dom_sha256?: string; dom_truncated?: boolean; dom_source?: string; response_html?: string; response_sha256?: string; response_truncated?: boolean }; js_dom_enabled?: boolean; js_dom?: WebStage; screenshot?: WebStage & { sha256?: string }; complete: boolean; browser_version?: string; total_rules: number; evaluated_rules: number; unsupported_rules: number; incomplete_rules: number; requests: number; stop_reason?: string; error?: string; sample_window?: string; plan_sha256?: string; matches?: { name: string; version?: string; evidence?: unknown }[]; rules?: { rule_id: string; status: string; error?: string }[]; blocked?: { url: string; method: string; reason: string }[]; attempts?: Response[] }
}
type BrowserStage = NonNullable<Asset['browser']>

const utf8Encoder = new TextEncoder()
const utf8Decoder = new TextDecoder('utf-8', { fatal: false })

function utf8Bytes(text: string): number {
  return utf8Encoder.encode(text).length
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`
}

function decodeResponseBody(raw?: string): { text: string; bytes: number } {
  if (!raw) return { text: '', bytes: 0 }
  try {
    const bin = atob(raw)
    const buf = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i)
    return { text: utf8Decoder.decode(buf), bytes: buf.length }
  } catch {
    return { text: raw, bytes: utf8Bytes(raw) }
  }
}

function CopyPacketButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  const handleCopy = () => {
    const done = () => {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    }
    if (navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText(text).then(done).catch(() => undefined)
      return
    }
    try {
      const area = document.createElement('textarea')
      area.value = text
      area.style.position = 'fixed'
      area.style.opacity = '0'
      document.body.appendChild(area)
      area.select()
      document.execCommand('copy')
      document.body.removeChild(area)
      done()
    } catch {
      // ignore clipboard fallback errors
    }
  }
  return <Button type="text" size="small" icon={copied ? <CheckOutlined /> : <CopyOutlined />} onClick={handleCopy}>{copied ? '已复制' : '复制'}</Button>
}

function PacketSection({ title, text, truncated, extra }: { title: string; text: string; truncated?: boolean; extra?: string }) {
  return <>
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, marginTop: 6 }}>
      <Space size={6} wrap>
        <span className="muted">{title}</span>
        <span className="cell-secondary mono">{formatBytes(utf8Bytes(text))}</span>
        {truncated && <Tag color="orange">已截断预览</Tag>}
        {extra && <span className="cell-secondary">{extra}</span>}
      </Space>
      <CopyPacketButton text={text} />
    </div>
    <pre className="evidence-block">{text}</pre>
  </>
}

export function BrowserEvidence({ value, stage }: { value?: Envelope['browser']; stage?: BrowserStage }) {
  if ((!value && !stage) || value?.js_dom_enabled === false) return null
  const state = value?.js_dom?.state || stage?.js_dom?.state || stage?.state || (value?.complete ? 'complete' : 'partial')
  if (state === 'not_selected') return null
  if (state === 'not_applicable') return <div className="compact-note">JS / DOM：{webStopReason(value?.js_dom?.stop_reason || stage?.js_dom?.stop_reason || stage?.stop_reason || value?.stop_reason) || '此入口无需浏览器补充'}</div>
  return <section><div className="filter-bar"><strong>Wapp JS / DOM</strong><Space size={4}><Tag color={state === 'complete' ? 'success' : state === 'pending' ? 'processing' : 'warning'}>{{ pending: '等待补充', complete: '观测完成', partial: '部分完成' }[state] || state}</Tag>{value && <Tag>{value.requests} 次请求</Tag>}</Space></div>
    {state === 'pending' && <div className="compact-note">基础 HTTP 结果已就绪，浏览器使用独立并发槽继续识别。</div>}
    {value && <><div className="compact-note">已求值 {value.evaluated_rules} / {value.total_rules} 条 · 不兼容 {value.unsupported_rules} · 未完成 {value.incomplete_rules}{value.browser_version ? ` · ${value.browser_version}` : ''}</div>
      {state !== 'complete' && <div className="compact-note amber">{webStopReason(value.js_dom?.stop_reason || value.stop_reason, value.js_dom?.error || value.error)}</div>}
      <details className="verification-check"><summary>匹配与执行证据</summary><div className="compact-note">{value.sample_window} · 计划 {value.plan_sha256?.slice(0, 16)}</div><pre className="evidence-block">{JSON.stringify({ matches: value.matches || [], rules: value.rules || [] }, null, 2)}</pre></details>
      {!!value.blocked?.length && <details className="verification-check"><summary>未加载资源 · {value.blocked.length}</summary><pre className="evidence-block">{JSON.stringify(value.blocked, null, 2)}</pre></details>}
    </>}
  </section>
}
const labels: Record<string, string> = {
  followed: '已跟随', not_followed: '未跟随', blocked_downgrade: '协议降级阻止', blocked_cross_origin: '跨源阻止', cross_origin: '跨源阻止', blocked_origin: '跨源阻止', blocked_scope: '超出范围', loop: '跳转循环', hop_limit: '已达跳转上限',
  skipped_budget: '请求预算已用完', skipped_limit: '补采数量受限', skipped_incomplete_reuse: '已有证据不完整',
  missing_location: '缺少跳转地址', invalid_location: '跳转地址无效', location_too_long: '跳转地址过长', canceled: '已停止', fetch_failed: '后续请求失败',
  matched: '产品确认', not_matched: '未匹配', partial: '响应不完整', error: '采集异常',
}
const label = (value: string) => labels[value] || value
const color = (value: string) => value === 'followed' || value === 'matched' ? 'green' : value === 'error' || value === 'fetch_failed' ? 'red' : value === 'not_matched' ? undefined : 'orange'

function bodyStorageTag(response: Response) {
  if (response.body) {
    if (response.body_storage === 'inline_truncated' || response.body_storage === 'prefix') {
      return <Tag color="orange">正文预览</Tag>
    }
    return <Tag color="blue">含正文</Tag>
  }
  if (response.body_storage === 'hash_only') {
    return <Tag>仅摘要</Tag>
  }
  return null
}

function ResponseDetails({ response, requestTruncated, headersTruncated }: { response?: Response; requestTruncated?: boolean; headersTruncated?: boolean }) {
  if (!response) return null
  const decoded = decodeResponseBody(response.body)
  const bodyTruncated = response.body_storage === 'inline_truncated' || response.body_storage === 'prefix' || (!!response.decoded_bytes && decoded.bytes > 0 && decoded.bytes < response.decoded_bytes)
  const bodyExtra = response.decoded_bytes && decoded.bytes > 0 && response.decoded_bytes !== decoded.bytes
    ? `原始共 ${formatBytes(response.decoded_bytes)}`
    : undefined
  return <>
    {response.error && <div className="error-text">{response.error}</div>}
    {response.request_raw && <PacketSection title="请求报文" text={response.request_raw} truncated={requestTruncated} />}
    {response.header_raw && <PacketSection title="响应头" text={response.header_raw} truncated={headersTruncated} />}
    {decoded.text ? (
      <PacketSection title="响应正文" text={decoded.text} truncated={bodyTruncated} extra={bodyExtra} />
    ) : response.body_storage === 'hash_only' ? (
      <div className="compact-note">该条请求正文未内联保存（hash_only{response.decoded_bytes ? ` · 原始大小 ${formatBytes(response.decoded_bytes)}` : ''}），主响应完整报文请在下方「响应报文」标签查看。</div>
    ) : response.status_code ? (
      <div className="compact-note">响应正文为空。</div>
    ) : null}
    {response.body_sha256 && <div className="cell-secondary mono break-text">正文 SHA-256 {response.body_sha256}{response.decoded_bytes ? ` · 解码 ${formatBytes(response.decoded_bytes)}` : ''}</div>}
  </>
}

export function WAFEvidence({ waf }: { waf?: NonNullable<Envelope['browser']>['waf'] }) {
  return <>{waf?.dom && <details className="verification-check"><summary>{waf.dom_source === 'static-inert-dom' ? 'WAF 拦截页静态 DOM 证据' : 'WAF 响应正文证据（未渲染）'}{waf.dom_truncated ? '（受大小限制截断）' : ''}</summary><div className="compact-note">{waf.dom_source === 'static-inert-dom' ? '静态取证模式：截图中的脚本与内嵌文档已置为惰性内容，不执行验证。' : '正文来自 HTTP 响应，未取得浏览器渲染 DOM。'}</div><div className="cell-secondary">{waf.signals?.join(' · ')} · {waf.dom_source} · SHA-256 {waf.dom_sha256}</div><pre className="evidence-block">{waf.dom}</pre></details>}{waf?.response_html && <details className="verification-check"><summary>原始 WAF 响应正文{waf.response_truncated ? '（受大小限制截断）' : ''}</summary><div className="cell-secondary">SHA-256 {waf.response_sha256}</div><pre className="evidence-block">{decodeResponseBody(waf.response_html).text}</pre></details>}</>
}

export function WebCollectionEvidence({ raw, finalURL, stage, options, screenshot, statusCode, error, progress }: { raw?: string; finalURL?: string; stage?: BrowserStage; options?: WebScanOptions; screenshot?: Asset['screenshot']; statusCode?: number; error?: string; progress?: Asset['http_progress'] }) {
  let value: Envelope
  try { const parsed = JSON.parse(raw || ''); value = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Envelope : { probe: { requests: 0 } } } catch { value = { probe: { requests: 0 } } }
  const reasons = webResultReasons({ browser: stage, screenshot, evidence: raw, status_code: statusCode, error, web_scan_options: options, http_progress: progress })
  const waf = value.browser?.waf
  const notes = <>{reasons.map(reason => <div className="compact-note amber" key={reason}>{reason}</div>)}<WAFEvidence waf={waf} /></>
  if (value?.probe?.execution_profile === 'web-full-v2') {
    const active = value.fingerprint?.active
    const selected = options || value.probe.web_scan_options
    const activeStatus = activeFingerprintStatus({ web_scan_options: selected, http_progress: progress }, active)
    const redirects = Array.isArray(value.probe.redirects) ? value.probe.redirects : []
    const followedCount = redirects.filter(step => step.outcome === 'followed').length
    const hasBlockedRedirect = redirects.some(step => step.outcome === 'blocked_cross_origin' || step.outcome === 'cross_origin' || step.outcome === 'blocked_downgrade')
    const hasDowngradeRedirect = redirects.some(step => step.outcome === 'blocked_downgrade')
    const hasCrossOriginRedirect = redirects.some(step => step.outcome === 'blocked_cross_origin' || step.outcome === 'cross_origin')
    const blockedSummary = hasDowngradeRedirect && hasCrossOriginRedirect ? ' · 含跨源与降级阻止' : hasDowngradeRedirect ? ' · 含降级阻止' : hasCrossOriginRedirect ? ' · 含跨源阻止' : ''
    const gaps = (value.probe.capability_gaps || []).filter(gap => !['http2-probe', 'unsafe', 'ztls', 'headless'].includes(gap) && !(gap === 'wappalyzer-browser-js-dom' && (selected?.js_dom === false || value.browser || stage)))
    const allResponses = [...(value.probe.attempts || []), ...(active?.responses || [])]
    return <section>{notes}<div className="filter-bar"><strong>HTTP 执行记录</strong><Space size={4} wrap><Tag>httpx 完整 Runner</Tag><Tag>已授权请求 {value.requests_budget_used ?? value.probe.requests}</Tag>{!!redirects.length && <Tag color={hasBlockedRedirect ? 'orange' : 'green'}>跳转 {followedCount}/{redirects.length}</Tag>}<Tag color={activeStatus.state === "complete" ? "success" : activeStatus.state === "not_selected" ? undefined : "warning"}>{activeStatus.label}</Tag>{selected?.passive === false && <Tag>被动指纹未开启</Tag>}</Space></div>
      {value.probe.input_url && finalURL && value.probe.input_url !== finalURL && <Descriptions size="small" column={1} items={[{ key: 'entry', label: '原始入口', children: <Typography.Text copyable className="mono break-text">{value.probe.input_url}</Typography.Text> }]} />}
      {!!redirects.length && <div className="redirect-chain">
        <div className="compact-note">跳转链 · 共 {redirects.length} 跳（已跟随 {followedCount} 跳{blockedSummary}）</div>
        {redirects.map((step, index) => <details className="verification-check" key={`full-redirect-${index}`}>
          <summary><Space size={4} wrap><Tag color={color(step.outcome)}>{label(step.outcome)}</Tag><Tag>{step.status_code}</Tag><span className="mono break-text">{step.from_url} → {step.to_url || '—'}</span></Space></summary>
          <ResponseDetails response={value.probe.attempts?.[step.attempt_index]} />
        </details>)}
      </div>}
      {selected?.active !== false && <div className="compact-note">主动执行单元：已完成 {active?.completed_rule_ids?.length || 0} · 剩余 {active?.remaining_rule_ids?.length || 0} · 本段网络请求 {active?.requests || 0}{active?.stop_reason ? ` · ${webStopReason(active.stop_reason)}` : ''}</div>}
      {!!gaps.length && <div className="compact-note amber">{gaps.map(gap => gap === 'wappalyzer-browser-js-dom' ? 'Wappalyzer 的浏览器 JS / DOM 条件未执行；已取得的响应指纹仍然有效。' : gap).join(' · ')}</div>}
      {selected?.js_dom !== false && <BrowserEvidence value={value.browser} stage={stage} />}
      {!!value.fingerprint?.matches?.some(match => match.candidate) && <div className="compact-note amber">候选指纹不触发 PoC：{value.fingerprint.matches.filter(match => match.candidate).map(match => `${match.name}（${match.candidate_reason === 'goby_rdp_inside_word_required' ? '仅命中单词内部 rdp 子串' : match.candidate_reason || '需独立证据确认'}）`).join(' · ')}</div>}
      <details className="verification-check"><summary>httpx 元信息</summary><pre className="evidence-block">{JSON.stringify(value.probe.sdk_result, null, 2)}</pre></details>
      {selected?.active !== false && <details className="verification-check"><summary>主动规则执行结局</summary><pre className="evidence-block">{JSON.stringify(active?.rules || [], null, 2)}</pre></details>}
      <details className="verification-check"><summary>逐请求报文 · {allResponses.length} 条</summary>{allResponses.map((response, index) => <details className="verification-check" key={index}><summary><Space size={4} wrap><Tag>{response.status_code || '异常'}</Tag>{bodyStorageTag(response)}<span className="mono break-text">{response.url}</span></Space></summary><ResponseDetails response={response} /></details>)}</details>
    </section>
  }
  if (value?.probe?.enrichment_profile !== 'bounded-enrichment-v1') return <>{notes}<BrowserEvidence value={value.browser} stage={stage} /></>
  const redirects = Array.isArray(value.probe.redirects) ? value.probe.redirects : []
  const supplements = Array.isArray(value.supplements) ? value.supplements : []
  return <section>{notes}
    <div className="filter-bar"><strong>采集路径</strong><Space size={4} wrap>
      <Tag>请求预算 {value.requests_budget_used ?? value.probe.requests} / 8</Tag>
      <Tag>跟随 {redirects.filter(step => step.outcome === 'followed').length} 跳</Tag>
      {!!supplements.length && <Tag>补采记录 {supplements.length}</Tag>}
    </Space></div>
    {value.probe.input_url && value.probe.input_url !== finalURL && <Descriptions size="small" column={1} items={[{ key: 'entry', label: '原始入口', children: <Typography.Text copyable className="mono break-text">{value.probe.input_url}</Typography.Text> }]} />}
    {redirects.map((step, index) => <details className="verification-check" key={`redirect-${index}`}>
      <summary><Space size={4} wrap><Tag color={color(step.outcome)}>{label(step.outcome)}</Tag><Tag>{step.status_code}</Tag><span className="mono break-text">{step.from_url} → {step.to_url || '—'}</span></Space></summary>
      <ResponseDetails response={value.probe.attempts?.[step.attempt_index]} headersTruncated={value.storage?.headers_omitted} requestTruncated={value.storage?.headers_omitted} />
    </details>)}
    {supplements.map((item, index) => <details className="verification-check" key={`supplement-${index}`}>
      <summary><Tag color={color(item.outcome)}>{label(item.outcome)}</Tag>{item.reused && <Tag>复用响应</Tag>}<span className="mono break-text">GET {item.url}</span></summary>
      {item.error && <div className="error-text">{item.error}</div>}
      {item.rule_results?.map(result => <div className="cell-secondary" key={result.rule_id}><span className="mono">{result.rule_id} · v{result.rule_revision}</span> · {label(result.outcome)}</div>)}
      <ResponseDetails response={item.response} requestTruncated={item.storage?.request_truncated} headersTruncated={item.storage?.headers_truncated} />
    </details>)}
    {!!value.supplement_plan?.omitted_rules_count && <div className="compact-note">候选上限之外还有 {value.supplement_plan.omitted_rules_count} 条规则未检查。</div>}
    {!!value.storage?.omitted_supplements && <div className="compact-note">存储上限省略了 {value.storage.omitted_supplements} 条补采记录。</div>}
    {!!value.storage?.omitted_technologies && <div className="compact-note">存储上限省略了 {value.storage.omitted_technologies} 条指纹展示记录。</div>}
  </section>
}
