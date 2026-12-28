import { useEffect, useMemo } from 'react'
import { Alert, Button, Descriptions, Modal, Space, Tabs, Tag, Typography } from 'antd'
import { ArrowDownOutlined, ArrowUpOutlined } from '@ant-design/icons'
import { ApiClient, type Asset, formatTime } from './api'
import { LoadError, NoData, CopyValue, Status, useLoad } from './ui'
import { FindingStatus, findingEvidence, triggerLabel } from './Findings'
import { RulePurpose, Severity } from './RuleBadges'
import { WebCollectionEvidence, BrowserEvidence, WAFEvidence } from './WebCollectionEvidence'
import { HTTPScreenshot } from './HTTPScreenshot'
import { serviceIdentity, statusCode, screenshotQuality, domStateLabel, WAFBadge } from './resultHelpers'
import { webStopReason } from './webCollectionReasons'

export type EvidenceSelection = { id: string; ids: string[]; tab?: string }
const packetEncoder = new TextEncoder()
const size = (value: string) => `${(packetEncoder.encode(value).length / 1024).toFixed(1)} KiB`

function Packet({ value, truncated }: { value: string; truncated?: boolean }) {
  return (
    <>
      <div className="packet-toolbar">
        <span className="muted">{size(value)}{truncated && ' · 已截断采集'}</span>
        <Typography.Text copyable={{ text: value }}>复制报文</Typography.Text>
      </div>
      <pre className="evidence-block">{value}</pre>
    </>
  )
}

function Fingerprints({ asset }: { asset: Asset }) {
  return asset.technologies?.length ? (
    <div className="fingerprint-evidence">
      {asset.technologies.map((t, i) => (
        <details className="verification-check" key={`${t.name}-${i}`}>
          <summary>
            <Tag color={t.candidate ? 'warning' : 'blue'}>
              {t.name}{t.version && ` ${t.version}`}{t.candidate && ' · 候选'}
            </Tag>
          </summary>
          {(t.rule_ids?.length || t.rule_id) && (
            <div className="compact-note mono">来源规则：{(t.rule_ids || [t.rule_id]).join(' · ')}</div>
          )}
          <pre className="evidence-block">{t.evidence || '未记录识别依据'}</pre>
        </details>
      ))}
    </div>
  ) : (
    <NoData text="没有识别到指纹" />
  )
}

function EvidenceContent({
  api,
  a,
  runName,
  tab,
  terminal,
}: {
  api: ApiClient
  a: Asset
  runName?: string
  tab?: string
  terminal: boolean
}) {
  const envelope = useMemo(() => {
    try { return JSON.parse(a.evidence || '{}') } catch { return {} }
  }, [a.evidence])
  const decoded = envelope.probe?.response?.decoded_bytes as number | undefined
  const bodyTruncated = !!a.truncated || !!(decoded && packetEncoder.encode(a.body_excerpt || '').length < decoded)
  const blocks = useMemo(() => [
    { key: 'response', label: '响应报文', value: a.response_raw },
    { key: 'request', label: '请求报文', value: a.request_raw },
    { key: 'banner', label: '服务 Banner', value: a.banner },
    { key: 'headers', label: '响应头', value: a.headers && JSON.stringify(a.headers, null, 2) },
    { key: 'receipt', label: '接收凭证', value: a.positive_port_receipt && JSON.stringify(a.positive_port_receipt, null, 2) },
    { key: 'nuclei', label: 'Nuclei 输出', value: findingEvidence(a.evidence).jsonl },
  ].filter((b): b is { key: string; label: string; value: string } => !!b.value), [a])

  const quality = screenshotQuality(a, terminal)
  const shotStopRaw =
    (a.screenshot?.stop_reason === 'cross-origin-redirect' || a.screenshot?.stop_reason === 'tls-downgrade-blocked') && a.screenshot.url
      ? `${a.screenshot.stop_reason}: ${a.screenshot.url}`
      : a.screenshot?.stop_reason
  const shotReason = webStopReason(shotStopRaw, a.screenshot?.error)
  const isRedirectSkip = a.screenshot?.stop_reason === 'cross-origin-redirect' || a.screenshot?.stop_reason === 'tls-downgrade-blocked'
  const domState = a.browser?.js_dom?.state || a.browser?.state
  const domReason = webStopReason(a.browser?.js_dom?.stop_reason || a.browser?.stop_reason, a.browser?.js_dom?.error)

  const shared = [
    { key: 'run', label: '来源任务', children: runName || a.run_id, span: 2 },
    { key: 'target', label: '来源目标', children: <span className="mono">{a.source_target || a.target}</span>, span: 1 },
    { key: 'address', label: '连接地址', children: a.ip ? <CopyValue value={`${a.ip}:${a.port}`} /> : '未记录连接 IP', span: 1 },
  ]

  const kindItems = a.kind === 'http'
    ? [
        { key: 'time', label: '观测时间', children: formatTime(a.observed_at), span: 1 },
        { key: 'server', label: 'Server', children: a.server || '—', span: 1 },
        {
          key: 'final',
          label: isRedirectSkip ? '跳转目标（未跟随）' : '最终 URL',
          children: a.screenshot?.url
            ? <CopyValue value={a.screenshot.url} />
            : a.screenshot?.state === 'not_applicable' || a.screenshot?.state === 'not_selected'
              ? '未触发渲染'
              : '未记录',
          span: 2,
        },
        { key: 'shot-state', label: '截图状态', children: `${quality.label}${shotReason && shotReason !== quality.label ? ` · ${shotReason}` : ''}`, span: 2 },
      ]
    : a.kind === 'poc'
      ? [
          { key: 'time', label: '观测时间', children: formatTime(a.observed_at), span: 1 },
          {
            key: 'engine',
            label: '协议 / 执行引擎',
            children: (
              <Space size={6}>
                <Tag color={a.protocol?.toLowerCase() === 'tcp' || a.execution_profile === 'tcp-basic-v1' ? 'purple' : 'cyan'}>
                  {a.protocol?.toLowerCase() === 'tcp' || a.execution_profile === 'tcp-basic-v1' ? 'TCP' : 'HTTP'}
                </Tag>
                <span>{a.engine === 'nuclei' ? `Nuclei${a.engine_version ? ` v${a.engine_version}` : ''}` : '原生只读检查'}</span>
              </Space>
            ),
            span: 1,
          },
          { key: 'rule', label: '检查规则', children: `${a.rule_name || a.rule_id} · v${a.rule_revision}`, span: 1 },
          { key: 'template_id', label: '模板 ID', children: <CopyValue value={a.template_id || a.rule_id || '—'} />, span: 1 },
          { key: 'purpose', label: '检查类型', children: <RulePurpose value={a.purpose} />, span: 1 },
          { key: 'host', label: '命中目标', children: a.matched_at || a.host ? <CopyValue value={a.matched_at || a.host || ''} /> : '—', span: 1 },
          { key: 'trigger', label: '触发依据', children: `${a.matched_products?.join(' / ') || a.matched_product || '未绑定产品'} · ${triggerLabel(a.trigger_reason)}`, span: 2 },
          ...(a.matcher_name ? [{ key: 'matcher', label: '匹配器', children: <span className="mono">{a.matcher_name}</span>, span: a.content_sha256 ? 1 : 2 }] : []),
          ...(a.content_sha256 ? [{ key: 'sha', label: '模板摘要', children: <span className="mono">{a.content_sha256.slice(0, 16)}…</span>, span: a.matcher_name ? 1 : 2 }] : []),
          ...(a.extracted_results?.length ? [{ key: 'extracted', label: '提取结果', children: <Space wrap size={4}>{a.extracted_results.map((val, i) => <Tag key={i} className="mono">{val}</Tag>)}</Space>, span: 2 }] : []),
          ...(a.curl_command ? [{ key: 'curl', label: '复现命令', children: <Typography.Text copyable className="mono">{a.curl_command}</Typography.Text>, span: 2 }] : []),
          ...(a.verification ? [
            { key: 'cves', label: '关联 CVE', children: a.verification.cves.join(' · '), span: 2 },
            { key: 'proof', label: '验证条件', children: a.verification.summary, span: 2 },
            { key: 'source', label: '审核来源', children: <a href={`${a.verification.source_pin.repository}/blob/${a.verification.source_pin.revision}/${a.verification.source_pin.path}`} target="_blank" rel="noreferrer">{a.verification.source_pin.path} · {a.verification.source_pin.revision.slice(0, 12)}</a>, span: 2 },
          ] : []),
        ]
      : a.kind === 'port'
        ? [
            { key: 'time', label: '观测时间', children: formatTime(a.observed_at), span: 1 },
            { key: 'open', label: '发现结果', children: 'TCP 开放', span: 1 },
            ...(a.positive_port_receipt
              ? [
                  { key: 'accepted', label: '凭证接收', children: formatTime(a.positive_port_receipt.accepted_at), span: 1 },
                  { key: 'attempt', label: '执行版本', children: a.positive_port_receipt.source_attempt_no, span: 1 },
                  { key: 'batch', label: '结果批次', children: a.positive_port_receipt.batch_seq, span: 2 },
                ]
              : []),
          ]
        : [
            { key: 'time', label: '观测时间', children: formatTime(a.observed_at), span: 1 },
            { key: 'service', label: '服务', children: a.service || '未识别', span: 1 },
            { key: 'product', label: '产品 / 版本', children: serviceIdentity(a), span: 2 },
          ]

  const packets = (
    <>
      {blocks.length ? (
        <Tabs size="small" destroyOnHidden items={blocks.map(b => ({ key: b.key, label: b.label, children: <Packet value={b.value} truncated={a.truncated} /> }))} />
      ) : (
        <NoData text={a.kind === 'port' ? '端口发现记录不包含 HTTP 报文' : '这条结果未保存原始报文'} />
      )}
      {!!a.checks?.length && (
        <>
          <h3 className="section-caption">逐请求验证 · {a.checks.length} 次</h3>
          {a.checks.map((c, index) => (
            <details className="verification-check" key={index}>
              <summary>{index + 1}. {c.request_raw.split('\r\n')[0]}</summary>
              <Packet value={c.request_raw} />
              <Packet value={c.response_raw} />
            </details>
          ))}
        </>
      )}
    </>
  )

  return (
    <div className="evidence-content">
      {(a.browser?.state === 'pending' || a.screenshot?.state === 'pending') && (
        <Alert type="info" showIcon title={terminal ? '扫描已结束' : '采集阶段记录'} />
      )}
      <div className="evidence-heading">
        <CopyValue value={a.matched_at || a.url || `${a.ip || a.target}:${a.port}`} />
        {a.kind === 'poc' ? (
          <Space><Severity value={a.severity} /><FindingStatus value={a.finding_status} purpose={a.purpose} /></Space>
        ) : a.kind === 'http' ? (
          statusCode(a.status_code)
        ) : (
          <Tag>{a.protocol?.toUpperCase() || 'TCP'}</Tag>
        )}
      </div>
      {a.kind === 'http' && (
        <div className="evidence-summary">
          <h2>{a.title || '无页面标题'}</h2>
          <WAFBadge asset={a} />
          <span className={`status-dot ${quality.tone}`}>{quality.label}</span>
          {a.browser?.js_dom && <span>DOM <Status value={a.browser.js_dom.state} /></span>}
        </div>
      )}
      <Descriptions size="small" column={2} items={[...shared, ...kindItems]} />
      {a.error && <Alert type="warning" showIcon title="采集异常" description={a.error} />}
      {a.kind === 'poc' && a.evidence && <Alert type="info" showIcon title="检查依据" description={findingEvidence(a.evidence).summary} />}
      {a.truncated && <Alert type="info" showIcon title="报文超过采集上限，原始证据已标记截断" />}
      <Tabs
        className="evidence-tabs"
        defaultActiveKey={tab || (a.kind === 'http' ? 'fingerprints' : 'packet')}
        destroyOnHidden
        items={[
          ...(a.kind === 'http'
            ? [
                { key: 'screenshot', label: '截图预览', children: <HTTPScreenshot api={api} asset={a} detail terminal={terminal} /> },
                { key: 'html', label: 'HTML / 正文', children: a.body_excerpt ? <><div className="compact-note">按文本预览，不执行页面脚本{decoded ? ` · 原始解码 ${Number(decoded).toLocaleString()} B` : ''}</div><Packet value={a.body_excerpt} truncated={bodyTruncated} /></> : <NoData text="未保存正文；请查看响应报文" /> },
                { key: 'dom', label: 'JS / DOM', children: <><BrowserEvidence value={envelope.browser} stage={a.browser} /><WAFEvidence waf={envelope.browser?.waf} /><div className="compact-note">DOM 状态：{domStateLabel(domState, !terminal)} · {domReason || '无附加原因'}</div></> },
              ]
            : []),
          { key: 'fingerprints', label: '防护 / 指纹证据', children: <><div className="copy-fingerprints"><Typography.Text copyable={{ text: a.technologies?.map(t => `${t.name}${t.version ? ` ${t.version}` : ''}`).join('\n') || '' }}>复制指纹</Typography.Text></div><Fingerprints asset={a} /></> },
          { key: 'packet', label: '原始报文', children: packets },
          ...(a.kind === 'http' ? [{ key: 'execution', label: '采集路径', children: <WebCollectionEvidence raw={a.evidence} finalURL={a.url} stage={a.browser} options={a.web_scan_options} screenshot={a.screenshot} statusCode={a.status_code} error={a.error} progress={a.http_progress} /> }] : []),
        ]}
      />
    </div>
  )
}

export function EvidenceModal({
  api,
  selection,
  runName,
  terminal,
  close,
  select,
  onRetest,
}: {
  api: ApiClient
  selection: EvidenceSelection
  runName?: string
  terminal: boolean
  close: () => void
  select: (id: string) => void
  onRetest?: (a: Asset) => void
}) {
  const { id, ids, tab } = selection
  const data = useLoad<Asset>(api, `/observations/${encodeURIComponent(id)}`)
  const index = ids.indexOf(id)

  useEffect(() => {
    const listener = (event: KeyboardEvent) => {
      if (event.target instanceof Element && event.target.closest('input,textarea,select,[contenteditable=true],[role=combobox]')) return
      const next = event.key === 'ArrowDown' ? index + 1 : event.key === 'ArrowUp' ? index - 1 : -1
      if (next >= 0 && next < ids.length) { event.preventDefault(); select(ids[next]) }
    }
    document.addEventListener('keydown', listener)
    return () => document.removeEventListener('keydown', listener)
  }, [ids, index, select])

  return (
    <Modal
      className="observation-modal"
      zIndex={1200}
      open
      centered
      width={920}
      onCancel={close}
      loading={data.loading && !data.data}
      title={
        <Space size={10}>
          <span>结果详情</span>
          {index >= 0 && <span className="muted wb-num" style={{ fontWeight: 400, fontSize: 12 }}>{index + 1} / {ids.length}</span>}
          <Button size="small" icon={<ArrowUpOutlined />} aria-label="上一条结果" disabled={index <= 0} onClick={() => select(ids[index - 1])} />
          <Button size="small" icon={<ArrowDownOutlined />} aria-label="下一条结果" disabled={index < 0 || index >= ids.length - 1} onClick={() => select(ids[index + 1])} />
        </Space>
      }
      footer={
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <span className="muted" style={{ fontSize: 12 }}>↑ / ↓ 切换结果 · Esc 关闭</span>
          <Space>
            {data.data?.kind === 'poc' && data.data.rule_id && onRetest && (
              <Button
                type="primary"
                onClick={() => {
                  const finding = data.data!
                  close()
                  onRetest(finding)
                }}
              >
                一键复测
              </Button>
            )}
            <Button onClick={close}>关闭</Button>
          </Space>
        </div>
      }
      destroyOnHidden
    >
      <div className="wb-modal-body-scroll">
        <LoadError error={data.error} retry={() => void data.reload()} />
        {data.data && <EvidenceContent key={id} api={api} a={data.data} runName={runName} tab={tab} terminal={terminal} />}
      </div>
    </Modal>
  )
}
