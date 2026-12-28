import { lazy, Suspense, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import {
  App,
  Button,
  Checkbox,
  Dropdown,
  Form,
  Input,
  Modal,
  Pagination,
  Segmented,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Upload,
} from 'antd'
import {
  CloudDownloadOutlined,
  CopyOutlined,
  DeleteOutlined,
  DownOutlined,
  DownloadOutlined,
  ImportOutlined,
  PlusOutlined,
  RollbackOutlined,
} from '@ant-design/icons'
import {
  ApiClient,
  type LibraryOverviewData,
  type LibraryRule,
  type RuleKind,
  type ServiceProbeSpec,
  type SyncJob,
} from './api'
import { LoadError, NoData, PageSkeleton, Refresh, number, saveBlob, useLoad, usePageVisible } from './ui'
import { useDebouncedValue } from './useLoad'
import { ProgressFallback } from './TopProgressBar'
import { prefetchSourceSyncPanel, prefetchUpstreamCatalog } from './prefetch'
import { RulePurpose, Severity, severityNames } from './RuleBadges'
import { MergeFunnelStrip, SyncJobBanner } from './SourceSyncBanner'
import { evaluateSyncJobPollError, executionModeInfo, shouldPollSync, syncJobPollDelayMs } from './librarySyncHelpers'

const SourceSyncPanel = lazy(() => import('./SourceSyncPanel').then(m => ({ default: m.SourceSyncPanel })))
const UpstreamCatalog = lazy(() => import('./UpstreamCatalog').then(m => ({ default: m.UpstreamCatalog })))
const NucleiUpstreamCatalogPanel = lazy(() => import('./UpstreamCatalog').then(m => ({ default: m.NucleiUpstreamCatalogPanel })))
const CustomNucleiModal = lazy(() => import('./CustomNucleiModal').then(m => ({ default: m.CustomNucleiModal })))

export type LibraryPageData = {
  items: LibraryRule[]
  total: number
  counts: Record<RuleKind, number>
  purpose_counts?: Record<string, number>
  poc_counts?: {
    total: number
    enabled: number
    disabled: number
    http_basic_v1: number
    http_basic_enabled?: number
    tcp_basic_v1?: number
    tcp_basic_enabled?: number
    ssl_basic_v1?: number
    ssl_basic_enabled?: number
    dns_basic_v1?: number
    dns_basic_enabled?: number
    native: number
    verification: number
    discovery: number
    check: number
  }
}

const engineNames: Record<string, string> = {
  'httpx-cff': 'Wappalyzer',
  fingers: 'Fingers',
  fingerprinthub: 'FingerprintHub',
  ehole: 'EHole',
  goby: 'Goby',
  nuclei: 'Nuclei',
  native: '自定义',
}

const capabilityNames: Record<string, string> = {
  http_passive: '响应匹配',
  http_active: '主动请求',
  favicon: '图标',
  title: '标题',
}

const kindName: Record<RuleKind, string> = {
  http: 'HTTP 指纹库',
  port: '端口服务指纹',
  poc: '漏洞 PoC 模板',
}

const probeModeMeta: Record<ServiceProbeSpec['mode'], { label: string; color: string }> = {
  active_probe: { label: '主动握手探针', color: 'geekblue' },
  passive_banner: { label: '被动 Banner 解析', color: 'green' },
  tls_probe: { label: 'TLS / ALPN 探针', color: 'cyan' },
}

export { RulePurpose, Severity, severityNames } from './RuleBadges'

function initialDefinition(kind: RuleKind) {
  if (kind === 'poc') {
    return {
      condition: 'and',
      requests: [
        {
          method: 'GET',
          path: '/',
          condition: 'and',
          matchers: [
            { part: 'status', type: 'status', status: [200] },
            { part: 'body', type: 'word', words: ['replace-with-exact-evidence'] },
          ],
        },
      ],
    }
  }
  return {
    product: 'Example',
    condition: 'and',
    matchers: [
      {
        part: kind === 'port' ? 'banner' : 'header',
        type: 'word',
        words: [kind === 'port' ? 'Example service' : 'Server: Example'],
      },
    ],
  }
}

function download(name: string, data: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  URL.revokeObjectURL(url)
}

function RuleEditor({
  api,
  rule,
  kind,
  close,
  saved,
}: {
  api: ApiClient
  rule: LibraryRule | 'new' | null
  kind: RuleKind
  close: () => void
  saved: () => void
}) {
  const { message, modal } = App.useApp()
  const [form] = Form.useForm()
  const [busy, setBusy] = useState(false)
  const [resetting, setResetting] = useState(false)
  const [error, setError] = useState('')
  const existing = rule && rule !== 'new' ? rule : undefined
  const engine = existing?.engine || 'native'
  const verification = existing?.verification
  const collect = Form.useWatch('collection_enabled', form) ?? !!existing?.collection
  const httpNative = (existing?.kind || kind) === 'http' && engine === 'native'
  const products = useLoad<{ items: string[] }>(
    api,
    rule && ((existing?.kind || kind) === 'poc' || (httpNative && collect)) ? '/library/products' : null,
  )

  useEffect(() => {
    if (!rule) return
    setError('')
    form.setFieldsValue({
      id: existing?.id || `${kind}-custom-${crypto.randomUUID().slice(0, 8)}`,
      name: existing?.name || '',
      description: existing?.description || '',
      tags: existing?.tags || [],
      applies_to: existing?.applies_to || [],
      severity: existing?.severity || 'info',
      enabled: existing?.enabled || false,
      source: existing?.source || 'custom',
      collection_enabled: !!existing?.collection,
      collection_path: existing?.collection?.path || '/',
      collection_products: existing?.collection?.products || [],
      content:
        engine === 'nuclei'
          ? existing?.template
          : JSON.stringify(
              engine === 'httpx-cff' ? existing?.fingerprint || {} : existing?.definition || initialDefinition(kind),
              null,
              2,
            ),
    })
  }, [rule, kind, form, existing, engine])

  const submit = async (values: Record<string, unknown>) => {
    setBusy(true)
    setError('')
    try {
      // Strip read-only list/provenance summary keys so DisallowUnknownFields PUT succeeds cleanly.
      const cleanExisting = existing ? { ...existing } : undefined
      if (cleanExisting) {
        delete cleanExisting.execution_mode
        delete cleanExisting.contributing_sources
        delete cleanExisting.duplicate_of
        delete cleanExisting.similar_to
        delete cleanExisting.local_modified
        delete cleanExisting.has_enabled_override
        delete cleanExisting.upstream_retired
        delete cleanExisting.match_summary
        delete cleanExisting.source_id
        delete cleanExisting.execution_available
        delete cleanExisting.catalog_only
        delete cleanExisting.execution_profile
        delete cleanExisting.template_id
        delete cleanExisting.content_sha256
        delete cleanExisting.purpose_class
        delete cleanExisting.purpose_reasons
        delete cleanExisting.purpose_risk_flags
        delete cleanExisting.execution_risk_flags
        delete cleanExisting.auto_run_eligible
        delete cleanExisting.capabilities
        delete cleanExisting.default_disabled_reason
        delete cleanExisting.runtime_reason
        delete cleanExisting.cves
        delete cleanExisting.http_basic_compatible
        delete cleanExisting.compatibility_reason
        delete cleanExisting.promoted
      }
      const body = {
        ...cleanExisting,
        id: String(values.id).trim(),
        kind: existing?.kind || kind,
        engine,
        name: String(values.name).trim(),
        description: values.description,
        severity: values.severity || existing?.severity || 'info',
        tags: values.tags || [],
        applies_to: (existing?.kind || kind) === 'poc' ? values.applies_to || [] : [],
        source: values.source,
        enabled: !!values.enabled,
        ...(httpNative
          ? {
              collection: values.collection_enabled
                ? {
                    ...existing?.collection,
                    path: String(values.collection_path).trim(),
                    products: values.collection_products || [],
                  }
                : null,
            }
          : {}),
        ...(engine === 'nuclei'
          ? { template: values.content }
          : engine === 'httpx-cff'
            ? { fingerprint: JSON.parse(String(values.content)), definition: existing?.definition || {}, template: '' }
            : { definition: JSON.parse(String(values.content)), template: '' }),
        ...(existing ? { expected_revision: existing.revision } : {}),
      }
      await api.request(existing ? `/library/${encodeURIComponent(existing.id)}` : '/library', {
        method: existing ? 'PUT' : 'POST',
        body: JSON.stringify(body),
      })
      saved()
      close()
    } catch (e) {
      setError(e instanceof SyntaxError ? '规则 JSON 格式不正确' : e instanceof Error ? e.message : '保存失败')
    } finally {
      setBusy(false)
    }
  }

  const resetToUpstream = () => {
    if (!existing) return
    modal.confirm({
      title: `恢复“${existing.name}”为上游默认定义？`,
      content: '将清除该规则的本地内容修改与启用状态覆盖，恢复为当前同步的上游原始规则。',
      okText: '恢复上游默认',
      cancelText: '取消',
      onOk: async () => {
        setResetting(true)
        try {
          await api.request(`/library/${encodeURIComponent(existing.id)}/reset`, { method: 'POST' })
          message.success('已恢复为上游默认规则')
          saved()
          close()
        } catch (e) {
          message.error(e instanceof Error ? e.message : '恢复失败')
        } finally {
          setResetting(false)
        }
      },
    })
  }

  return (
    <Modal
      title={existing ? existing.name : `新建${kindName[kind]}`}
      open={!!rule}
      centered
      width={740}
      footer={null}
      onCancel={close}
      destroyOnHidden
    >
      <div className="wb-modal-body-scroll">
      <LoadError error={error} />
      {existing && (existing.source_id || existing.local_modified || existing.has_enabled_override || existing.upstream_retired) && (
        <div className="fp-provenance-box">
          <Space wrap size={6}>
            <Tag>{existing.source_id ? `同步来源 · ${existing.source_id}` : existing.builtin ? '内置规则' : '自定义规则'}</Tag>
            {existing.execution_mode && (
              <Tag color={executionModeInfo(existing.execution_mode).color}>
                {executionModeInfo(existing.execution_mode).label}
              </Tag>
            )}
            {existing.local_modified && <Tag color="warning">已本地修改（同步时自动保留）</Tag>}
            {existing.has_enabled_override && <Tag color="blue">启用状态已覆盖</Tag>}
            {existing.upstream_retired && <Tag color="error">上游已撤回</Tag>}
          </Space>
          {existing.source_id && (existing.local_modified || existing.has_enabled_override) && (
            <Button
              size="small"
              icon={<RollbackOutlined />}
              loading={resetting}
              onClick={resetToUpstream}
            >
              恢复上游默认
            </Button>
          )}
        </div>
      )}
      {verification && (
        <div className="verification-note">
          <Space wrap>
            <RulePurpose value="verification" />
            {verification.cves.map(cve => (
              <Tag key={cve}>{cve}</Tag>
            ))}
            <Tag>正向验证 + 阴性对照</Tag>
          </Space>
          <p>{verification.summary}</p>
          <a
            href={`${verification.source_pin.repository}/blob/${verification.source_pin.revision}/${verification.source_pin.path}`}
            target="_blank"
            rel="noreferrer"
          >
            官方模板 · {verification.source_pin.revision.slice(0, 12)}
          </a>
        </div>
      )}
      <Form form={form} layout="vertical" onFinish={submit} requiredMark={false} className="rule-form">
        <div className="two-fields">
          <Form.Item label="规则名称" name="name" rules={[{ required: true, whitespace: true, message: '请输入名称' }]}>
            <Input maxLength={200} />
          </Form.Item>
          <Form.Item label="规则 ID" name="id" rules={[{ required: true, message: '请输入规则 ID' }]}>
            <Input className="mono" disabled={!!existing} />
          </Form.Item>
        </div>
        <Form.Item label="描述" name="description">
          <Input.TextArea rows={2} maxLength={4096} />
        </Form.Item>
        <div className="two-fields">
          <Form.Item label="标签" name="tags">
            <Select disabled={!!verification} mode="tags" tokenSeparators={[',']} placeholder="输入后回车" />
          </Form.Item>
          <Form.Item label="来源" name="source">
            <Input readOnly={!!verification} maxLength={1024} />
          </Form.Item>
        </div>
        {(existing?.kind || kind) === 'poc' && (
          <div className="two-fields">
            <Form.Item label="风险级别" name="severity">
              <Select
                disabled={!!verification}
                options={Object.entries(severityNames).map(([value, label]) => ({ value, label }))}
              />
            </Form.Item>
            <div className="rule-engine-field">
              <span>执行引擎</span>
              <Tag>{engine === 'nuclei' ? 'Nuclei' : '原生只读检查'}</Tag>
            </div>
          </div>
        )}
        {(existing?.kind || kind) === 'poc' && (
          <>
            <Form.Item
              label="关联指纹"
              name="applies_to"
              extra="匹配任一组件后执行；留空则需在任务中手动选择该规则。"
            >
              <Select
                disabled={!!verification}
                mode="tags"
                tokenSeparators={[',']}
                aria-label="关联指纹"
                placeholder="例如 WordPress、Apache Tomcat"
                loading={products.loading}
                options={products.data?.items.map(value => ({ value, label: value })) || []}
              />
            </Form.Item>
            <LoadError error={products.error} retry={() => void products.reload()} />
          </>
        )}
        {httpNative && (
          <>
            <Form.Item name="collection_enabled" valuePropName="checked">
              <Checkbox>按已识别产品补采</Checkbox>
            </Form.Item>
            {collect && (
              <div className="two-fields">
                <Form.Item
                  label="同源 GET 路径"
                  name="collection_path"
                  rules={[{ required: true, message: '请输入固定路径' }]}
                >
                  <Input className="mono" placeholder="/api/v1/version" />
                </Form.Item>
                <Form.Item
                  label="候选产品"
                  name="collection_products"
                  rules={[{ required: true, type: 'array', min: 1, message: '至少指定一个产品' }]}
                >
                  <Select
                    mode="tags"
                    tokenSeparators={[',']}
                    options={products.data?.items.map(value => ({ value, label: value })) || []}
                  />
                </Form.Item>
              </div>
            )}
          </>
        )}
        {existing?.nuclei?.execution_profile && (
          <div className="compact-note mono">
            原始 YAML · {existing.nuclei?.template_id} · SHA-256 {existing.nuclei?.content_sha256?.slice(0, 16)}…
          </div>
        )}
        <Form.Item
          label={
            engine === 'nuclei'
              ? 'Nuclei 模板 · YAML'
              : engine === 'httpx-cff'
                ? 'Wappalyzer 原始规则 · JSON'
                : collect && httpNative
                  ? '补采响应匹配 · JSON'
                  : '匹配定义 · JSON'
          }
          name="content"
          rules={[{ required: true, message: '请输入规则定义' }]}
        >
          <Input.TextArea readOnly={!!verification} className="mono rule-code" rows={16} spellCheck={false} />
        </Form.Item>
        <div className="rule-editor-footer">
          <Form.Item name="enabled" valuePropName="checked" noStyle>
            <Checkbox>启用规则</Checkbox>
          </Form.Item>
          {existing && (
            <span className="muted">
              {existing.builtin ? '内置' : existing.source_id ? existing.source_id : '自定义'} · v{existing.revision}
            </span>
          )}
          <span className="bar-spacer" />
          <Button onClick={close}>取消</Button>
          <Button htmlType="submit" type="primary" loading={busy}>
            保存规则
          </Button>
        </div>
      </Form>
      </div>
    </Modal>
  )
}

function ImportRules({
  api,
  open,
  presetFormat,
  close,
  imported,
}: {
  api: ApiClient
  open: boolean
  presetFormat: 'json' | 'nuclei' | 'fingers'
  close: () => void
  imported: () => void
}) {
  const [format, setFormat] = useState<'json' | 'nuclei' | 'fingers'>(presetFormat)
  const [profile, setProfile] = useState('http-basic-v1')
  const [content, setContent] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const { message } = App.useApp()

  useEffect(() => {
    if (open) {
      setFormat(presetFormat)
      if (presetFormat === 'nuclei') setProfile('http-basic-v1')
      setError('')
    }
  }, [open, presetFormat])

  const submit = async () => {
    setBusy(true)
    setError('')
    try {
      if (format === 'fingers') {
        const result = await api.request<{
          validation: Record<string, { total: number; loaded: number; exact_duplicates?: number; rejections?: unknown[] }>
        }>('/library/fingerprint-bundles/import', { method: 'POST', body: content })
        const counts = { total: 0, loaded: 0, duplicates: 0, rejected: 0 }
        for (const s of Object.values(result.validation)) {
          counts.total += s.total
          counts.loaded += s.loaded
          counts.duplicates += s.exact_duplicates || 0
          counts.rejected += s.rejections?.length || 0
        }
        const receipt = `导入 ${counts.total} 条记录，装载 ${counts.loaded} 条，完全重复 ${counts.duplicates} 条，拒绝 ${counts.rejected} 条；原文与拒绝状态保留在目录中`
        if (counts.rejected) message.warning(receipt, 10)
        else message.success(receipt)
        setContent('')
        imported()
        close()
        return
      }
      const body = JSON.stringify({
        format,
        content,
        ...(format === 'nuclei' ? { execution_profile: profile } : {}),
      })
      if (new Blob([body]).size > 32 * 1024 * 1024) throw new Error('导入请求不能超过 32 MB，请分批导入')
      const r = await api.request<{ count: number }>('/library/import', { method: 'POST', body })
      message.success(`已导入 ${r.count} 条规则，默认禁用`)
      setContent('')
      imported()
      close()
    } catch (e) {
      setError(e instanceof Error ? e.message : '导入失败')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      title="导入规则或执行包"
      open={open}
      centered
      width={740}
      footer={null}
      onCancel={close}
      destroyOnHidden
    >
      <div className="wb-modal-body-scroll">
      <LoadError error={error} />
      <div className="import-toolbar">
        <Segmented
          value={format}
          onChange={v => setFormat(v as 'json' | 'nuclei' | 'fingers')}
          options={[
            { label: '规则 JSON', value: 'json' },
            { label: 'Nuclei YAML', value: 'nuclei' },
            { label: 'fingers 执行包', value: 'fingers' },
          ]}
        />
        <span className="bar-spacer" />
        <Upload
          accept=".json,.yaml,.yml"
          showUploadList={false}
          beforeUpload={async file => {
            if (file.size > 32 * 1024 * 1024) {
              setError('文件不能超过 32 MB')
              return false
            }
            const text = await file.text()
            setContent(text)
            setFormat(
              text.includes('shen-fingerprint-bundle-v2')
                ? 'fingers'
                : /\.ya?ml$/i.test(file.name)
                  ? 'nuclei'
                  : 'json',
            )
            setError('')
            return false
          }}
        >
          <Button icon={<ImportOutlined />}>选择本地文件</Button>
        </Upload>
      </div>
      {format === 'nuclei' && (
        <div className="filter-bar" style={{ paddingTop: 10 }}>
          <span className="muted">执行格式</span>
          <Segmented
            size="small"
            value={profile}
            onChange={value => setProfile(String(value))}
            options={[
              { label: 'HTTP 产品识别', value: 'fingerprint-http-v1' },
              { label: 'PoC 原始 YAML', value: 'http-basic-v1' },
              { label: '兼容规范化（旧）', value: 'legacy' },
            ]}
          />
        </div>
      )}
      <Input.TextArea
        rows={21}
        className="mono rule-code"
        aria-label="导入规则内容"
        value={content}
        onChange={e => setContent(e.target.value)}
        placeholder={
          format === 'fingers'
            ? '粘贴导出的完整 v2 fingers 执行包；校验后原子发布为新任务默认包'
            : format === 'json'
              ? '粘贴导出的规则 JSON，最多 10000 条'
              : profile === 'http-basic-v1'
                ? '原始 Nuclei YAML：GET / HEAD，最多 3 个静态请求，需明确 info.metadata.product'
                : profile === 'fingerprint-http-v1'
                  ? '粘贴包含产品标识匹配条件的只读 HTTP 识别模板'
                  : '粘贴旧版可规范化模板'
        }
        spellCheck={false}
      />
      <div className="compact-note">
        {format === 'fingers'
          ? '完整包通过原生编译与 http-ir-passive-v1 增量校验后原子发布；已有扫描任务继续保留原包快照。'
          : profile === 'fingerprint-http-v1'
            ? '导入后默认禁用。保留原始 YAML；启用后进入 HTTP 指纹识别，已有响应可匹配时不重复采集。'
            : '导入后默认禁用。原始 YAML 保留注释与原始模板 ID；仅支持静态同源只读请求。'}
      </div>
      <div className="modal-actions">
        <Button onClick={close}>取消</Button>
        <Button type="primary" loading={busy} disabled={!content.trim()} onClick={() => void submit()}>
          校验并导入
        </Button>
      </div>
      </div>
    </Modal>
  )
}

function OriginalFingerprint({ rule, close }: { rule: LibraryRule | null; close: () => void }) {
  const mode = executionModeInfo(rule?.execution_mode, rule?.capabilities, rule?.engine, rule?.nuclei?.catalog_only)
  const dupOf = rule?.duplicate_of || rule?.record?.duplicate_of
  const simTo = rule?.similar_to || rule?.record?.similar_to
  return (
    <Modal
      title={rule?.name || 'HTTP 指纹详情'}
      open={!!rule}
      centered
      width={800}
      footer={null}
      onCancel={close}
      destroyOnHidden
    >
      <div className="wb-modal-body-scroll">
      <Space wrap style={{ marginBottom: 10 }}>
        <Tag>{engineNames[rule?.engine || ''] || rule?.engine}</Tag>
        <Tag color={mode.color}>{mode.label}</Tag>
        {rule?.record?.capabilities.map(c => (
          <Tag key={c}>{capabilityNames[c] || c}</Tag>
        ))}
        <Tag color={rule?.record?.load_status === 'loaded' ? 'success' : 'warning'}>
          {rule?.record?.load_status === 'loaded' ? '已装载' : `未装载 · ${rule?.record?.load_status || '状态未知'}`}
        </Tag>
      </Space>
      <div className="fp-provenance-box mono">
        <div>
          <div>
            来源文件：{rule?.record?.path} · #{rule?.record?.index}
          </div>
          <div>内容哈希：{rule?.record?.content_hash}</div>
          <div>稳定 ID：{rule?.record?.stable_id || rule?.id}</div>
        </div>
      </div>
      {dupOf && (
        <div className="compact-note">
          完全重复来源：<span className="mono">{dupOf}</span>。原文与来源保留，同一执行单元自动合并去重。
        </div>
      )}
      {simTo && (
        <div className="compact-note">
          语义近似组：<span className="mono">{simTo}</span>。保留独立匹配，仅作人工审阅参考。
        </div>
      )}
      <div className="filter-bar" style={{ paddingInline: 0 }}>
        <a href={rule?.record?.original_reference} target="_blank" rel="noreferrer">
          查看上游 GitHub 原始定义
        </a>
        <span className="bar-spacer" />
        <Button
          icon={<DownloadOutlined />}
          onClick={() =>
            rule &&
            download(`shen-${rule.engine}-${rule.record?.content_hash.slice(0, 12)}.json`, {
              record: rule.record,
              original: rule.original,
            })
          }
        >
          导出原文 JSON
        </Button>
      </div>
      <pre className="evidence-block">{JSON.stringify(rule?.original, null, 2)}</pre>
      </div>
    </Modal>
  )
}

type LibraryTab = 'http' | 'poc' | 'port' | 'sources'

export function LibraryPage({
  api,
  active = true,
  onQuickVulnScan,
}: {
  api: ApiClient
  active?: boolean
  onQuickVulnScan?: (ruleId: string, rule?: LibraryRule) => void
}) {
  const { message, modal } = App.useApp()
  const pageVisible = usePageVisible()
  const [tab, setTab] = useState<LibraryTab>('http')
  const kind: RuleKind = tab === 'poc' ? 'poc' : tab === 'port' ? 'port' : 'http'
  const [portView, setPortView] = useState<'probes' | 'matchers'>('probes')
  const [pocView, setPocView] = useState<'all' | 'enabled' | 'disabled' | 'upstream'>('all')
  const [draft, setDraft] = useState('')
  const query = useDeferredValue(useDebouncedValue(draft.trim()))
  const [previousQuery, setPreviousQuery] = useState(query)
  const [sourceID, setSourceID] = useState('')
  const [purpose, setPurpose] = useState('')
  const [severity, setSeverity] = useState('')
  const [productDraft, setProductDraft] = useState('')
  const productFilter = useDeferredValue(useDebouncedValue(productDraft.trim()))
  const [enabled, setEnabled] = useState('')
  const [engine, setEngine] = useState('')
  const [pocProtocol, setPocProtocol] = useState('')
  const [capability, setCapability] = useState('')
  const [execMode, setExecMode] = useState('')
  const [dedup, setDedup] = useState('unique')
  const [localState, setLocalState] = useState('')
  const [page, setPage] = useState(1)
  if (previousQuery !== query) {
    setPreviousQuery(query)
    setPage(1)
  }

  const [editing, setEditing] = useState<LibraryRule | 'new' | null>(null)
  const [customNucleiEdit, setCustomNucleiEdit] = useState<LibraryRule | 'new' | null>(null)
  const [original, setOriginal] = useState<LibraryRule | null>(null)
  const [importOpen, setImportOpen] = useState(false)
  const [importPreset, setImportPreset] = useState<'json' | 'nuclei' | 'fingers'>('json')
  const [catalogOpen, setCatalogOpen] = useState(false)
  const [busyID, setBusyID] = useState('')
  const [exporting, setExporting] = useState(false)
  const [selected, setSelected] = useState<LibraryRule[]>([])
  const [sourceBusy, setSourceBusy] = useState<string[]>([])
  const [trackedJob, setTrackedJob] = useState<SyncJob | null>(null)
  const [bannerDismissed, setBannerDismissed] = useState(false)

  useEffect(() => {
    if (!active) {
      setEditing(null)
      setCustomNucleiEdit(null)
      setOriginal(null)
      setImportOpen(false)
      setCatalogOpen(false)
    }
  }, [active])

  const [pollInterval, setPollInterval] = useState(0)
  const overview = useLoad<LibraryOverviewData>(api, '/library/overview', pollInterval)

  const effectivePocEnabled = kind === 'poc' ? (pocView === 'enabled' ? 'true' : pocView === 'disabled' ? 'false' : enabled) : enabled
  const path =
    kind === 'http'
      ? '/library/http-fingerprints?' +
        new URLSearchParams({
          kind,
          q: query,
          enabled,
          source_id: sourceID,
          capability,
          engine,
          execution_mode: execMode,
          dedup,
          local_state: localState,
          limit: '50',
          offset: String((page - 1) * 50),
        })
      : '/library?' +
        new URLSearchParams({
          kind,
          q: query,
          enabled: effectivePocEnabled,
          source_id: sourceID,
          purpose: kind === 'poc' ? purpose : '',
          severity: kind === 'poc' ? severity : '',
          product: kind === 'poc' ? productFilter : '',
          engine: kind === 'poc' && pocProtocol === 'native' ? 'native' : kind !== 'port' ? engine : '',
          ...(kind === 'poc' && (pocProtocol === 'http-basic-v1' || pocProtocol === 'tcp-basic-v1' || pocProtocol === 'ssl-basic-v1' || pocProtocol === 'dns-basic-v1') ? { execution_profile: pocProtocol } : {}),
          limit: '50',
          offset: String((page - 1) * 50),
        })

  const skipLibraryFetch =
    tab === 'sources' || (tab === 'port' && portView === 'probes') || (tab === 'poc' && pocView === 'upstream')
  const data = useLoad<LibraryPageData>(api, skipLibraryFetch ? null : path)

  useEffect(() => {
    setSelected([])
  }, [tab, pocView, pocProtocol, query, enabled, engine, sourceID, purpose, severity, productFilter, execMode, dedup, localState])

  const reloadAll = useCallback(() => {
    setSelected([])
    void overview.reload()
    if (!skipLibraryFetch) {
      void data.reload()
    }
  }, [overview.reload, data.reload, skipLibraryFetch])

  const lastOverviewSig = useRef<string | undefined>(undefined)

  useEffect(() => {
    const polling = shouldPollSync(overview.data, trackedJob)
    setPollInterval(active && pageVisible && polling ? 1500 : 0)

    if (overview.data?.active_sync_job) {
      setTrackedJob(overview.data.active_sync_job)
      setBannerDismissed(false)
    } else if (trackedJob && trackedJob.status === 'running' && overview.data?.latest_sync_job?.id === trackedJob.id) {
      setTrackedJob(overview.data.latest_sync_job)
    }

    if (overview.data?.sources) {
      const sig = overview.data.sources
        .map(s => `${s.id}:${s.status}:${s.revision || ''}:${s.updated_at || ''}`)
        .join('|')
      if (lastOverviewSig.current !== undefined && lastOverviewSig.current !== sig) {
        if (!skipLibraryFetch) {
          void data.reload()
        }
      }
      lastOverviewSig.current = sig
    }
  }, [overview.data, trackedJob, active, pageVisible, skipLibraryFetch, data.reload])

  // Poll specific job while running with bounded exponential backoff and immediate stop on 404.
  useEffect(() => {
    if (!active || !pageVisible || !trackedJob || trackedJob.status !== 'running') return
    let cancelled = false
    let timer = 0
    let consecutiveErrors = 0
    const trackedID = trackedJob.id

    const pollOnce = () => {
      void api
        .request<{ job: SyncJob }>(`/library/sync-jobs/${encodeURIComponent(trackedID)}`)
        .then(res => {
          if (cancelled) return
          consecutiveErrors = 0
          if (!res?.job) {
            setTrackedJob(null)
            setPollInterval(0)
            void overview.reload()
            return
          }
          setTrackedJob(res.job)
          if (res.job.status !== 'running') {
            setPollInterval(0)
            void overview.reload()
            if (!skipLibraryFetch) void data.reload()
            return
          }
          timer = window.setTimeout(pollOnce, syncJobPollDelayMs(0))
        })
        .catch(err => {
          if (cancelled) return
          const decision = evaluateSyncJobPollError(err, consecutiveErrors)
          consecutiveErrors += 1
          if (decision.stopPolling) {
            if (decision.clearTrackedJob) {
              setTrackedJob(null)
              setPollInterval(0)
            }
            if (decision.reloadOverview) {
              void overview.reload()
              void api.request('/library/sync-status').catch(() => null)
              if (!skipLibraryFetch) void data.reload()
            }
            return
          }
          timer = window.setTimeout(pollOnce, decision.nextDelayMs)
        })
    }

    timer = window.setTimeout(pollOnce, syncJobPollDelayMs(0))
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [active, pageVisible, trackedJob?.id, trackedJob?.status, api, overview.reload, data.reload, kind, portView])

  const syncAll = async (scope: 'http' | 'all' = 'http') => {
    setBannerDismissed(false)
    setSourceBusy(['__all__'])
    try {
      const res = await api.request<{ job: SyncJob; already_running?: boolean }>('/library/sources/sync-all', {
        method: 'POST',
        body: JSON.stringify({ scope }),
      })
      if (res.job) setTrackedJob(res.job)
      if (res.already_running) message.info('已有同步任务正在执行，已连接当前进度')
      else message.success(scope === 'http' ? '已启动全部 HTTP 指纹源同步' : '已启动全部指纹与模板源同步')
      void overview.reload()
    } catch (e) {
      message.error(e instanceof Error ? e.message : '启动同步失败')
    } finally {
      setSourceBusy([])
    }
  }

  const syncSingleSource = async (id: string) => {
    setBannerDismissed(false)
    setSourceBusy(prev => [...new Set([...prev, id])])
    try {
      const res = await api.request<{ job_id?: string; already_running?: boolean }>(
        `/library/sources/${encodeURIComponent(id)}/update`,
        { method: 'POST' },
      )
      if (res.job_id) {
        const jobRes = await api.request<{ job: SyncJob }>(`/library/sync-jobs/${encodeURIComponent(res.job_id)}`).catch(() => null)
        if (jobRes?.job) setTrackedJob(jobRes.job)
      }
      if (res.already_running) message.info('该来源正在同步中')
      void overview.reload()
    } catch (e) {
      message.error(e instanceof Error ? e.message : '启动同步失败')
    } finally {
      setSourceBusy(prev => prev.filter(item => item !== id))
    }
  }

  const load = async (id: string, copy = false) => {
    const row = data.data?.items.find(item => item.id === id)
    if (row?.source_managed) {
      setBusyID(id)
      try {
        setOriginal(await api.request<LibraryRule>(`/library/http-fingerprints/${encodeURIComponent(id)}`))
      } catch (e) {
        message.error(e instanceof Error ? e.message : '读取失败')
      } finally {
        setBusyID('')
      }
      return
    }
    setBusyID(id)
    try {
      const r = await api.request<LibraryRule>(`/library/${encodeURIComponent(id)}`)
      if (copy) {
        const copyID = `${kind}-custom-${crypto.randomUUID().slice(0, 8)}`
        const item = {
          ...r,
          id: copyID,
          name: `${r.name}（副本）`,
          builtin: false,
          revision: 1,
          enabled: false,
          template: r.nuclei?.execution_profile ? r.template : r.template?.replace(/^id:\s*.+$/m, `id: ${copyID}`),
        }
        await api.request('/library', { method: 'POST', body: JSON.stringify(item) })
        reloadAll()
        message.success('副本已创建，默认禁用')
      } else if (r.kind === 'poc' && r.engine === 'nuclei' && !r.builtin) {
        setCustomNucleiEdit({
          ...r,
          source_id: row?.source_id,
          execution_mode: row?.execution_mode,
          local_modified: row?.local_modified,
          upstream_retired: row?.upstream_retired,
        })
      } else {
        // Carry list provenance flags into editor banner without altering rule fields.
        setEditing({
          ...r,
          source_id: row?.source_id,
          execution_mode: row?.execution_mode,
          local_modified: row?.local_modified,
          has_enabled_override: row?.has_enabled_override,
          upstream_retired: row?.upstream_retired,
        })
      }
    } catch (e) {
      message.error(e instanceof Error ? e.message : '读取失败')
    } finally {
      setBusyID('')
    }
  }

  const toggle = async (rule: LibraryRule, value: boolean) => {
    setBusyID(rule.id)
    try {
      await api.request(`/library/${encodeURIComponent(rule.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: value, expected_revision: rule.revision }),
      })
      reloadAll()
    } catch (e) {
      message.error(e instanceof Error ? e.message : '更新失败')
      void data.reload()
    } finally {
      setBusyID('')
    }
  }

  const remove = (rules: LibraryRule[]) =>
    modal.confirm({
      title: rules.length === 1 ? `删除“${rules[0].name}”？` : `删除选中的 ${number(rules.length)} 条规则？`,
      content: '删除后不再用于新任务，后续同步不会覆盖该本地删除决定；已有任务保留原规则快照。',
      okText: '删除',
      cancelText: '返回',
      okButtonProps: { danger: true },
      onOk: async () => {
        try {
          await api.request('/library/delete', {
            method: 'POST',
            body: JSON.stringify({ items: rules.map(r => ({ id: r.id, expected_revision: r.revision })) }),
          })
          reloadAll()
          message.success(`已删除 ${number(rules.length)} 条规则`)
        } catch (e) {
          message.error(e instanceof Error ? e.message : '删除失败')
          void data.reload()
          throw e
        }
      },
    })

  const batchEnable = async (rules: LibraryRule[], nextEnabled: boolean) => {
    const editable = rules.filter(r => !r.source_managed)
    if (!editable.length) {
      message.warning('所选规则均为只读来源规则')
      return
    }
    setBusyID('__batch__')
    try {
      const r = await api.request<{ updated_count: number }>('/library/batch-enable', {
        method: 'POST',
        body: JSON.stringify({
          items: editable.map(x => ({ id: x.id, expected_revision: x.revision })),
          enabled: nextEnabled,
        }),
      })
      reloadAll()
      message.success(`已${nextEnabled ? '启用' : '停用'} ${number(r.updated_count)} 条规则`)
    } catch (e) {
      message.error(e instanceof Error ? e.message : '批量更新失败')
      void data.reload()
    } finally {
      setBusyID('')
    }
  }

  const exportRules = async (onlySelected = false) => {
    setExporting(true)
    try {
      const params = new URLSearchParams(
        onlySelected
          ? { kind, ids: selected.map(r => r.id).join(',') }
          : {
              kind,
              q: query,
              enabled: effectivePocEnabled,
              source_id: kind === 'http' && sourceID === 'fingers' ? '' : sourceID,
              purpose: kind === 'poc' ? purpose : '',
              severity: kind === 'poc' ? severity : '',
              product: kind === 'poc' ? productFilter : '',
              engine: kind === 'poc' ? engine : '',
            },
      )
      const r = await api.request<{ items: LibraryRule[] }>(`/library/export?${params}`)
      download(`shen-${kind}-rules${onlySelected ? '-selected' : ''}.json`, r)
    } catch (e) {
      message.error(e instanceof Error ? e.message : '导出失败')
    } finally {
      setExporting(false)
    }
  }

  const filteredProbes = useMemo(() => {
    const probes = overview.data?.port_service?.probes || []
    if (!query) return probes
    const q = query.toLowerCase()
    return probes.filter(
      p =>
        p.service.toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q) ||
        (p.default_port || '').toLowerCase().includes(q),
    )
  }, [overview.data?.port_service?.probes, query])

  const anySyncing = shouldPollSync(overview.data, trackedJob) || sourceBusy.length > 0
  const fingersBundleDigest = overview.data?.sources?.find(s => s.id === 'fingers')?.stats?.bundle

  const tabCounts: Record<LibraryTab, number | undefined> = {
    http: overview.data?.funnel?.unique_http_catalog ?? overview.data?.funnel?.merged_http_catalog ?? data.data?.counts?.http,
    poc: overview.data?.poc_templates?.library_total ?? data.data?.counts?.poc,
    port: overview.data?.port_service?.total_native_capabilities ?? data.data?.counts?.port,
    sources: overview.data?.sources?.length,
  }

  const tabLabels: Record<LibraryTab, string> = {
    http: 'HTTP 指纹',
    poc: '漏洞指纹',
    port: '端口指纹',
    sources: '数据来源',
  }

  const probeColumns = useMemo(() => [
    {
      title: '协议 / 服务',
      dataIndex: 'service',
      width: 170,
      render: (v: string) => <span className="mono strong">{v}</span>,
    },
    {
      title: '探测模式',
      dataIndex: 'mode',
      width: 165,
      render: (mode: ServiceProbeSpec['mode']) => {
        const meta = probeModeMeta[mode] || { label: mode, color: 'default' }
        return <Tag color={meta.color}>{meta.label}</Tag>
      },
    },
    {
      title: '默认调度端口',
      dataIndex: 'default_port',
      width: 190,
      render: (v?: string) => <span className="mono">{v || '全端口响应识别'}</span>,
    },
    {
      title: '协议解析与校验说明',
      dataIndex: 'description',
    },
  ], [])

  const columnsRef = useRef({ load, toggle, remove })
  columnsRef.current = { load, toggle, remove }

  const columns = useMemo(() => [
    {
      title: '规则名称',
      key: 'name',
      width: kind === 'poc' ? 250 : 275,
      render: (_: unknown, r: LibraryRule) => (
        <div className="name-cell">
          <button className="text-link strong" onClick={() => void columnsRef.current.load(r.id)}>
            {r.name}
          </button>
          <Space size={4} wrap>
            {kind === 'poc' && <RulePurpose value={r.purpose} />}
            {r.collection && <Tag color="blue">按产品补采</Tag>}
            {r.local_modified && <Tag color="warning">本地修改</Tag>}
            {!r.local_modified && r.has_enabled_override && <Tag color="blue">状态覆盖</Tag>}
            {r.upstream_retired && <Tag color="error">上游撤回</Tag>}
            {(r.duplicate_of || r.record?.duplicate_of) && <Tag>重复合并</Tag>}
            <Tooltip title={r.record?.original_id || r.id}>
              <span className="cell-secondary mono">
                {r.record?.original_id || (r.id.length > 32 ? `${r.id.slice(0, 29)}…` : r.id)}
                {!r.source_managed && ` · v${r.revision}`}
              </span>
            </Tooltip>
          </Space>
        </div>
      ),
    },
    ...(kind === 'poc'
      ? [
          {
            title: '关联指纹',
            key: 'products',
            width: 175,
            render: (_: unknown, r: LibraryRule) =>
              r.applies_to?.length ? (
                <Tooltip title={r.applies_to.join(' · ')}>
                  <span className="tag-list">
                    {r.applies_to.slice(0, 2).map(p => (
                      <Tag key={p}>{p}</Tag>
                    ))}
                    {r.applies_to.length > 2 && <Tag>+{r.applies_to.length - 2}</Tag>}
                  </span>
                </Tooltip>
              ) : (
                <Tag>手动指定</Tag>
              ),
          },
        ]
      : []),
    {
      title: kind === 'poc' ? '请求范围' : '匹配特征 / 路径',
      key: 'definition',
      width: kind === 'poc' ? 230 : 300,
      render: (_: unknown, r: LibraryRule) => (
        <Tooltip title={r.match_summary || r.description}>
          <span className="line-clamp mono">
            {r.collection
              ? `${r.collection.products.join(' / ')} → GET ${r.collection.path}`
              : r.record
                ? r.record.path
                : r.match_summary || r.description || '—'}
          </span>
        </Tooltip>
      ),
    },
    ...(kind === 'poc'
      ? [
          {
            title: '协议 / 引擎 / 级别',
            key: 'engine',
            width: 195,
            render: (_: unknown, r: LibraryRule) => {
              const execProfile = r.execution_profile || r.nuclei?.execution_profile || r.compatible_profile
              const templateID = r.template_id || r.nuclei?.template_id
              const badge =
                execProfile === 'tcp-basic-v1' || r.tcp_basic_compatible
                  ? { label: 'TCP', engineLabel: 'Nuclei TCP', color: 'purple' as const }
                  : execProfile === 'ssl-basic-v1' || r.ssl_basic_compatible
                    ? { label: 'SSL', engineLabel: 'Nuclei SSL', color: 'geekblue' as const }
                    : execProfile === 'dns-basic-v1' || r.dns_basic_compatible
                      ? { label: 'DNS', engineLabel: 'Nuclei DNS', color: 'gold' as const }
                      : { label: 'HTTP', engineLabel: execProfile === 'http-basic-v1' ? 'Nuclei 原文' : 'Nuclei', color: 'cyan' as const }
              return (
                <Space size={4}>
                  {kind === 'poc' && <Tag color={badge.color}>{badge.label}</Tag>}
                  <Tooltip title={execProfile && templateID ? `原始 YAML · ${templateID}` : undefined}>
                    <Tag color={r.engine === 'nuclei' ? badge.color : undefined}>
                      {r.engine === 'nuclei' ? badge.engineLabel : '原生'}
                    </Tag>
                  </Tooltip>
                  <Severity value={r.severity} />
                </Space>
              )
            },
          },
        ]
      : []),
    ...(kind === 'http'
      ? [
          {
            title: '执行通道',
            key: 'exec_mode',
            width: 120,
            render: (_: unknown, r: LibraryRule) => {
              const mode = executionModeInfo(r.execution_mode, r.capabilities, r.engine, r.nuclei?.catalog_only)
              return <Tag color={mode.color}>{mode.label}</Tag>
            },
          },
        ]
      : []),
    ...(kind === 'port'
      ? [
          {
            title: '标签',
            key: 'tags',
            width: 175,
            render: (_: unknown, r: LibraryRule) => (
              <span className="tag-list">{r.tags?.slice(0, 3).map(t => <Tag key={t}>{t}</Tag>)}</span>
            ),
          },
        ]
      : []),
    {
      title: '合并来源',
      key: 'source',
      width: 135,
      render: (_: unknown, r: LibraryRule) => (
        <Tooltip title={r.source}>
          <span className="tag-list">
            {(r.contributing_sources?.length ? r.contributing_sources : [r.source_managed ? r.engine : r.source_id || (r.builtin ? 'builtin' : 'custom')]).map(src => (
              <Tag key={src}>{engineNames[src] || (src === 'wappalyzer' ? 'Wappalyzer' : src === 'nuclei-templates' ? 'Nuclei' : src === 'builtin' ? '内置' : src === 'custom' ? '自定义' : src)}</Tag>
            ))}
          </span>
        </Tooltip>
      ),
    },
    {
      title: '状态',
      key: 'enabled',
      width: 82,
      render: (_: unknown, r: LibraryRule) =>
        r.source_managed ? (
          <Tag color={r.enabled ? 'success' : 'warning'}>{r.enabled ? '已装载' : '未装载'}</Tag>
        ) : (
          <Switch
            size="small"
            aria-label={`启用 ${r.name}`}
            checked={r.enabled}
            loading={busyID === r.id}
            onChange={v => void columnsRef.current.toggle(r, v)}
          />
        ),
    },
    {
      title: '',
      key: 'actions',
      width: kind === 'poc' ? 215 : 140,
      render: (_: unknown, r: LibraryRule) =>
        r.source_managed ? (
          <Button type="link" size="small" loading={busyID === r.id} onClick={() => void columnsRef.current.load(r.id)}>
            查看详情
          </Button>
        ) : (
          <Space size={2}>
            {kind === 'poc' && onQuickVulnScan && r.compatible !== false && (
              r.http_basic_compatible !== false ||
              r.tcp_basic_compatible === true ||
              r.ssl_basic_compatible === true ||
              r.dns_basic_compatible === true ||
              ['http-basic-v1', 'tcp-basic-v1', 'ssl-basic-v1', 'dns-basic-v1'].includes(r.execution_profile || r.nuclei?.execution_profile || '')
            ) && (
              <Button type="link" size="small" onClick={() => onQuickVulnScan(r.id, r)}>
                单漏洞检测
              </Button>
            )}
            <Button type="link" size="small" onClick={() => void columnsRef.current.load(r.id)}>
              编辑
            </Button>
            <Tooltip title="复制为自定义规则">
              <Button
                disabled={r.purpose === 'verification'}
                type="text"
                size="small"
                aria-label={`复制 ${r.name}`}
                icon={<CopyOutlined />}
                onClick={() => void columnsRef.current.load(r.id, true)}
              />
            </Tooltip>
            <Button type="link" danger size="small" onClick={() => void columnsRef.current.remove([r])}>
              删除
            </Button>
          </Space>
        ),
    },
  ], [kind, busyID, onQuickVulnScan])

  const hasActiveFilters = !!(
    draft ||
    enabled ||
    sourceID ||
    engine ||
    capability ||
    purpose ||
    severity ||
    productDraft ||
    execMode ||
    (kind === 'http' && dedup !== 'unique') ||
    localState ||
    pocProtocol ||
    (kind === 'poc' && pocView !== 'all')
  )

  return (
    <>
      <div className="page-bar">
        <h1>指纹库</h1>
        <span className="bar-spacer" />
        <Refresh onClick={reloadAll} loading={overview.loading || data.loading} />
        <Space.Compact>
          <Button type="primary" icon={<CloudDownloadOutlined />} loading={anySyncing} onClick={() => void syncAll('all')}>
            同步全部来源
          </Button>
          <Dropdown
            menu={{
              items: [
                { key: 'all', label: '同步全部来源（Fingers + Wappalyzer + Nuclei）' },
                { key: 'http', label: '仅同步基础 HTTP 指纹源（Fingers + Wappalyzer）' },
              ],
              onClick: ({ key }) => void syncAll(key === 'http' ? 'http' : 'all'),
            }}
          >
            <Button type="primary" icon={<DownOutlined />} aria-label="更多同步范围" disabled={anySyncing} />
          </Dropdown>
        </Space.Compact>
        <Button
          icon={<ImportOutlined />}
          onClick={() => {
            setImportPreset(tab === 'poc' ? 'nuclei' : 'json')
            setImportOpen(true)
          }}
        >
          导入规则
        </Button>
        <Button icon={<PlusOutlined />} onClick={() => setEditing('new')}>
          新建规则
        </Button>
      </div>

      <LoadError error={overview.error || data.error} retry={reloadAll} />

      {trackedJob && !bannerDismissed && (
        <SyncJobBanner job={trackedJob} dismiss={() => setBannerDismissed(true)} />
      )}

      <MergeFunnelStrip
        overview={overview.data}
        onSelectSourcesTab={() => setTab('sources')}
        onPrefetchSources={prefetchSourceSyncPanel}
      />

      <div className="workspace-tabs" role="tablist" aria-label="指纹库视图">
        {(['http', 'poc', 'port', 'sources'] as const).map(k => (
          <button
            key={k}
            role="tab"
            aria-selected={tab === k}
            aria-current={tab === k ? 'page' : undefined}
            onMouseEnter={k === 'sources' ? prefetchSourceSyncPanel : k === 'poc' ? prefetchUpstreamCatalog : undefined}
            onFocus={k === 'sources' ? prefetchSourceSyncPanel : k === 'poc' ? prefetchUpstreamCatalog : undefined}
            onClick={() => {
              setTab(k)
              setPage(1)
              setDraft('')
              setEngine('')
              setCapability('')
              setSourceID('')
              setExecMode('')
              setDedup(k === 'http' ? 'unique' : '')
              setLocalState('')
              setPurpose('')
              setSeverity('')
              setProductDraft('')
              setPocView('all')
            }}
          >
            {tabLabels[k]} <span className="count-badge wb-num">{number(tabCounts[k])}</span>
          </button>
        ))}
      </div>

      {tab === 'sources' ? (
        <section key="sources" className="fp-sources-section wb-tab-fade">
          <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
            <SourceSyncPanel
              api={api}
              overview={overview.data}
              activeJob={trackedJob}
              busyIDs={sourceBusy}
              onSyncSource={id => void syncSingleSource(id)}
              onOpenImport={preset => {
                setImportPreset(preset || 'json')
                setImportOpen(true)
              }}
              onOpenCatalog={() => setCatalogOpen(true)}
              onSelectSource={({ tab: nextTab, sourceID: nextSource, engine: nextEngine }) => {
                setTab(nextTab)
                setPage(1)
                setDraft('')
                setCapability('')
                setExecMode('')
                setLocalState('')
                setPurpose('')
                setSeverity('')
                setProductDraft('')
                setPocView('all')
                setSourceID(nextSource || '')
                setEngine(nextEngine || '')
                setDedup(nextTab === 'http' ? 'unique' : '')
              }}
            />
          </Suspense>
        </section>
      ) : (
      <section key={tab} className="table-panel wb-tab-fade">
        {tab === 'port' && (
          <div className="filter-bar" style={{ justifyContent: 'space-between' }}>
            <Segmented
              size="small"
              value={portView}
              onChange={v => {
                setPortView(v as 'probes' | 'matchers')
                setPage(1)
              }}
              options={[
                { label: `原生协议探针 (${number(overview.data?.port_service?.total_native_capabilities)})`, value: 'probes' },
                { label: `产品匹配规则 (${number(overview.data?.port_service?.matcher_rules_count)})`, value: 'matchers' },
              ]}
            />
            <span className="muted mono">
              {overview.data?.port_service?.engine || 'go-fastpath-v1'} · 回退 {overview.data?.port_service?.fallback || 'nmap-service-v1'}
            </span>
          </div>
        )}

        {tab === 'poc' && (
          <div className="filter-bar" style={{ justifyContent: 'space-between', flexWrap: 'wrap' }}>
            <Segmented
              size="small"
              value={pocView}
              onChange={v => {
                setPocView(v as 'all' | 'enabled' | 'disabled' | 'upstream')
                setPage(1)
              }}
              options={[
                { label: `已入库全部 (${number(overview.data?.poc_templates?.library_total || 0)})`, value: 'all' },
                { label: `已启用 (${number(overview.data?.poc_templates?.library_enabled || 0)})`, value: 'enabled' },
                { label: `未启用 (${number(overview.data?.poc_templates?.library_disabled ?? Math.max(0, (overview.data?.poc_templates?.library_total || 0) - (overview.data?.poc_templates?.library_enabled || 0)))})`, value: 'disabled' },
                { label: `上游待审核 (${number(overview.data?.poc_templates?.upstream_catalog_total || 0)})`, value: 'upstream' },
              ]}
            />
            <Space size={8}>
              <Button
                size="small"
                type="primary"
                icon={<PlusOutlined />}
                onClick={() => setCustomNucleiEdit('new')}
              >
                新建漏洞模板
              </Button>
              <Button
                size="small"
                icon={<ImportOutlined />}
                onClick={() => {
                  setImportPreset('nuclei')
                  setImportOpen(true)
                }}
              >
                导入 YAML PoC
              </Button>
            </Space>
          </div>
        )}

        {tab === 'poc' && pocView === 'upstream' ? (
          <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
            <NucleiUpstreamCatalogPanel
              api={api}
              active={active}
              mode="poc"
              onPromoted={reloadAll}
              onQuickScan={(ruleId, rule) => onQuickVulnScan?.(ruleId, rule as LibraryRule | undefined)}
            />
          </Suspense>
        ) : (
        <>
        <div className="filter-bar" style={{ flexWrap: 'wrap' }}>
          {!(kind === 'port' && portView === 'probes') && !(kind === 'poc' && (pocView === 'enabled' || pocView === 'disabled')) && (
            <Select
              aria-label="规则状态"
              value={enabled}
              onChange={v => {
                setEnabled(v)
                setPage(1)
              }}
              options={[
                { value: '', label: '全部状态' },
                { value: 'true', label: '已启用' },
                { value: 'false', label: '已禁用' },
              ]}
              style={{ width: 115 }}
            />
          )}
          {kind === 'http' && (
            <>
              <Select
                aria-label="规则来源"
                value={sourceID}
                onChange={value => {
                  setSourceID(value)
                  if (value === 'wappalyzer' && engine && engine !== 'httpx-cff') setEngine('')
                  else if (value === 'nuclei-templates' && engine && engine !== 'nuclei') setEngine('')
                  else if (value === 'fingers' && engine && !['fingers', 'fingerprinthub', 'ehole', 'goby'].includes(engine)) setEngine('')
                  setPage(1)
                }}
                style={{ width: 140 }}
                options={[
                  { value: '', label: '全部来源' },
                  { value: 'fingers', label: 'fingers 合集' },
                  { value: 'wappalyzer', label: 'Wappalyzer' },
                  { value: 'nuclei-templates', label: 'Nuclei 导入' },
                ]}
              />
              <Select
                aria-label="指纹引擎"
                value={engine}
                onChange={v => {
                  setEngine(v)
                  if (v === 'httpx-cff' && sourceID && sourceID !== 'wappalyzer') setSourceID('')
                  else if (v === 'nuclei' && sourceID && sourceID !== 'nuclei-templates') setSourceID('')
                  else if (['fingers', 'fingerprinthub', 'ehole', 'goby'].includes(v) && sourceID && sourceID !== 'fingers') setSourceID('')
                  setPage(1)
                }}
                style={{ width: 140 }}
                options={[
                  { value: '', label: '全部引擎' },
                  ...Object.entries(engineNames).map(([value, label]) => ({ value, label })),
                ]}
              />
              <Select
                aria-label="执行通道"
                value={execMode}
                onChange={v => {
                  setExecMode(v)
                  setPage(1)
                }}
                style={{ width: 125 }}
                options={[
                  { value: '', label: '全部通道' },
                  { value: 'passive-ir', label: '被动 IR' },
                  { value: 'active', label: '主动探测' },
                  { value: 'wappalyzer', label: 'Wappalyzer' },
                  { value: 'catalog-only', label: '仅目录' },
                ]}
              />
              <Select
                aria-label="去重状态"
                value={dedup}
                onChange={v => {
                  setDedup(v)
                  setPage(1)
                }}
                style={{ width: 135 }}
                options={[
                  { value: 'unique', label: '仅唯一指纹' },
                  { value: '', label: '全部含重复' },
                  { value: 'duplicate', label: '完全重复' },
                  { value: 'similar', label: '语义近似' },
                ]}
              />
              <Select
                aria-label="本地修改状态"
                value={localState}
                onChange={v => {
                  setLocalState(v)
                  setPage(1)
                }}
                style={{ width: 125 }}
                options={[
                  { value: '', label: '本地：全部' },
                  { value: 'modified', label: '本地修改/覆盖' },
                  { value: 'custom', label: '自定义规则' },
                  { value: 'retired', label: '上游已撤回' },
                ]}
              />
            </>
          )}
          {kind === 'poc' && (
            <>
              <Select
                aria-label="风险级别"
                value={severity}
                onChange={v => {
                  setSeverity(v)
                  setPage(1)
                }}
                style={{ width: 115 }}
                options={[
                  { value: '', label: '全部级别' },
                  { value: 'critical', label: '严重' },
                  { value: 'high', label: '高危' },
                  { value: 'medium', label: '中危' },
                  { value: 'low', label: '低危' },
                  { value: 'info', label: '信息' },
                ]}
              />
              <Input
                aria-label="关联产品筛选"
                placeholder="产品 / 技术栈（如 nacos）"
                allowClear
                value={productDraft}
                onChange={e => {
                  setProductDraft(e.target.value)
                  setPage(1)
                }}
                style={{ width: 185 }}
              />
              <Select
                aria-label="检查类型"
                value={purpose}
                onChange={value => {
                  setPurpose(value)
                  setPage(1)
                }}
                style={{ width: 150 }}
                options={[
                  { value: '', label: '全部检查' },
                  { value: 'verification', label: `漏洞验证 ${number(data.data?.purpose_counts?.verification)}` },
                  { value: 'discovery', label: `发现检查 ${number(data.data?.purpose_counts?.discovery)}` },
                  { value: 'check', label: `其他检查 ${number(data.data?.purpose_counts?.check)}` },
                ]}
              />
              <Select
                aria-label="PoC 协议"
                value={pocProtocol}
                onChange={v => {
                  setPocProtocol(v)
                  if (v === 'native') setEngine('native')
                  else if (engine === 'native') setEngine('')
                  setPage(1)
                }}
                options={[
                  { value: '', label: '全部协议' },
                  { value: 'http-basic-v1', label: 'HTTP (http-basic-v1)' },
                  { value: 'tcp-basic-v1', label: 'TCP (tcp-basic-v1)' },
                  { value: 'ssl-basic-v1', label: 'SSL (ssl-basic-v1)' },
                  { value: 'dns-basic-v1', label: 'DNS (dns-basic-v1)' },
                  { value: 'native', label: '内置原生' },
                ]}
                style={{ width: 175 }}
              />
              <Select
                aria-label="PoC 引擎"
                value={engine}
                onChange={v => {
                  setEngine(v)
                  if (v !== 'native' && pocProtocol === 'native') setPocProtocol('')
                  setPage(1)
                }}
                options={[
                  { value: '', label: '全部引擎' },
                  { value: 'native', label: '原生检查' },
                  { value: 'nuclei', label: 'Nuclei' },
                ]}
                style={{ width: 130 }}
              />
            </>
          )}
          <Input.Search
            key={`${kind}-${portView}`}
            className="result-search"
            aria-label="搜索规则"
            placeholder={
              kind === 'port' && portView === 'probes'
                ? '搜索协议、端口或探测说明'
                : '搜索名称、ID、标签或关联指纹'
            }
            allowClear
            value={draft}
            onChange={e => setDraft(e.target.value)}
            onSearch={v => {
              setDraft(v.trim())
              setPage(1)
            }}
          />
          {kind === 'http' ? (
            <Dropdown
              menu={{
                items: [
                  { key: 'rules', label: '导出 Wappalyzer / Nuclei / 自定义规则' },
                  { key: 'bundle', label: '导出 fingers 执行包', disabled: !fingersBundleDigest },
                ],
                onClick: ({ key }) => {
                  if (key === 'rules') void exportRules()
                  else if (fingersBundleDigest) {
                    void api
                      .blob(`/library/fingerprint-bundles/${fingersBundleDigest}`)
                      .then(blob => saveBlob('shen-fingers-bundle.json', blob))
                      .catch(e => message.error(e.message))
                  }
                },
              }}
            >
              <Button type="text" icon={<DownloadOutlined />}>
                导出
              </Button>
            </Dropdown>
          ) : kind === 'port' && portView === 'probes' ? null : (
            <Button type="text" icon={<DownloadOutlined />} loading={exporting} onClick={() => void exportRules()}>
              导出筛选结果
            </Button>
          )}
        </div>

        {hasActiveFilters && !(kind === 'port' && portView === 'probes') && (
          <div className="filter-summary">
            <span role="status">筛选已启用 · {number(data.data?.total)} 条规则</span>
            {query && <Tag>{query}</Tag>}
            <Button
              type="text"
              size="small"
              onClick={() => {
                setDraft('')
                setEnabled('')
                setSourceID('')
                setEngine('')
                setCapability('')
                setPurpose('')
                setExecMode('')
                setDedup(kind === 'http' ? 'unique' : '')
                setLocalState('')
                setSeverity('')
                setProductDraft('')
                setPocProtocol('')
                if (kind === 'poc') setPocView('all')
                setPage(1)
              }}
            >
              清空筛选
            </Button>
          </div>
        )}

        {!!selected.length && (
          <div className="library-selection">
            <span>
              已选 <b>{number(selected.length)}</b> 条
            </span>
            <Button size="small" type="text" onClick={() => setSelected([])}>
              清空选择
            </Button>
            <span className="bar-spacer" />
            {kind === 'poc' && (
              <>
                <Button size="small" type="primary" ghost loading={busyID === '__batch__'} onClick={() => void batchEnable(selected, true)}>
                  批量启用
                </Button>
                <Button size="small" loading={busyID === '__batch__'} onClick={() => void batchEnable(selected, false)}>
                  批量停用
                </Button>
              </>
            )}
            <Button size="small" icon={<DownloadOutlined />} loading={exporting} onClick={() => void exportRules(true)}>
              导出选中
            </Button>
            <Button size="small" danger icon={<DeleteOutlined />} onClick={() => remove(selected)}>
              删除选中
            </Button>
          </div>
        )}

        {kind === 'port' && portView === 'probes' ? (
            <Table<ServiceProbeSpec>
              rowKey="id"
              size="small"
              tableLayout="fixed"
              dataSource={filteredProbes}
              loading={overview.loading && !overview.data}
              pagination={false}
              scroll={{ x: 860 }}
              locale={{ emptyText: <NoData text="没有匹配的原生协议探针" /> }}
              columns={probeColumns}
            />
        ) : (
          <>
            <Table
              rowKey="id"
              size="small"
              tableLayout="fixed"
              rowSelection={{
                selectedRowKeys: selected.map(r => r.id),
                preserveSelectedRowKeys: true,
                onChange: (_, rows) => setSelected(rows.filter(Boolean).slice(0, 1000)),
                getCheckboxProps: r => ({
                  disabled: !!r.source_managed || (selected.length >= 1000 && !selected.some(x => x.id === r.id)),
                  'aria-label': `选择 ${r.name}`,
                }),
              }}
              dataSource={data.data?.items || []}
              columns={columns}
              loading={data.loading && !data.data}
              pagination={false}
              scroll={{ x: kind === 'poc' ? 1220 : 1140 }}
              locale={{ emptyText: <NoData text="没有符合条件的规则" /> }}
            />
            <div className="table-pagination">
              <span>{number(data.data?.total)} 条规则</span>
              <Pagination
                size="small"
                current={page}
                pageSize={50}
                total={data.data?.total || 0}
                showSizeChanger={false}
                onChange={setPage}
              />
            </div>
          </>
        )}
        </>
        )}
      </section>
      )}

      <OriginalFingerprint rule={original} close={() => setOriginal(null)} />
      {catalogOpen && (
        <Suspense fallback={null}>
          <UpstreamCatalog
            api={api}
            open={catalogOpen}
            close={() => setCatalogOpen(false)}
            imported={reloadAll}
            onQuickScan={ruleId => {
              setCatalogOpen(false)
              onQuickVulnScan?.(ruleId)
            }}
          />
        </Suspense>
      )}
      <RuleEditor
        api={api}
        rule={editing}
        kind={kind}
        close={() => setEditing(null)}
        saved={() => {
          reloadAll()
          message.success('规则已保存')
        }}
      />
      <Suspense fallback={null}>
        {Boolean(customNucleiEdit) && (
          <CustomNucleiModal
            api={api}
            open={Boolean(customNucleiEdit)}
            initialRule={customNucleiEdit === 'new' ? null : customNucleiEdit}
            close={() => setCustomNucleiEdit(null)}
            onSaved={() => {
              reloadAll()
              message.success('自定义 Nuclei 漏洞模板已保存')
            }}
          />
        )}
      </Suspense>
      <ImportRules
        api={api}
        open={importOpen}
        presetFormat={importPreset}
        close={() => setImportOpen(false)}
        imported={reloadAll}
      />
    </>
  )
}
