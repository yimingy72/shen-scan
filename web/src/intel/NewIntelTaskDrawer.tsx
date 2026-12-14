import { useEffect, useMemo, useState } from 'react'
import {
  Alert,
  App as AntApp,
  Button,
  Checkbox,
  Drawer,
  Form,
  Input,
  InputNumber,
  Radio,
  Segmented,
  Select,
  Slider,
  Switch,
} from 'antd'
import { ArrowRightOutlined, GlobalOutlined, ReloadOutlined, SafetyCertificateOutlined } from '@ant-design/icons'
import { IcwApiClient, icwErrorText } from './icwApi'
import { formatPercent, parseDomains } from './icwFormatters'
import type {
  CollectionCreateValues,
  IcpDomainRun,
  IntelKind,
  IntelTaskSeed,
  OverviewResponse,
  SettingsOverviewResponse,
  SourceCatalog,
  SubdomainOptions,
} from './icwTypes'

function TaskForm({
  icw,
  seed,
  onClose,
  onCreated,
  onOpenInfra,
}: {
  icw: IcwApiClient
  seed: IntelTaskSeed
  onClose: () => void
  onCreated: (kind: IntelKind, id: string) => void
  onOpenInfra: (tab: 'proxies' | 'sources') => void
}) {
  const { message } = AntApp.useApp()
  const [form] = Form.useForm<CollectionCreateValues>()
  const [kind, setKind] = useState<IntelKind>(seed.kind)
  const [inputMode, setInputMode] = useState<'manual' | 'history'>(
    seed.sourceRunIds?.length ? 'history' : 'manual',
  )
  const [domainsText, setDomainsText] = useState(
    seed.domains?.join('\n') ?? (seed.kind === 'subdomain' ? seed.target ?? '' : ''),
  )
  const [sourceRuns, setSourceRuns] = useState<string[]>(seed.sourceRunIds ?? [])
  const [selection, setSelection] = useState<'all_enabled' | 'free_only' | 'custom'>('all_enabled')
  const [sourceIds, setSourceIds] = useState<string[]>([])
  const [dictionary, setDictionary] = useState<'off' | 'small' | 'medium' | 'large'>('small')
  const [passive, setPassive] = useState(true)
  const [deep, setDeep] = useState(true)
  const [httpProbe, setHttpProbe] = useState(true)
  const [checks, setChecks] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [submitError, setSubmitError] = useState('')

  const [readiness, setReadiness] = useState<{
    loading: boolean
    ready: number
    total: number
    routable: number
    notice: string
    error: string
  }>({ loading: true, ready: 0, total: 0, routable: 0, notice: '', error: '' })
  const [readinessNonce, setReadinessNonce] = useState(0)

  const [catalog, setCatalog] = useState<{ data?: SourceCatalog; error: string }>({ error: '' })
  const [icpRuns, setIcpRuns] = useState<{ loading: boolean; items: IcpDomainRun[]; error: string }>({
    loading: true,
    items: [],
    error: '',
  })

  const depth = Form.useWatch('depth', form) ?? 1
  const holding = Form.useWatch('holding_percent', form) ?? 0
  const parsed = useMemo(() => parseDomains(domainsText), [domainsText])

  useEffect(() => {
    form.setFieldsValue({
      keyword: seed.kind === 'collection' ? seed.target ?? '' : '',
      providers: ['tianyancha'],
      depth: 1,
      holding_percent: 0,
    })
  }, [form, seed])

  useEffect(() => {
    const controller = new AbortController()
    setReadiness((prev) => ({ ...prev, loading: true, error: '' }))
    void Promise.all([
      icw.getOverview(controller.signal),
      icw.getSettingsOverview(controller.signal).catch(() => undefined as SettingsOverviewResponse | undefined),
    ])
      .then(([overview, settings]: [OverviewResponse, SettingsOverviewResponse | undefined]) => {
        if (controller.signal.aborted) return
        setReadiness({
          loading: false,
          ready: overview.proxies.ready,
          total: overview.proxies.total,
          routable: overview.proxies.routable,
          notice: settings?.proxy_pool_notice ?? '',
          error: '',
        })
      })
      .catch((err) => {
        if (controller.signal.aborted) return
        setReadiness((prev) => ({ ...prev, loading: false, error: icwErrorText(err) }))
      })
    return () => controller.abort()
  }, [icw, readinessNonce])

  useEffect(() => {
    const controller = new AbortController()
    void icw
      .getSourceCatalog(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) setCatalog({ data, error: '' })
      })
      .catch((err) => {
        if (!controller.signal.aborted) setCatalog({ error: icwErrorText(err) })
      })

    void icw
      .listIcpDomainRuns(200, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) setIcpRuns({ loading: false, items: res.items, error: '' })
      })
      .catch((err) => {
        if (!controller.signal.aborted) setIcpRuns({ loading: false, items: [], error: icwErrorText(err) })
      })

    return () => controller.abort()
  }, [icw])

  const ready = readiness.ready > 0
  const discoveryEnabled = passive || dictionary !== 'off'
  const validSubdomain =
    inputMode === 'manual'
      ? parsed.domains.length > 0 && parsed.domains.length <= 200 && parsed.invalid.length === 0
      : sourceRuns.length > 0
  const canSubmit =
    ready &&
    (kind === 'collection' ||
      (validSubdomain && discoveryEnabled && (selection !== 'custom' || sourceIds.length > 0)))

  const submit = async () => {
    if (!canSubmit) return
    setSubmitError('')
    setSubmitting(true)
    try {
      if (kind === 'collection') {
        const values = await form.validateFields()
        const run = await icw.createCollectionRun({
          ...values,
          keyword: values.keyword.trim(),
          providers: ['tianyancha'],
        })
        message.success('企业股权与 ICP 情报任务已创建')
        onCreated('collection', run.id)
      } else {
        const options: SubdomainOptions = {
          passive,
          brute_force: dictionary !== 'off',
          deep_scan: dictionary !== 'off' && deep,
          http_probe: httpProbe,
          source_selection: {
            mode: selection,
            ...(selection === 'custom' ? { source_ids: sourceIds } : {}),
          },
          ...(dictionary !== 'off' ? { dictionary } : {}),
          checks: checks ? 'web_metadata' : 'dns_only',
        }
        const run = await icw.createSubdomainRun({
          domains: inputMode === 'manual' ? parsed.domains : [],
          source_run_ids: inputMode === 'history' ? sourceRuns : [],
          options,
        })
        message.success('子域名收集任务已创建')
        onCreated('subdomain', run.id)
      }
    } catch (err) {
      if (!(err && typeof err === 'object' && 'errorFields' in err)) {
        setSubmitError(icwErrorText(err))
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="intel-drawer-form">
      <Segmented
        block
        options={[
          {
            label: (
              <span>
                <SafetyCertificateOutlined /> 企业股权 → ICP
              </span>
            ),
            value: 'collection',
          },
          {
            label: (
              <span>
                <GlobalOutlined /> 子域名收集
              </span>
            ),
            value: 'subdomain',
          },
        ]}
        value={kind}
        onChange={(value) => {
          setKind(value as IntelKind)
          setSubmitError('')
        }}
      />

      {kind === 'collection' ? (
        <Form
          form={form}
          layout="vertical"
          requiredMark={false}
          onFinish={() => void submit()}
          className="intel-task-form"
        >
          <Form.Item
            name="keyword"
            label="企业全称"
            rules={[
              { required: true, whitespace: true, message: '请输入企业全称' },
              { min: 2, max: 200, message: '企业名称应为 2–200 个字符' },
            ]}
          >
            <Input
              autoFocus
              placeholder="例如：示例科技有限公司"
              onPressEnter={() => void submit()}
            />
          </Form.Item>

          <div className="intel-inline-meta">
            <span className="muted">企业数据源</span>
            <span className="status-dot blue">天眼查</span>
          </div>

          <Form.Item label={`股权穿透深度（当前 ${depth} 层）`} name="depth">
            <Slider
              min={1}
              max={5}
              marks={{ 1: '1层', 2: '2层', 3: '3层', 4: '4层', 5: '5层' }}
            />
          </Form.Item>

          <Form.Item
            label={`最低直接持股比例阈值（当前 ≥${formatPercent(holding)}）`}
            name="holding_percent"
            rules={[{ required: true, message: '请输入持股比例' }]}
          >
            <InputNumber min={0} max={100} precision={2} suffix="%" style={{ width: '100%' }} />
          </Form.Item>

          <div className="intel-preset-row">
            <span className="muted">快捷档位</span>
            {(
              [
                ['全部 0%', 0],
                ['重要投资 ≥20%', 20],
                ['控股 ≥51%', 51],
                ['全资 100%', 100],
              ] as const
            ).map(([label, value]) => (
              <Button
                key={value}
                size="small"
                type={Number(holding) === value ? 'primary' : 'default'}
                onClick={() => form.setFieldsValue({ holding_percent: value })}
              >
                {label}
              </Button>
            ))}
          </div>

          {Number(depth) >= 4 && Number(holding) === 0 && (
            <p className="muted">深穿透且持股阈值 0% 可能产生大量主体，建议适当提高持股比例。</p>
          )}
        </Form>
      ) : (
        <div className="intel-task-form">
          <div className="field-heading">
            <span>目标根域名</span>
            <Radio.Group
              size="small"
              value={inputMode}
              onChange={(e) => setInputMode(e.target.value as 'manual' | 'history')}
              options={[
                { label: '手动输入', value: 'manual' },
                { label: '从历史 ICP 记录选取', value: 'history' },
              ]}
            />
          </div>

          {inputMode === 'manual' ? (
            <div>
              <Input.TextArea
                autoFocus
                rows={5}
                value={domainsText}
                onChange={(e) => setDomainsText(e.target.value)}
                placeholder={'每行一个已授权根域名\nexample.com\nexample.org'}
                className="mono"
                status={parsed.invalid.length || parsed.domains.length > 200 ? 'error' : undefined}
                aria-label="批量根域名"
              />
              <div className="intel-input-summary">
                <span>
                  去重后 <b>{parsed.domains.length}</b> 个有效域名
                  {parsed.duplicates > 0 ? `（已去重 ${parsed.duplicates} 个）` : ''}
                </span>
                <span className="muted">上限 200 个</span>
              </div>
              {parsed.invalid.length > 0 && (
                <div className="form-validation">
                  {parsed.invalid.slice(0, 5).map((item) => (
                    <div key={`${item.line}-${item.value}`}>
                      第 {item.line} 行 “{item.value}” 不是有效根域名
                    </div>
                  ))}
                  {parsed.invalid.length > 5 && (
                    <div>另有 {parsed.invalid.length - 5} 行格式无效</div>
                  )}
                </div>
              )}
              {parsed.domains.length > 200 && (
                <div className="form-validation">超出 200 个域名上限，请分批创建。</div>
              )}
            </div>
          ) : (
            <div>
              <Select
                mode="multiple"
                showSearch
                optionFilterProp="label"
                maxCount={50}
                style={{ width: '100%' }}
                placeholder="搜索企业，选择含备案域名的采集任务"
                value={sourceRuns}
                onChange={setSourceRuns}
                loading={icpRuns.loading}
                options={icpRuns.items.map((run) => ({
                  value: run.id,
                  label: `${run.keyword} · ${run.domains.length} 个域名`,
                }))}
              />
              <p className="muted intel-help-note">可选最近 200 条 ICP 任务，最多同时选择 50 条。</p>
              {icpRuns.error && <Alert type="warning" showIcon title={icpRuns.error} />}
            </div>
          )}

          <div className="intel-section-divider" />

          <div className="field-heading">
            <span>数据源范围</span>
            <button
              type="button"
              className="text-link"
              onClick={() => {
                onClose()
                onOpenInfra('sources')
              }}
            >
              配置源与密钥 ↗
            </button>
          </div>
          <Select
            style={{ width: '100%' }}
            value={selection}
            onChange={(value) => setSelection(value)}
            options={[
              { label: '全部已启用源', value: 'all_enabled' },
              { label: '仅免密源', value: 'free_only' },
              { label: '自定义勾选', value: 'custom' },
            ]}
          />

          {selection === 'custom' && (
            <Checkbox.Group
              className="intel-source-checks"
              value={sourceIds}
              onChange={(values) => setSourceIds(values as string[])}
              options={(catalog.data?.items ?? [])
                .filter((item) => item.availability === 'supported' && item.enabled)
                .map((item) => ({
                  label: item.name,
                  value: item.id,
                  disabled: item.auth_mode === 'required' && !item.configured,
                }))}
            />
          )}
          {catalog.error && <p className="muted">源目录暂未加载，可使用默认范围。</p>}

          <div className="intel-switch-row">
            <div>
              <strong>被动数据源</strong>
              <span className="cell-secondary">FOFA、Hunter 与公开被动源；与字典爆破至少启用一项</span>
            </div>
            <Switch checked={passive} aria-label="启用被动数据源" onChange={setPassive} />
          </div>

          <div className="field-heading intel-sub-heading">
            <span>DNS 字典爆破档位</span>
          </div>
          <Segmented
            block
            value={dictionary}
            onChange={(value) => setDictionary(value as typeof dictionary)}
            options={[
              { label: '关闭', value: 'off' },
              { label: '小型', value: 'small' },
              { label: '中型', value: 'medium' },
              { label: '大型', value: 'large' },
            ]}
          />
          {!discoveryEnabled && (
            <div className="form-validation">被动数据源和 DNS 字典至少启用一项。</div>
          )}

          <div className="intel-switch-row">
            <div>
              <strong>变体衍生</strong>
              <span className="cell-secondary">基于已发现名称生成候选并执行 DNS 验证</span>
            </div>
            <Switch
              checked={deep && dictionary !== 'off'}
              disabled={dictionary === 'off'}
              onChange={setDeep}
            />
          </div>

          <div className="intel-switch-row">
            <div>
              <strong>HTTP 存活探测</strong>
              <span className="cell-secondary">探测 80 / 443 存活响应与页面标题</span>
            </div>
            <Switch
              checked={httpProbe}
              onChange={(value) => {
                setHttpProbe(value)
                if (!value) setChecks(false)
              }}
            />
          </div>

          <div className="intel-switch-row">
            <div>
              <strong>探测模式 · 站点元数据轻探</strong>
              <span className="cell-secondary">
                {checks ? 'web_metadata：提取标题与页面引用' : 'dns_only：仅记录基础响应状态'}
              </span>
            </div>
            <Switch
              checked={checks}
              onChange={(value) => {
                setChecks(value)
                if (value) setHttpProbe(true)
              }}
            />
          </div>
        </div>
      )}

      <div className="intel-readiness-box">
        <div className="intel-readiness-row">
          <span className={`status-dot ${ready ? 'green' : 'amber'}`}>
            {readiness.loading
              ? '正在核验代理池…'
              : `${readiness.ready} / ${readiness.total} 个代理就绪`}
          </span>
          <Button
            type="text"
            size="small"
            icon={<ReloadOutlined />}
            aria-label="刷新代理状态"
            onClick={() => setReadinessNonce((n) => n + 1)}
          />
        </div>
        {!ready && !readiness.loading && (
          <div className="intel-readiness-hint">
            <span className="muted">
              {readiness.notice ||
                (readiness.routable > 0
                  ? '可用代理正在冷却或探测中，请稍候或检查代理池。'
                  : '当前暂无可用出口代理，需先在代理池添加并测活。')}
            </span>
            <button
              type="button"
              className="text-link"
              onClick={() => {
                onClose()
                onOpenInfra('proxies')
              }}
            >
              前往代理池 ↗
            </button>
          </div>
        )}
        {readiness.error && <div className="form-validation">{readiness.error}</div>}
      </div>

      {submitError && <Alert className="inline-alert" type="error" showIcon title={submitError} />}

      <div className="drawer-actions">
        <Button onClick={onClose}>取消</Button>
        <Button
          type="primary"
          loading={submitting}
          disabled={!canSubmit}
          icon={<ArrowRightOutlined />}
          onClick={() => void submit()}
        >
          创建并查看详情
        </Button>
      </div>
    </div>
  )
}

export function NewIntelTaskDrawer({
  icw,
  seed,
  onClose,
  onCreated,
  onOpenInfra,
}: {
  icw: IcwApiClient
  seed?: IntelTaskSeed
  onClose: () => void
  onCreated: (kind: IntelKind, id: string) => void
  onOpenInfra: (tab: 'proxies' | 'sources') => void
}) {
  return (
    <Drawer
      title="新建情报任务"
      open={!!seed}
      onClose={onClose}
      size={540}
      destroyOnHidden
    >
      {seed && (
        <TaskForm
          icw={icw}
          seed={seed}
          onClose={onClose}
          onCreated={onCreated}
          onOpenInfra={onOpenInfra}
        />
      )}
    </Drawer>
  )
}
