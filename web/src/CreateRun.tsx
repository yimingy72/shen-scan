import { useEffect, useMemo, useState } from 'react'
import { Alert, Button, Checkbox, Form, Input, InputNumber, Modal, Select, Switch, Tag, Upload } from 'antd'
import { ImportOutlined } from '@ant-design/icons'
import { ApiClient, type Run, type ScanSpeed, type WebScanOptions } from './api'
import { LoadError, number, useLoad } from './ui'
import type { LibraryPageData } from './Library'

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

type CreateRunValues = ScanSpeed & { name: string; targets: string; modes: ('port' | 'http')[]; poc_enabled: boolean; poc_rule_ids: string[]; web_scan_options: WebScanOptions }

export function CreateRun({
  open,
  api,
  close,
  created,
  source,
  initialName,
  initialTargets,
  initialModes,
}: {
  open: boolean
  api: ApiClient
  close: () => void
  created: (run: Run) => void
  source?: Run
  initialName?: string
  initialTargets?: string[]
  initialModes?: ('port' | 'http')[]
}) {
  const [form] = Form.useForm<CreateRunValues>()
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const text = Form.useWatch('targets', form) || ''
  const targets = useMemo(() => parseTargets(text), [text])
  const domainCount = targets.filter(item => !/^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/.test(item)).length
  const modes = Form.useWatch('modes', form) || []
  const speed = Form.useWatch('scan_speed_profile', form)
  const pocEnabled = !!Form.useWatch('poc_enabled', form)
  const [pocSearch, setPocSearch] = useState('')
  const [pocQuery, setPocQuery] = useState('')
  useEffect(() => { const timer = window.setTimeout(() => setPocQuery(pocSearch.trim()), 250); return () => clearTimeout(timer) }, [pocSearch])
  useEffect(() => {
    if (!open || source) return
    if (initialName === undefined && initialTargets === undefined && initialModes === undefined) return
    form.setFieldsValue({
      ...(initialName !== undefined ? { name: initialName.slice(0, 120) } : {}),
      ...(initialTargets !== undefined ? { targets: initialTargets.join('\n') } : {}),
      ...(initialModes?.length ? { modes: initialModes } : {}),
    })
  }, [open, source, initialName, initialTargets, initialModes, form])
  const pocCountData = useLoad<LibraryPageData>(api, open ? '/library?kind=poc&enabled=true&limit=1' : null)
  const pocRules = useLoad<LibraryPageData>(api, open && pocEnabled ? `/library?kind=poc&enabled=true&limit=200&q=${encodeURIComponent(pocQuery)}` : null)
  const enabledPocCount = pocCountData.data?.poc_counts?.enabled ?? pocCountData.data?.total ?? 0
  const submit = async (values: CreateRunValues) => {
    setSaving(true); setError('')
    try {
      const webOpts = values.modes.includes('http') ? {
        ...values.web_scan_options,
        ...((values.web_scan_options?.passive || values.web_scan_options?.active) ? { fingerprint_mode: source?.web_scan_options?.fingerprint_mode || 'fast-v1' } : {}),
      } : undefined
      const result = await api.request<Run>('/runs', { method: 'POST', body: JSON.stringify({ name: values.name.trim(), targets: parseTargets(values.targets), modes: values.modes, scan_speed_profile: values.scan_speed_profile, ...(values.scan_speed_profile === 'custom' ? { port_rate_pps: values.port_rate_pps, port_wait_seconds: values.port_wait_seconds, http_rate_profile: values.http_rate_profile } : {}), ...(webOpts ? { web_scan_options: webOpts } : {}), poc_enabled: !!values.poc_enabled, poc_rule_ids: values.poc_enabled ? values.poc_rule_ids || [] : [] }) })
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
          name: source ? `${source.name} · 复扫`.slice(0, 120) : (initialName ?? '').slice(0, 120),
          targets: source?.targets.join('\n') ?? (initialTargets?.join('\n') || ''),
          modes: source?.modes ?? (initialModes?.length ? initialModes : ['port', 'http']),
          scan_speed_profile: source?.scan_speed?.scan_speed_profile || 'safe',
          port_rate_pps: source?.scan_speed?.port_rate_pps || 20000,
          port_wait_seconds: source?.scan_speed?.port_wait_seconds || 5,
          http_rate_profile: source?.scan_speed?.http_rate_profile || 'fast-nomiss',
          poc_enabled: false,
          poc_rule_ids: [],
          web_scan_options: source?.web_scan_options || { passive: true, active: true, js_dom: false, screenshot: false },
        }}
        onValuesChange={changed => {
          if (changed.modes && !changed.modes.includes('http')) form.setFieldsValue({ poc_enabled: false, poc_rule_ids: [] })
        }}
        requiredMark={false}
      >
        <div className="wb-modal-body-scroll">
          <LoadError error={error} />
          <Form.Item name="name" label="任务名称" rules={[{ required: true, whitespace: true, message: '请输入任务名称' }]}>
            <Input maxLength={120} placeholder="例如：生产环境巡检" />
          </Form.Item>
          <div className="field-heading">
            <span>扫描目标</span>
            <Upload accept=".txt,.csv" showUploadList={false} beforeUpload={importFile}>
              <Button type="text" size="small" icon={<ImportOutlined />}>导入 TXT / CSV</Button>
            </Upload>
          </div>
          <Form.Item name="targets" rules={[{ required: true, whitespace: true, message: '请输入扫描目标' }]}>
            <Input.TextArea className="mono" rows={4} placeholder={'192.0.2.10\n192.0.2.0/24\nexample.com\nhttps://example.com:8443/'} />
          </Form.Item>
          <div className="form-summary">{targets.length ? `${number(targets.length)} 条输入 · ${number(domainCount)} 个域名 / URL` : '支持 IP、CIDR、域名和 URL，每行一个'}</div>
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
                <Switch size="small" aria-label="漏洞验证 (PoC)" disabled={!modes.includes('http')} />
              </Form.Item>
            </div>
            <div className="muted">
              {pocCountData.loading && !pocCountData.data
                ? '正在统计已启用 PoC 模板…'
                : `当前已启用 ${number(enabledPocCount)} 条兼容 PoC；按产品指纹精准派发`}
            </div>
            {!pocCountData.loading && !pocCountData.error && enabledPocCount === 0 && (
              <Alert className="inline-alert" type="info" showIcon title="暂无已启用的可执行 PoC 模板" />
            )}
            {pocEnabled && (
              <>
                <LoadError error={pocRules.error} retry={() => void pocRules.reload()} />
                <Form.Item name="poc_rule_ids" noStyle>
                  <Select
                    mode="multiple"
                    aria-label="选择 PoC 规则"
                    placeholder={`留空则按指纹自动匹配（${number(enabledPocCount)} 条已启用）`}
                    filterOption={false}
                    onSearch={setPocSearch}
                    loading={pocRules.loading}
                    maxTagCount={3}
                    optionFilterProp="label"
                    options={pocRules.data?.items.map(r => ({
                      value: r.id,
                      label: `${r.purpose === 'verification' ? '验证' : r.purpose === 'check' ? '检查' : '发现'} · ${r.name}${r.applies_to?.length ? ` · ${r.applies_to.join(' / ')}` : ' · 手动指定'}${r.engine === 'nuclei' ? ' · Nuclei' : ''}`,
                    })) || []}
                  />
                </Form.Item>
              </>
            )}
          </div>
          {domainCount > 0 && !modes.includes('http') && (
            <div className="form-validation">输入包含域名 / URL，请选择 HTTP 指纹</div>
          )}
        </div>
        <div className="modal-actions">
          <Button onClick={close} disabled={saving}>取消</Button>
          <Button
            type="primary"
            htmlType="submit"
            loading={saving}
            disabled={(domainCount > 0 && !modes.includes('http')) || (pocEnabled && (!!pocRules.error || pocRules.loading))}
          >
            创建任务
          </Button>
        </div>
      </Form>
    </Modal>
  )
}
