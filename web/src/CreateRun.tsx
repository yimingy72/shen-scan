import { useEffect, useMemo, useState } from 'react'
import { Button, Checkbox, Drawer, Form, Input, Select, Upload } from 'antd'
import { ImportOutlined } from '@ant-design/icons'
import { ApiClient, type Run, type WebScanOptions } from './api'
import { LoadError, number, useLoad } from './ui'
import type { LibraryPageData } from './Library'

export function parseTargets(text: string) {
  const ignored = new Set(['target', 'targets', 'ip', 'domain', 'url', '目标'])
  return [...new Set(text.split(/[\r\n,;\t]+/).map(item => item.trim().replace(/^['"]|['"]$/g, '')).filter(item => item && !ignored.has(item.toLowerCase())))]
}

type CreateRunValues = { name: string; targets: string; modes: string[]; poc_enabled: boolean; poc_rule_ids: string[]; web_scan_options: WebScanOptions }

export function CreateRun({ open, api, close, created, source }: { open: boolean; api: ApiClient; close: () => void; created: (run: Run) => void; source?: Run }) {
  const [form] = Form.useForm<CreateRunValues>()
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const text = Form.useWatch('targets', form) || ''
  const targets = useMemo(() => parseTargets(text), [text])
  const domainCount = targets.filter(item => !/^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/.test(item)).length
  const modes = Form.useWatch('modes', form) || []
  const pocEnabled = !!Form.useWatch('poc_enabled', form)
  const [pocSearch, setPocSearch] = useState('')
  const [pocQuery, setPocQuery] = useState('')
  useEffect(() => { const timer = window.setTimeout(() => setPocQuery(pocSearch.trim()), 250); return () => clearTimeout(timer) }, [pocSearch])
  const pocRules = useLoad<LibraryPageData>(api, open ? `/library?kind=poc&enabled=true&limit=200&q=${encodeURIComponent(pocQuery)}` : null)
  const submit = async (values: CreateRunValues) => {
    setSaving(true); setError('')
    try {
      const result = await api.request<Run>('/runs', { method: 'POST', body: JSON.stringify({ name: values.name.trim(), targets: parseTargets(values.targets), modes: values.modes, ...(values.modes.includes('http') ? { web_scan_options: values.web_scan_options } : {}), poc_enabled: !!values.poc_enabled, poc_rule_ids: values.poc_enabled ? values.poc_rule_ids || [] : [] }) })
      form.resetFields(); created(result)
    } catch (reason) { setError(reason instanceof Error ? reason.message : '创建任务失败') } finally { setSaving(false) }
  }
  const importFile = async (file: File) => {
    if (file.size > 4 * 1024 * 1024) { setError('文件不能超过 4 MB'); return false }
    try { form.setFieldValue('targets', await file.text()); setError('') } catch { setError('读取文件失败') }
    return false
  }
  return <Drawer title={source ? "复制为新任务" : "新建扫描任务"} open={open} onClose={() => { if (!saving) close() }} closable={!saving} size={520} destroyOnHidden><LoadError error={error} /><Form form={form} layout="vertical" onFinish={submit} initialValues={{ name: source ? `${source.name} · 复扫`.slice(0, 120) : '', targets: source?.targets.join('\n') || '', modes: source?.modes || ['port', 'http'], poc_enabled: false, poc_rule_ids: [], web_scan_options: source?.web_scan_options || { passive: true, active: true, js_dom: false, screenshot: false } }} onValuesChange={changed => { if (changed.modes && !changed.modes.includes('http')) form.setFieldsValue({ poc_enabled: false, poc_rule_ids: [] }) }} requiredMark={false}>{source && <div className="compact-note">复制自 {source.name} · 新任务使用当前规则，请核对扫描方式。</div>}<Form.Item name="name" label="任务名称" rules={[{ required: true, whitespace: true, message: '请输入任务名称' }]}><Input maxLength={120} placeholder="例如：生产环境巡检" /></Form.Item><div className="field-heading"><span>扫描目标</span><Upload accept=".txt,.csv" showUploadList={false} beforeUpload={importFile}><Button type="text" size="small" icon={<ImportOutlined />}>导入 TXT / CSV</Button></Upload></div><Form.Item name="targets" rules={[{ required: true, whitespace: true, message: '请输入扫描目标' }]}><Input.TextArea className="mono" rows={6} placeholder={'192.0.2.10\n192.0.2.0/24\nexample.com\nhttps://example.com:8443/'} /></Form.Item><div className="form-summary">{targets.length ? `${number(targets.length)} 条输入 · ${number(domainCount)} 个域名 / URL` : '支持 IP、CIDR、域名和 URL，每行一个'}</div><Form.Item name="modes" label="扫描模式" rules={[{ required: true, message: '请选择至少一种扫描模式' }]}><Checkbox.Group className="mode-options"><Checkbox value="port"><strong>端口扫描</strong><span>TCP 1–65535 · 包含服务指纹</span></Checkbox><Checkbox value="http"><strong>HTTP 指纹</strong><span>包含 CMS / 框架识别</span></Checkbox></Checkbox.Group></Form.Item>{modes.includes('http') && <div className="web-scan-options"><div className="field-heading"><span>HTTP 扫描方式</span><span className="muted">基础采集始终执行</span></div><div className="web-scan-grid">{([
    ['passive', '被动指纹', '匹配响应头、HTML 和图标'],
    ['active', '主动指纹', '按规则请求特定路径'],
    ['js_dom', 'JS / DOM', '浏览器运行时识别'],
    ['screenshot', '首页截图', '在结果列表预览页面'],
  ] as const).map(([key, label, hint]) => <Form.Item key={key} name={['web_scan_options', key]} valuePropName="checked" noStyle><Checkbox><strong>{label}</strong><span>{hint}</span></Checkbox></Form.Item>)}</div></div>}<div className="poc-choice"><Form.Item name="poc_enabled" valuePropName="checked" noStyle><Checkbox disabled={!modes.includes('http')}>PoC / Nuclei · 只读验证</Checkbox></Form.Item>{pocEnabled && <><LoadError error={pocRules.error} retry={() => void pocRules.reload()} /><Form.Item name="poc_rule_ids" noStyle><Select mode="multiple" aria-label="选择 PoC 规则" placeholder="按已识别指纹自动匹配" filterOption={false} onSearch={setPocSearch} loading={pocRules.loading} maxTagCount={3} optionFilterProp="label" options={pocRules.data?.items.map(r => ({ value: r.id, label: `${r.purpose === 'verification' ? '验证' : '发现'} · ${r.name}${r.applies_to?.length ? ` · ${r.applies_to.join(' / ')}` : ' · 手动指定'}${r.engine === 'nuclei' ? ' · Nuclei' : ''}` })) || []} /></Form.Item><div className="form-summary">按指纹匹配；漏洞验证与发现检查分别记录</div></>}</div>{domainCount > 0 && <div className={modes.includes('http') ? 'form-summary' : 'form-validation'}>{modes.includes('http') ? '域名仅执行 HTTP 指纹识别' : '输入包含域名 / URL，请选择 HTTP 指纹'}</div>}<div className="drawer-actions"><Button onClick={close} disabled={saving}>取消</Button><Button type="primary" htmlType="submit" loading={saving} disabled={(domainCount > 0 && !modes.includes('http')) || (pocEnabled && (!!pocRules.error || pocRules.loading))}>创建任务</Button></div></Form></Drawer>
}
