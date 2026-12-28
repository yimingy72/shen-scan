import { useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Modal, Select, Space, Switch, Tag } from 'antd'
import { CheckCircleOutlined, SafetyCertificateOutlined } from '@ant-design/icons'
import { ApiClient, type LibraryRule, type NucleiValidateResponse } from './api'

const YAML_SKELETONS: Record<'http' | 'tcp' | 'ssl' | 'dns', string> = {
  http: `id: custom-http-check
info:
  name: Custom HTTP Read-Only Check
  author: security
  severity: medium
  tags: custom,http
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status:
          - 200
      - type: word
        words:
          - "example-signature"
`,
  tcp: `id: custom-tcp-banner-check
info:
  name: Custom TCP Banner Read-Only Check
  author: security
  severity: medium
  tags: custom,tcp
tcp:
  - host:
      - "{{Hostname}}"
    matchers:
      - type: word
        words:
          - "SSH-2.0-"
`,
  ssl: `id: custom-ssl-tls-check
info:
  name: Custom SSL/TLS Read-Only Check
  author: security
  severity: medium
  tags: custom,ssl,tls
ssl:
  - address: "{{Hostname}}"
    min_version: tls10
    tls_version_enum: true
    matchers:
      - type: word
        part: tls_version
        words:
          - "tls10"
`,
  dns: `id: custom-dns-dmarc-check
info:
  name: Custom DNS DMARC Check
  author: security
  severity: info
  tags: custom,dns,dmarc
dns:
  - name: "_dmarc.{{FQDN}}"
    type: TXT
    class: inet
    recursion: true
    retries: 2
    matchers:
      - type: word
        words:
          - "v=DMARC1"
        negative: true
`,
}

const PROFILE_LABELS: Record<string, { label: string; color: string }> = {
  'http-basic-v1': { label: 'HTTP 安全通道 (http-basic-v1)', color: 'cyan' },
  'tcp-basic-v1': { label: 'TCP 安全通道 (tcp-basic-v1)', color: 'purple' },
  'ssl-basic-v1': { label: 'SSL 安全通道 (ssl-basic-v1)', color: 'geekblue' },
  'dns-basic-v1': { label: 'DNS 安全通道 (dns-basic-v1)', color: 'gold' },
}

export function CustomNucleiModal({
  api,
  open,
  initialRule,
  close,
  onSaved,
}: {
  api: ApiClient
  open: boolean
  initialRule?: LibraryRule | null
  close: () => void
  onSaved: () => void
}) {
  const [form] = Form.useForm()
  const [templateText, setTemplateText] = useState('')
  const [appliesTo, setAppliesTo] = useState<string[]>([])
  const [validating, setValidating] = useState(false)
  const [saving, setSaving] = useState(false)
  const [validation, setValidation] = useState<NucleiValidateResponse | null>(null)
  const [submitError, setSubmitError] = useState('')

  const isEdit = Boolean(initialRule)

  useEffect(() => {
    if (!open) return
    setSubmitError('')
    if (initialRule) {
      const tpl = initialRule.template || ''
      setTemplateText(tpl)
      setAppliesTo(initialRule.applies_to || [])
      setValidation(null)
      form.setFieldsValue({
        id: initialRule.id,
        name: initialRule.name || '',
        severity: initialRule.severity || 'medium',
        enabled: initialRule.enabled,
      })
    } else {
      setTemplateText(YAML_SKELETONS.http)
      setAppliesTo([])
      setValidation(null)
      form.setFieldsValue({
        id: '',
        name: '',
        severity: 'medium',
        enabled: false,
      })
    }
  }, [open, initialRule, form])

  const runValidate = async (tpl = templateText, products = appliesTo): Promise<NucleiValidateResponse | null> => {
    setValidating(true)
    setSubmitError('')
    try {
      const res = await api.request<NucleiValidateResponse>('/library/nuclei/validate', {
        method: 'POST',
        body: JSON.stringify({ template: tpl, applies_to: products }),
      })
      setValidation(res)
      if (res.valid) {
        if (!form.getFieldValue('name') && res.name) {
          form.setFieldValue('name', res.name)
        }
        if (res.severity) {
          form.setFieldValue('severity', res.severity)
        }
        if (products.length === 0 && res.suggested_applies_to?.length) {
          setAppliesTo(res.suggested_applies_to)
        }
        if (!isEdit && !form.getFieldValue('id') && res.template_id) {
          form.setFieldValue('id', `poc-${res.template_id}`)
        }
      }
      return res
    } catch (e) {
      const msg = e instanceof Error ? e.message : '安全校验请求失败'
      setValidation({ valid: false, errors: [msg], compatibility_reason: msg })
      return null
    } finally {
      setValidating(false)
    }
  }

  const applySkeleton = (proto: 'http' | 'tcp' | 'ssl' | 'dns') => {
    const next = YAML_SKELETONS[proto]
    setTemplateText(next)
    setValidation(null)
    setSubmitError('')
    if (proto === 'ssl' && appliesTo.length === 0) setAppliesTo(['ssl/tls'])
    else if (proto === 'dns' && appliesTo.length === 0) setAppliesTo(['dns'])
  }

  const handleSave = async () => {
    setSubmitError('')
    try {
      const values = await form.validateFields()
      let check = validation
      if (!check) {
        check = await runValidate(templateText, appliesTo)
      }
      if (!check?.valid) {
        setSubmitError(check?.errors?.join('；') || check?.compatibility_reason || '模板未通过安全校验')
        return
      }
      const effectiveAppliesTo = appliesTo.length > 0 ? appliesTo : (check.suggested_applies_to || [])
      if (effectiveAppliesTo.length === 0) {
        setSubmitError('请至少绑定一个关联产品或技术标签（如 nginx、ssl/tls、dns）')
        return
      }
      setSaving(true)
      const id = String(values.id || '').trim() || `poc-${check.template_id || Date.now()}`
      const body: Record<string, unknown> = {
        id,
        kind: 'poc',
        engine: 'nuclei',
        name: String(values.name || check.name || id).trim(),
        ...(initialRule?.description !== undefined ? { description: initialRule.description } : {}),
        severity: String(values.severity || check.severity || 'medium'),
        enabled: !!values.enabled,
        builtin: initialRule ? !!initialRule.builtin : false,
        revision: initialRule ? initialRule.revision : 1,
        applies_to: effectiveAppliesTo,
        tags: check.tags || initialRule?.tags || [],
        ...(initialRule?.source !== undefined ? { source: initialRule.source } : {}),
        ...(initialRule?.purpose !== undefined ? { purpose: initialRule.purpose } : {}),
        ...(initialRule?.verification !== undefined ? { verification: initialRule.verification } : {}),
        ...(initialRule && 'upstream' in initialRule && (initialRule as { upstream?: unknown }).upstream !== undefined
          ? { upstream: (initialRule as { upstream?: unknown }).upstream }
          : {}),
        template: templateText,
        ...(initialRule ? { expected_revision: initialRule.revision } : {}),
      }
      await api.request(initialRule ? `/library/${encodeURIComponent(initialRule.id)}` : '/library', {
        method: initialRule ? 'PUT' : 'POST',
        body: JSON.stringify(body),
      })
      onSaved()
      close()
    } catch (e) {
      if (e && typeof e === 'object' && 'errorFields' in e) return
      setSubmitError(e instanceof Error ? e.message : '保存自定义模板失败')
    } finally {
      setSaving(false)
    }
  }

  const profMeta = validation?.execution_profile ? PROFILE_LABELS[validation.execution_profile] : undefined

  return (
    <Modal
      title={isEdit ? `编辑漏洞模板 · ${initialRule?.name || initialRule?.id}` : '新建自定义 Nuclei 漏洞模板'}
      open={open}
      centered
      width={860}
      onCancel={close}
      destroyOnHidden
      footer={
        <Space>
          <Button onClick={close}>取消</Button>
          <Button icon={<SafetyCertificateOutlined />} loading={validating} onClick={() => void runValidate()}>
            安全校验
          </Button>
          <Button type="primary" loading={saving} disabled={!templateText.trim()} onClick={() => void handleSave()}>
            {isEdit ? '校验并保存修改' : '校验并创建模板'}
          </Button>
        </Space>
      }
    >
      <div className="wb-modal-body-scroll">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8, marginBottom: 10 }}>
          <Space size={6} wrap>
            <span className="muted">插入安全只读骨架：</span>
            <Button size="small" onClick={() => applySkeleton('http')}>HTTP 模板</Button>
            <Button size="small" onClick={() => applySkeleton('tcp')}>TCP 模板</Button>
            <Button size="small" onClick={() => applySkeleton('ssl')}>SSL 模板</Button>
            <Button size="small" onClick={() => applySkeleton('dns')}>DNS 模板</Button>
          </Space>
          <span className="muted" style={{ fontSize: 12 }}>仅放行 http-basic-v1 / tcp-basic-v1 / ssl-basic-v1 / dns-basic-v1</span>
        </div>

        <Input.TextArea
          aria-label="自定义 Nuclei YAML 模板"
          className="mono rule-code"
          rows={14}
          spellCheck={false}
          value={templateText}
          onChange={e => {
            setTemplateText(e.target.value)
            setValidation(null)
            setSubmitError('')
          }}
        />

        {validation && (
          <Alert
            className="inline-alert"
            showIcon
            type={validation.valid ? 'success' : 'error'}
            icon={validation.valid ? <CheckCircleOutlined /> : undefined}
            title={
              validation.valid ? (
                <Space wrap size={6}>
                  <span>安全校验通过</span>
                  {profMeta && <Tag color={profMeta.color}>{profMeta.label}</Tag>}
                  {validation.template_id && <Tag className="mono">{validation.template_id}</Tag>}
                  {validation.severity && <Tag>{validation.severity.toUpperCase()}</Tag>}
                </Space>
              ) : (
                `安全校验拦截：${validation.compatibility_reason || 'YAML 不符合安全只读子集要求'}`
              )
            }
            description={
              validation.valid ? (
                <span>
                  模板名称：{validation.name || '—'}
                  {validation.suggested_applies_to?.length ? ` · 建议绑定产品：${validation.suggested_applies_to.join(', ')}` : ''}
                </span>
              ) : (
                validation.errors?.length ? (
                  <ul style={{ margin: '4px 0 0 18px', padding: 0 }}>
                    {validation.errors.map((err, i) => <li key={i}>{err}</li>)}
                  </ul>
                ) : null
              )
            }
          />
        )}

        {submitError && <Alert className="inline-alert" type="error" showIcon title={submitError} />}

        <Form form={form} layout="vertical" style={{ marginTop: 12 }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 12 }}>
            <Form.Item name="id" label="规则 ID（留空自动生成）" style={{ marginBottom: 8 }}>
              <Input disabled={isEdit} placeholder="如 poc-custom-ssl-weak" />
            </Form.Item>
            <Form.Item name="name" label="规则名称" rules={[{ required: true, message: '请输入规则名称' }]} style={{ marginBottom: 8 }}>
              <Input placeholder="自动从 YAML info.name 提取" />
            </Form.Item>
            <Form.Item name="severity" label="严重级别" style={{ marginBottom: 8 }}>
              <Select
                options={[
                  { value: 'critical', label: '严重 (critical)' },
                  { value: 'high', label: '高危 (high)' },
                  { value: 'medium', label: '中危 (medium)' },
                  { value: 'low', label: '低危 (low)' },
                  { value: 'info', label: '信息 (info)' },
                ]}
              />
            </Form.Item>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
            <div style={{ flex: 1, minWidth: 280 }}>
              <div style={{ marginBottom: 4, fontSize: 13 }}>关联产品 / 作用域（applies_to）</div>
              <Select
                mode="tags"
                tokenSeparators={[',']}
                aria-label="自定义模板关联产品"
                placeholder="例如 nginx、openssl、ssl/tls、dns（SSL/DNS 可自动推荐）"
                value={appliesTo}
                onChange={vals => {
                  setAppliesTo(vals.map(v => v.trim()).filter(Boolean))
                  setValidation(null)
                }}
                style={{ width: '100%' }}
              />
            </div>
            <Form.Item name="enabled" label="保存后立即启用" valuePropName="checked" style={{ marginBottom: 0 }}>
              <Switch />
            </Form.Item>
          </div>
        </Form>
      </div>
    </Modal>
  )
}
