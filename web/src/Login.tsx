import { useState } from 'react'
import { Alert, Button, Form, Input } from 'antd'
import { ArrowRightOutlined, KeyOutlined, LockOutlined, SafetyOutlined, UserOutlined } from '@ant-design/icons'
import { type AuthUser, loginWithCredentials } from './api'
import { Brand } from './ui'

export function Login({
  initialError = '',
  onAuthenticated,
}: {
  initialError?: string
  onAuthenticated: (user: AuthUser) => void
}) {
  const [mode, setMode] = useState<'password' | 'token'>('password')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState(initialError)
  const [form] = Form.useForm()

  const switchMode = (next: 'password' | 'token') => {
    setMode(next)
    setError('')
    form.resetFields()
  }

  const handleFinish = async (values: { username?: string; password?: string; token?: string }) => {
    setSubmitting(true)
    setError('')
    try {
      const payload = mode === 'token'
        ? { token: (values.token || '').trim() }
        : { username: (values.username || '').trim(), password: values.password || '' }
      const user = await loginWithCredentials('/api', payload)
      onAuthenticated(user)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '登录失败，请重试')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <main className="login-backdrop">
      <section className="login-card" aria-label="登录工作台">
        <div className="login-card-header">
          <div className="login-brand-row">
            <Brand />
            <span className="login-env-badge">控制台</span>
          </div>
          <h1>登录工作台</h1>
          <p className="login-tagline">TCP 全端口 / 服务指纹 / HTTP 指纹 / PoC 核验</p>
        </div>

        {error && <Alert className="login-error" type="error" showIcon title={error} />}

        <Form
          form={form}
          layout="vertical"
          requiredMark={false}
          disabled={submitting}
          onFinish={handleFinish}
          onValuesChange={() => { if (error) setError('') }}
        >
          {mode === 'password' ? (
            <>
              <Form.Item
                label="用户名"
                name="username"
                rules={[{ required: true, whitespace: true, message: '请输入用户名' }]}
              >
                <Input
                  prefix={<UserOutlined />}
                  placeholder="admin"
                  autoComplete="username"
                  size="large"
                />
              </Form.Item>
              <Form.Item
                label="密码"
                name="password"
                rules={[{ required: true, message: '请输入密码' }]}
              >
                <Input.Password
                  prefix={<LockOutlined />}
                  placeholder="输入管理员密码"
                  autoComplete="current-password"
                  size="large"
                />
              </Form.Item>
            </>
          ) : (
            <Form.Item
              label="API 访问令牌"
              name="token"
              rules={[{ required: true, whitespace: true, message: '请输入管理员令牌' }]}
            >
              <Input.Password
                prefix={<KeyOutlined />}
                placeholder="输入 SCAN_ADMIN_TOKEN"
                autoComplete="off"
                size="large"
              />
            </Form.Item>
          )}

          <Button
            className="login-submit"
            type="primary"
            block
            size="large"
            htmlType="submit"
            loading={submitting}
          >
            {submitting ? '正在登录…' : '登录工作台'} {!submitting && <ArrowRightOutlined />}
          </Button>
        </Form>

        <div className="login-alt-actions">
          {mode === 'password' ? (
            <button
              type="button"
              className="text-link login-mode-link"
              onClick={() => switchMode('token')}
              disabled={submitting}
            >
              使用 API 访问令牌登录
            </button>
          ) : (
            <button
              type="button"
              className="text-link login-mode-link"
              onClick={() => switchMode('password')}
              disabled={submitting}
            >
              返回账号密码登录
            </button>
          )}
        </div>

        <div className="login-card-footer">
          <SafetyOutlined />
          <span>安全 Cookie 会话 · 刷新与回退保持登录状态</span>
        </div>
      </section>
    </main>
  )
}
