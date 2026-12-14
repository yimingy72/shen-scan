import { useState } from 'react'
import { Alert, Button, Form, Input } from 'antd'
import { ArrowRightOutlined, LockOutlined, SafetyOutlined, UserOutlined } from '@ant-design/icons'
import { type AuthUser, loginWithCredentials } from './api'
import { Brand } from './ui'

export function Login({
  initialError = '',
  onAuthenticated,
}: {
  initialError?: string
  onAuthenticated: (user: AuthUser) => void
}) {
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState(initialError)
  const [form] = Form.useForm()

  const handleFinish = async (values: { username?: string; password?: string }) => {
    setSubmitting(true)
    setError('')
    try {
      const user = await loginWithCredentials('/api', {
        username: (values.username || '').trim(),
        password: values.password || '',
      })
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

        <div className="login-card-footer">
          <SafetyOutlined />
          <span>安全 Cookie 会话 · 刷新与回退保持登录状态</span>
        </div>
      </section>
    </main>
  )
}
