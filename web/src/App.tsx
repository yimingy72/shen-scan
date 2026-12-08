import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react'
import { App as AntApp, Button, Form, Input } from 'antd'
import { ArrowRightOutlined, SafetyOutlined } from '@ant-design/icons'
import { ApiClient } from './api'
import { Brand, LoadError, clearLoadCache, PageSkeleton } from './ui'

const Workspace = lazy(() => import('./Workspace').then(m => ({ default: m.Workspace })))
const AUTH_KEY = 'scan-platform-connection'
const LAST_RUN_KEY = 'scan-platform-last-run'
export type Connection = { base: string; token: string }
function readConnection(): Connection | null {
  try { const c = JSON.parse(sessionStorage.getItem(AUTH_KEY) || 'null'); return c && typeof c.base === 'string' && typeof c.token === 'string' ? c : null } catch { return null }
}
function Login({ connect, checking, error, base, retry }: { connect: (connection: Connection) => void; checking: boolean; error: string; base?: string; retry?: () => void }) {
  const submit = (values: Connection) => {
    const connection = { base: (values.base?.trim() || '/api').replace(/\/$/, ''), token: values.token.trim() }
    connect(connection)
  }
  return <main className="login-shell"><section className="login-identity"><Brand /><div><h1>发现端口。<br />看清服务。</h1><p>TCP 全端口 / 服务指纹 / HTTP 指纹</p><div className="login-grid" aria-hidden="true">{Array.from({ length: 30 }, (_, i) => <span key={i} />)}</div></div><span className="login-caption">ASSET DISCOVERY</span></section><section className="login-main"><div className="login-form"><div className="mobile-brand"><Brand /></div><h2>登录工作台</h2><p className="muted">{checking ? '正在验证访问令牌…' : '扫描平台'}</p><LoadError error={error} retry={retry} /><Form layout="vertical" initialValues={{ base: base || '/api' }} onFinish={submit} disabled={checking} requiredMark={false}><Form.Item label="访问令牌" name="token" rules={[{ required: true, whitespace: true, message: '请输入管理员令牌' }]}><Input.Password autoComplete="current-password" placeholder="输入管理员令牌" size="large" /></Form.Item><Button type="primary" block size="large" htmlType="submit" loading={checking}>登录 <ArrowRightOutlined /></Button><details className="connection-settings"><summary>连接设置</summary><Form.Item label="API 地址" name="base"><Input placeholder="/api" /></Form.Item></details></Form><span className="login-session"><SafetyOutlined /> 当前浏览器会话</span></div></section></main>
}

export default function App() {
  const [connection, setConnection] = useState<Connection | null>(readConnection)
  const [api, setApi] = useState<ApiClient | null>(null)
  const current = useRef<ApiClient | null>(null)
  const [checking, setChecking] = useState(!!connection)
  const [error, setError] = useState('')
  const [retry, setRetry] = useState(0)
  const disconnect = useCallback((reason = '') => {
    current.current?.dispose()
    current.current = null
    clearLoadCache()
    try { sessionStorage.removeItem(AUTH_KEY); sessionStorage.removeItem(LAST_RUN_KEY) } catch { /* storage may be unavailable */ }
    setApi(null); setConnection(null); setChecking(false); setError(reason)
  }, [])
  useEffect(() => {
    if (!connection) return
    const client = new ApiClient(connection.base, connection.token, () => {
      if (current.current === client) disconnect('访问令牌不正确，请重新登录')
    })
    current.current = client
    setChecking(true); setError(''); clearLoadCache()
    void client.verify().then(() => {
      if (current.current !== client || client.signal.aborted) return
      try { sessionStorage.setItem(AUTH_KEY, JSON.stringify(connection)) } catch { /* allow this login without persistence */ }
      setApi(client)
    }).catch(reason => {
      if (current.current === client && !client.signal.aborted) setError(reason instanceof Error ? reason.message : '登录失败')
    }).finally(() => {
      if (current.current === client) setChecking(false)
    })
    return () => { client.dispose() }
  }, [connection, retry, disconnect])
  // Context-owned confirmations, messages and notifications belong to this session.
  return api ? <AntApp><Suspense fallback={<PageSkeleton />}><Workspace api={api} logout={() => disconnect()} /></Suspense></AntApp>
    : <Login connect={setConnection} checking={checking} error={error} base={connection?.base} retry={connection && !checking ? () => setRetry(value => value + 1) : undefined} />
}
