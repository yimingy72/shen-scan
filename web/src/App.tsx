import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react'
import { App as AntApp, Spin } from 'antd'
import { ApiClient, ApiError, type AuthUser, fetchAuthMe, logoutSession } from './api'
import { Login } from './Login'
import { Brand, LoadError, PageSkeleton, clearLoadCache } from './ui'

const Workspace = lazy(() => import('./Workspace').then(m => ({ default: m.Workspace })))
const LAST_RUN_KEY = 'scan-platform-last-run'
const LAST_INTEL_TASK_KEY = 'scan-platform-last-intel-task'

type AuthState =
  | { status: 'bootstrapping' }
  | { status: 'unauthenticated'; error: string }
  | { status: 'bootstrap_error'; error: string }
  | { status: 'authenticated'; user: AuthUser; api: ApiClient }

export default function App() {
  const [auth, setAuth] = useState<AuthState>({ status: 'bootstrapping' })
  const [retryCount, setRetryCount] = useState(0)
  const activeClient = useRef<ApiClient | null>(null)

  const transitionUnauthenticated = useCallback((reason = '') => {
    activeClient.current?.dispose()
    activeClient.current = null
    clearLoadCache()
    try {
      sessionStorage.removeItem(LAST_RUN_KEY)
      sessionStorage.removeItem(LAST_INTEL_TASK_KEY)
    } catch { /* storage may be unavailable */ }
    setAuth({ status: 'unauthenticated', error: reason })
  }, [])

  const establishSession = useCallback((user: AuthUser) => {
    activeClient.current?.dispose()
    clearLoadCache()
    const client = new ApiClient('/api', '', () => {
      if (activeClient.current === client) {
        transitionUnauthenticated('登录会话已失效，请重新登录')
      }
    })
    activeClient.current = client
    setAuth({ status: 'authenticated', user, api: client })
  }, [transitionUnauthenticated])

  const handleLogout = useCallback(() => {
    void logoutSession('/api')
    transitionUnauthenticated('')
  }, [transitionUnauthenticated])

  useEffect(() => {
    const controller = new AbortController()
    setAuth(prev => prev.status === 'authenticated' ? prev : { status: 'bootstrapping' })
    void fetchAuthMe('/api', controller.signal).then(user => {
      if (controller.signal.aborted) return
      establishSession(user)
    }).catch(reason => {
      if (controller.signal.aborted) return
      if (reason instanceof ApiError && reason.status === 401) {
        transitionUnauthenticated('')
        return
      }
      setAuth({
        status: 'bootstrap_error',
        error: reason instanceof Error ? reason.message : '无法连接到控制面',
      })
    })
    return () => {
      controller.abort()
    }
  }, [retryCount, establishSession, transitionUnauthenticated])

  useEffect(() => () => {
    activeClient.current?.dispose()
    activeClient.current = null
  }, [])

  const handleSessionExpired = useCallback(() => {
    transitionUnauthenticated('登录会话已失效，请重新登录')
  }, [transitionUnauthenticated])

  if (auth.status === 'authenticated') {
    return (
      <AntApp>
        <Suspense fallback={<PageSkeleton />}>
          <Workspace
            api={auth.api}
            user={auth.user}
            logout={handleLogout}
            onSessionExpired={handleSessionExpired}
          />
        </Suspense>
      </AntApp>
    )
  }

  if (auth.status === 'bootstrapping') {
    return (
      <main className="login-backdrop" aria-busy="true">
        <section className="login-card login-bootstrap-card">
          <Brand />
          <div className="login-bootstrap-status">
            <Spin size="small" />
            <span>正在恢复登录会话…</span>
          </div>
        </section>
      </main>
    )
  }

  if (auth.status === 'bootstrap_error') {
    return (
      <main className="login-backdrop">
        <section className="login-card login-bootstrap-card">
          <Brand />
          <LoadError error={auth.error} retry={() => setRetryCount(c => c + 1)} />
        </section>
      </main>
    )
  }

  return <Login initialError={auth.error} onAuthenticated={establishSession} />
}
