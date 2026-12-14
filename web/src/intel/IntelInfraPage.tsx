import { useCallback, useMemo, useState } from 'react'
import { IcwApiClient } from './icwApi'
import type { IntelInfraTab } from './route'
import { IcwInfraClient } from './infra/infraApi'
import { ProxyPoolTab } from './infra/ProxyPoolTab'
import { SubdomainSourcesTab } from './infra/SubdomainSourcesTab'
import './infra/infra.css'

export function IntelInfraPage({
  icw,
  tab,
  active,
  onChangeTab,
}: {
  icw: IcwApiClient
  tab: IntelInfraTab
  active: boolean
  onChangeTab: (next: IntelInfraTab) => void
}) {
  const [refreshNonce, setRefreshNonce] = useState(0)

  const handleUnauthorized = useCallback(() => {
    // Delegate 401 handling back through the shared Workspace IcwApiClient
    // without modifying icwApi.ts or Workspace.tsx.
    void icw.getHealth().catch(() => undefined)
  }, [icw])

  const infra = useMemo(
    () => new IcwInfraClient('/api/icw', handleUnauthorized, icw.signal),
    [handleUnauthorized, icw.signal],
  )

  const bumpRefresh = useCallback(() => {
    setRefreshNonce((n) => n + 1)
  }, [])

  return (
    <>
      <div className="page-bar worker-page-bar">
        <h1>源与代理池</h1>
        <div className="page-tabs" role="tablist" aria-label="源与代理池分组">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'proxies'}
            onClick={() => onChangeTab('proxies')}
          >
            代理池
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'sources'}
            onClick={() => onChangeTab('sources')}
          >
            子域名源与密钥
          </button>
        </div>
        <span className="bar-spacer" />
        <span className="muted">统一代理路由调度与 37 源凭据中心</span>
      </div>

      {tab === 'proxies' ? (
        <ProxyPoolTab
          infra={infra}
          active={active && tab === 'proxies'}
          refreshNonce={refreshNonce}
          onRequestRefresh={bumpRefresh}
        />
      ) : (
        <SubdomainSourcesTab
          infra={infra}
          active={active && tab === 'sources'}
          refreshNonce={refreshNonce}
          onRequestRefresh={bumpRefresh}
        />
      )}
    </>
  )
}
