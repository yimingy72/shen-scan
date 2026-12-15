import { lazy, Suspense, useCallback, useMemo, useState } from 'react'
import { PageSkeleton } from '../ui'
import { ProgressFallback } from '../TopProgressBar'
import { prefetchProxyPoolTab, prefetchSubdomainSourcesTab } from '../prefetch'
import { IcwApiClient } from './icwApi'
import type { IntelInfraTab } from './route'
import { IcwInfraClient } from './infra/infraApi'
import './infra/infra.css'

const ProxyPoolTab = lazy(() => import('./infra/ProxyPoolTab').then(m => ({ default: m.ProxyPoolTab })))
const SubdomainSourcesTab = lazy(() => import('./infra/SubdomainSourcesTab').then(m => ({ default: m.SubdomainSourcesTab })))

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
    () =>
      new IcwInfraClient(
        '/api/icw',
        handleUnauthorized,
        icw.signal,
        (prefixes) => icw.invalidateCache(prefixes),
      ),
    [handleUnauthorized, icw],
  )

  const bumpRefresh = useCallback(() => {
    setRefreshNonce((n) => n + 1)
  }, [])

  return (
    <>
      <div className="page-bar worker-page-bar">
        <h1>基础配置</h1>
        <div className="page-tabs" role="tablist" aria-label="基础配置分组">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'proxies'}
            onClick={() => onChangeTab('proxies')}
            onMouseEnter={prefetchProxyPoolTab}
            onFocus={prefetchProxyPoolTab}
          >
            代理池
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'sources'}
            onClick={() => onChangeTab('sources')}
            onMouseEnter={prefetchSubdomainSourcesTab}
            onFocus={prefetchSubdomainSourcesTab}
          >
            子域名源
          </button>
        </div>
        <span className="bar-spacer" />
      </div>

      <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
        <div key={tab} className="wb-tab-fade">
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
        </div>
      </Suspense>
    </>
  )
}
