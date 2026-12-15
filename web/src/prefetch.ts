import type { AppPage } from './intel/route'

const prefetched = new Set<string>()

function prefetchOnce(key: string, loader: () => Promise<unknown>) {
  if (prefetched.has(key)) return
  prefetched.add(key)
  void loader().catch(() => {
    prefetched.delete(key)
  })
}

export function prefetchIcpPage() {
  prefetchOnce('page:icp', () => import('./intel/IcpWorkbenchPage'))
}

export function prefetchSubdomainPage() {
  prefetchOnce('page:subdomain', () => import('./intel/SubdomainWorkbenchPage'))
}

export function prefetchIntelInfraPage() {
  prefetchOnce('page:intel-config', () => import('./intel/IntelInfraPage'))
  prefetchProxyPoolTab()
}

export function prefetchProxyPoolTab() {
  prefetchOnce('tab:proxy-pool', () => import('./intel/infra/ProxyPoolTab'))
}

export function prefetchSubdomainSourcesTab() {
  prefetchOnce('tab:subdomain-sources', () => import('./intel/infra/SubdomainSourcesTab'))
}

export function prefetchProxySettingsModal() {
  prefetchOnce('modal:proxy-settings', () => import('./intel/infra/ProxySettingsModal'))
}

export function prefetchIntelDetail() {
  prefetchOnce('detail:intel', () => import('./intel/IntelTaskDetailPage'))
}

export function prefetchSendToScanModal() {
  prefetchOnce('modal:send-to-scan', () => import('./intel/SendToScanModal'))
}

export function prefetchRunsPage() {
  prefetchOnce('page:scans', () => import('./RunsPage'))
}

export function prefetchScanResults() {
  prefetchOnce('detail:results', () => import('./Results'))
}

export function prefetchWorkersPage() {
  prefetchOnce('page:workers', () => import('./Workers'))
}

export function prefetchLibraryPage() {
  prefetchOnce('page:library', () => import('./Library'))
}

export function prefetchSourceSyncPanel() {
  prefetchOnce('panel:source-sync', () => import('./SourceSyncPanel'))
}

export function prefetchUpstreamCatalog() {
  prefetchOnce('panel:upstream-catalog', () => import('./UpstreamCatalog'))
}

export function prefetchEvidenceModal() {
  prefetchOnce('modal:evidence', () => import('./EvidenceModal'))
}

export function prefetchPage(page: AppPage, options?: { hasLastRun?: boolean }) {
  if (page === 'icp') {
    prefetchIcpPage()
  } else if (page === 'subdomain') {
    prefetchSubdomainPage()
  } else if (page === 'intel-config') {
    prefetchIntelInfraPage()
  } else if (page === 'scans') {
    prefetchRunsPage()
    if (options?.hasLastRun) prefetchScanResults()
  } else if (page === 'library') {
    prefetchLibraryPage()
  } else if (page === 'workers') {
    prefetchWorkersPage()
  }
}
