import type { IntelKind } from './icwTypes.js'

export type AppPage =
  | 'intel-overview'
  | 'intel-tasks'
  | 'intel-detail'
  | 'intel-infra'
  | 'runs'
  | 'results'
  | 'workers'
  | 'library'

export type IntelInfraTab = 'proxies' | 'sources'

export interface AppRoute {
  page: AppPage
  runId: string
  intelKind: IntelKind
  intelId: string
  infraTab: IntelInfraTab
  query: string
}

const VALID_PAGES = new Set<AppPage>([
  'intel-overview',
  'intel-tasks',
  'intel-detail',
  'intel-infra',
  'runs',
  'results',
  'workers',
  'library',
])

export function isIntelPage(page: AppPage): boolean {
  return page.startsWith('intel-')
}

export function parseAppHash(hash: string): AppRoute {
  const raw = (hash || '').replace(/^#/, '')
  const qIndex = raw.indexOf('?')
  const path = qIndex >= 0 ? raw.slice(0, qIndex) : raw
  const query = qIndex >= 0 ? raw.slice(qIndex + 1) : ''
  const params = new URLSearchParams(query)

  const page: AppPage = VALID_PAGES.has(path as AppPage) ? (path as AppPage) : 'runs'
  const rawKind = params.get('kind')
  const intelKind: IntelKind = rawKind === 'subdomain' ? 'subdomain' : 'collection'
  const rawInfraTab = params.get('tab')
  const infraTab: IntelInfraTab = rawInfraTab === 'sources' ? 'sources' : 'proxies'

  return {
    page,
    runId: params.get('run') || '',
    intelKind,
    intelId: params.get('id') || '',
    infraTab,
    query,
  }
}

export function buildAppHash(
  page: AppPage,
  options: {
    runId?: string
    intelKind?: IntelKind
    intelId?: string
    infraTab?: IntelInfraTab
    query?: string
  } = {},
): string {
  if (page === 'results') {
    return options.runId ? `#results?run=${encodeURIComponent(options.runId)}` : '#results'
  }
  if (page === 'intel-detail') {
    if (!options.intelId) return '#intel-detail'
    const params = new URLSearchParams({
      kind: options.intelKind === 'subdomain' ? 'subdomain' : 'collection',
      id: options.intelId,
    })
    return `#intel-detail?${params.toString()}`
  }
  if (page === 'intel-infra') {
    if (options.infraTab === 'sources') return '#intel-infra?tab=sources'
    return '#intel-infra?tab=proxies'
  }
  if (page === 'intel-tasks' && options.query) {
    return `#intel-tasks?${options.query.replace(/^\?/, '')}`
  }
  return `#${page}`
}
