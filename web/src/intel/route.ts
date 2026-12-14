import type { IntelKind } from './icwTypes.js'

export type AppPage =
  | 'icp'
  | 'subdomain'
  | 'intel-config'
  | 'scans'
  | 'library'
  | 'workers'

export type IntelInfraTab = 'proxies' | 'sources'

export interface AppRoute {
  page: AppPage
  runId: string
  intelKind: IntelKind
  intelId: string
  infraTab: IntelInfraTab
  query: string
  legacyResolveId?: string
  legacyRedirectHash?: string
}

export function isIntelPage(page: AppPage): boolean {
  return page === 'icp' || page === 'subdomain' || page === 'intel-config'
}

function decodeSegment(value: string | undefined): string {
  if (!value) return ''
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

export function parseAppHash(hash: string): AppRoute {
  const raw = (hash || '').replace(/^#/, '')
  const qIndex = raw.indexOf('?')
  const path = qIndex >= 0 ? raw.slice(0, qIndex) : raw
  const query = qIndex >= 0 ? raw.slice(qIndex + 1) : ''
  const params = new URLSearchParams(query)
  const segments = path.split('/').filter(Boolean)
  const head = segments[0] || ''
  const subId = decodeSegment(segments[1])

  const infraTab: IntelInfraTab = params.get('tab') === 'sources' ? 'sources' : 'proxies'

  if (head === '' || head === 'intel-overview') {
    return {
      page: 'icp',
      runId: '',
      intelKind: 'collection',
      intelId: '',
      infraTab: 'proxies',
      query: '',
      ...(head === 'intel-overview' ? { legacyRedirectHash: '#icp' } : {}),
    }
  }

  if (head === 'intel-tasks') {
    const kindParam = params.get('kind')
    const targetPage: AppPage = kindParam === 'subdomain' ? 'subdomain' : 'icp'
    const nextParams = new URLSearchParams(query)
    nextParams.delete('kind')
    const nextQuery = nextParams.toString()
    return {
      page: targetPage,
      runId: '',
      intelKind: targetPage === 'subdomain' ? 'subdomain' : 'collection',
      intelId: '',
      infraTab: 'proxies',
      query: nextQuery,
      legacyRedirectHash: buildAppHash(targetPage, { query: nextQuery }),
    }
  }

  if (head === 'intel-detail') {
    const rawKind = params.get('kind')
    const id = subId || params.get('id') || ''
    if (!id) {
      return {
        page: 'icp',
        runId: '',
        intelKind: 'collection',
        intelId: '',
        infraTab: 'proxies',
        query: '',
        legacyRedirectHash: '#icp',
      }
    }
    if (rawKind === 'subdomain') {
      return {
        page: 'subdomain',
        runId: '',
        intelKind: 'subdomain',
        intelId: id,
        infraTab: 'proxies',
        query: '',
        legacyRedirectHash: buildAppHash('subdomain', { intelId: id }),
      }
    }
    if (rawKind === 'collection') {
      return {
        page: 'icp',
        runId: '',
        intelKind: 'collection',
        intelId: id,
        infraTab: 'proxies',
        query: '',
        legacyRedirectHash: buildAppHash('icp', { intelId: id }),
      }
    }
    return {
      page: 'icp',
      runId: '',
      intelKind: 'collection',
      intelId: id,
      infraTab: 'proxies',
      query: '',
      legacyResolveId: id,
    }
  }

  if (head === 'intel-infra') {
    return {
      page: 'intel-config',
      runId: '',
      intelKind: 'collection',
      intelId: '',
      infraTab,
      query,
      legacyRedirectHash: buildAppHash('intel-config', { infraTab }),
    }
  }

  if (head === 'runs') {
    return {
      page: 'scans',
      runId: '',
      intelKind: 'collection',
      intelId: '',
      infraTab: 'proxies',
      query: '',
      legacyRedirectHash: '#scans',
    }
  }

  if (head === 'results') {
    const runId = subId || params.get('run') || ''
    return {
      page: 'scans',
      runId,
      intelKind: 'collection',
      intelId: '',
      infraTab: 'proxies',
      query,
      legacyRedirectHash: buildAppHash('scans', { runId }),
    }
  }

  if (head === 'icp') {
    const intelId = subId || params.get('id') || ''
    return {
      page: 'icp',
      runId: '',
      intelKind: 'collection',
      intelId,
      infraTab: 'proxies',
      query,
    }
  }

  if (head === 'subdomain') {
    const intelId = subId || params.get('id') || ''
    return {
      page: 'subdomain',
      runId: '',
      intelKind: 'subdomain',
      intelId,
      infraTab: 'proxies',
      query,
    }
  }

  if (head === 'intel-config') {
    return {
      page: 'intel-config',
      runId: '',
      intelKind: 'collection',
      intelId: '',
      infraTab,
      query,
    }
  }

  if (head === 'scans') {
    const runId = subId || params.get('run') || ''
    return {
      page: 'scans',
      runId,
      intelKind: 'collection',
      intelId: '',
      infraTab: 'proxies',
      query,
    }
  }

  if (head === 'library' || head === 'workers') {
    return {
      page: head,
      runId: '',
      intelKind: 'collection',
      intelId: '',
      infraTab: 'proxies',
      query,
    }
  }

  return {
    page: 'icp',
    runId: '',
    intelKind: 'collection',
    intelId: '',
    infraTab: 'proxies',
    query: '',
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
  if (page === 'icp') {
    if (options.intelId) return `#icp/${encodeURIComponent(options.intelId)}`
    if (options.query) return `#icp?${options.query.replace(/^\?/, '')}`
    return '#icp'
  }
  if (page === 'subdomain') {
    if (options.intelId) return `#subdomain/${encodeURIComponent(options.intelId)}`
    if (options.query) return `#subdomain?${options.query.replace(/^\?/, '')}`
    return '#subdomain'
  }
  if (page === 'intel-config') {
    if (options.infraTab === 'sources') return '#intel-config?tab=sources'
    return '#intel-config'
  }
  if (page === 'scans') {
    if (options.runId) return `#scans/${encodeURIComponent(options.runId)}`
    return '#scans'
  }
  return `#${page}`
}
