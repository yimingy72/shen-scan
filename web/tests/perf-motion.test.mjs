import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { afterEach, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const webDir = resolve(__dirname, '..')
const repoDir = resolve(webDir, '..')
const compiledDir = resolve(repoDir, '.cache', 'perf-motion-test')
const tscBin = resolve(webDir, 'node_modules', 'typescript', 'bin', 'tsc')

mkdirSync(compiledDir, { recursive: true })
execFileSync(
  process.execPath,
  [
    tscBin,
    resolve(webDir, 'src', 'swrCache.ts'),
    resolve(webDir, 'src', 'api.ts'),
    resolve(webDir, 'src', 'intel', 'icwApi.ts'),
    resolve(webDir, 'src', 'intel', 'infra', 'infraApi.ts'),
    resolve(webDir, 'src', 'intel', 'route.ts'),
    resolve(webDir, 'src', 'intel', 'routeTransition.ts'),
    '--target',
    'ES2022',
    '--module',
    'ESNext',
    '--moduleResolution',
    'Bundler',
    '--rootDir',
    resolve(webDir, 'src'),
    '--skipLibCheck',
    '--outDir',
    compiledDir,
  ],
  { cwd: webDir },
)

const { SwrCache } = await import(pathToFileURL(resolve(compiledDir, 'swrCache.js')).href)
const { ApiClient, registerApiCacheInvalidator } = await import(
  pathToFileURL(resolve(compiledDir, 'api.js')).href
)
const { IcwApiClient } = await import(pathToFileURL(resolve(compiledDir, 'intel', 'icwApi.js')).href)
const { IcwInfraClient, startProxyProbePolling } = await import(
  pathToFileURL(resolve(compiledDir, 'intel', 'infra', 'infraApi.js')).href
)
const { parseAppHash } = await import(pathToFileURL(resolve(compiledDir, 'intel', 'route.js')).href)
const {
  PRELOAD_RELOAD_KEY,
  classifyRouteTransition,
  shouldReloadOnPreloadError,
  transitionClassName,
} = await import(pathToFileURL(resolve(compiledDir, 'intel', 'routeTransition.js')).href)

const originalFetch = globalThis.fetch
const originalDocument = globalThis.document

afterEach(() => {
  globalThis.fetch = originalFetch
  if (originalDocument === undefined) {
    delete globalThis.document
  } else {
    globalThis.document = originalDocument
  }
})

function deferred() {
  let resolve
  let reject
  const promise = new Promise((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

test('SwrCache deduplicates concurrent fetches and isolates individual caller aborts', async () => {
  const cache = new SwrCache(10)
  const pending = deferred()
  let calls = 0
  let underlyingAborted = false

  const fetcher = (signal) => {
    calls += 1
    signal.addEventListener('abort', () => {
      underlyingAborted = true
    })
    return pending.promise
  }

  const c1 = new AbortController()
  const c2 = new AbortController()
  const p1 = cache.dedupe('/runs', fetcher, { signal: c1.signal })
  const p2 = cache.dedupe('/runs', fetcher, { signal: c2.signal })

  assert.equal(calls, 1)
  assert.equal(cache.inFlightCount, 1)

  // Aborting one waiter must NOT abort the shared fetch for sibling waiter
  c1.abort()
  await assert.rejects(p1, { name: 'AbortError' })
  assert.equal(underlyingAborted, false)

  pending.resolve({ items: [{ id: 'r1' }] })
  const res2 = await p2
  assert.deepEqual(res2, { items: [{ id: 'r1' }] })
  assert.equal(cache.inFlightCount, 0)

  // Aborting when only waiter leaves must abort the underlying fetch
  const pending2 = deferred()
  const c3 = new AbortController()
  let secondAborted = false
  const p3 = cache.dedupe(
    '/workers',
    (sig) => {
      sig.addEventListener('abort', () => {
        secondAborted = true
      })
      return pending2.promise
    },
    { signal: c3.signal },
  )
  c3.abort()
  await assert.rejects(p3, { name: 'AbortError' })
  assert.equal(secondAborted, true)
})

test('SwrCache serves fresh hits, revalidates stale hits in background, and never caches errors', async () => {
  const cache = new SwrCache(4)
  let fetchCount = 0

  const first = await cache.fetch(
    '/overview',
    async () => {
      fetchCount += 1
      return { ready: fetchCount }
    },
    { ttlMs: 5_000, staleMs: 30_000 },
  )
  assert.deepEqual(first, { ready: 1 })
  assert.equal(fetchCount, 1)

  // Fresh hit: no fetch
  const second = await cache.fetch(
    '/overview',
    async () => {
      fetchCount += 1
      return { ready: fetchCount }
    },
    { ttlMs: 5_000, staleMs: 30_000 },
  )
  assert.deepEqual(second, { ready: 1 })
  assert.equal(fetchCount, 1)

  // Force stale hit via negative ttlMs -> returns cached immediately and triggers background revalidate
  const revalidated = deferred()
  const staleRes = await cache.fetch(
    '/overview',
    async () => {
      fetchCount += 1
      return { ready: fetchCount }
    },
    {
      ttlMs: -1,
      staleMs: 60_000,
      onRevalidate: (val) => revalidated.resolve(val),
    },
  )
  assert.deepEqual(staleRes, { ready: 1 })
  assert.deepEqual(await revalidated.promise, { ready: 2 })
  assert.equal(fetchCount, 2)

  // Errors are never cached
  await assert.rejects(
    cache.fetch('/failing', async () => {
      throw new Error('boom')
    }),
    /boom/,
  )
  assert.equal(cache.peek('/failing'), undefined)

  // Prefix invalidation
  cache.set('/history?page=1', { a: 1 })
  cache.set('/history?page=2', { a: 2 })
  cache.set('/settings', { b: 1 })
  cache.invalidate('/history')
  assert.equal(cache.peek('/history?page=1'), undefined)
  assert.equal(cache.peek('/history?page=2'), undefined)
  assert.ok(cache.peek('/settings'))
})

test('ApiClient, IcwApiClient, and IcwInfraClient invalidate caches on mutations and bridge cross-client invalidation', async () => {
  const invalidatedLog = []
  const unregister = registerApiCacheInvalidator((prefixes) => invalidatedLog.push(prefixes))
  try {
    let apiGetCalls = 0
    globalThis.fetch = async (url, init) => {
      if (init?.method === 'POST') {
        return new Response(JSON.stringify({ id: 'new-run' }), { status: 200 })
      }
      apiGetCalls += 1
      return new Response(JSON.stringify({ items: [{ id: `r-${apiGetCalls}` }] }), { status: 200 })
    }

    const api = new ApiClient('/api')
    const first = await api.requestCached('/runs?summary=true', { ttlMs: 10_000 })
    const second = await api.requestCached('/runs?summary=true', { ttlMs: 10_000 })
    assert.equal(apiGetCalls, 1)
    assert.deepEqual(first, second)

    await api.request('/runs', { method: 'POST', body: JSON.stringify({ name: 'test' }) })
    assert.deepEqual(invalidatedLog.at(-1), ['/runs'])
    assert.equal(api.peekCached('/runs?summary=true'), undefined)

    const third = await api.requestCached('/runs?summary=true', { ttlMs: 10_000 })
    assert.equal(apiGetCalls, 2)
    assert.equal(third.items[0].id, 'r-2')
  } finally {
    unregister()
  }

  // Cross-client invalidation between IcwInfraClient and IcwApiClient
  let icwOverviewCalls = 0
  globalThis.fetch = async (url, init) => {
    if (String(url).endsWith('/overview')) {
      icwOverviewCalls += 1
      return new Response(
        JSON.stringify({ proxies: { ready: icwOverviewCalls, total: 5 } }),
        { status: 200 },
      )
    }
    if (init?.method === 'POST') {
      return new Response(JSON.stringify({ id: 'p1', enabled: false }), { status: 200 })
    }
    return new Response(JSON.stringify({}), { status: 200 })
  }

  const icw = new IcwApiClient('/api/icw')
  const infra = new IcwInfraClient('/api/icw', undefined, icw.signal, (prefixes) =>
    icw.invalidateCache(prefixes),
  )

  const ov1 = await icw.fetchSwr('/overview', { ttlMs: 10_000 })
  assert.equal(ov1.proxies.ready, 1)
  assert.ok(icw.peekSwr('/overview'))

  await infra.toggleManualProxy('p1')
  assert.equal(icw.peekSwr('/overview'), undefined)
  const ov2 = await icw.fetchSwr('/overview', { ttlMs: 10_000 })
  assert.equal(ov2.proxies.ready, 2)
})

test('startProxyProbePolling pauses when document is hidden and resumes immediately when visible', async () => {
  const listeners = new Map()
  let visibilityState = 'visible'
  globalThis.document = {
    get visibilityState() {
      return visibilityState
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set())
      listeners.get(type).add(fn)
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn)
    },
  }

  let pollCalls = 0
  const stop = startProxyProbePolling({
    intervalMs: 15,
    poll: async () => {
      pollCalls += 1
      return { running: true, done: pollCalls, total: 10, healthy: pollCalls, failed: 0, skipped: 0 }
    },
    onProgress: () => undefined,
    onComplete: () => undefined,
  })

  await new Promise((r) => setTimeout(r, 45))
  const callsWhileVisible = pollCalls
  assert.ok(callsWhileVisible >= 1)

  // Hide tab -> polling must pause
  visibilityState = 'hidden'
  for (const fn of listeners.get('visibilitychange') ?? []) fn()
  const countAtHide = pollCalls
  await new Promise((r) => setTimeout(r, 50))
  assert.equal(pollCalls, countAtHide)

  // Return visible -> polling resumes immediately
  visibilityState = 'visible'
  for (const fn of listeners.get('visibilitychange') ?? []) fn()
  await new Promise((r) => setTimeout(r, 35))
  assert.ok(pollCalls > countAtHide)
  stop()
})

test('classifyRouteTransition returns directional motion kinds and ignores query-only updates', () => {
  const icpList = parseAppHash('#icp')
  const icpListPage2 = parseAppHash('#icp?page=2')
  const icpDetail = parseAppHash('#icp/col-123')
  const subList = parseAppHash('#subdomain')
  const subDetail = parseAppHash('#subdomain/sub-456')
  const scansList = parseAppHash('#scans')
  const scansDetail = parseAppHash('#scans/run-789')
  const infraProxies = parseAppHash('#intel-config')
  const infraSources = parseAppHash('#intel-config?tab=sources')

  // List -> Detail = forward
  assert.equal(classifyRouteTransition(icpList, icpDetail), 'forward')
  assert.equal(classifyRouteTransition(subList, subDetail), 'forward')
  assert.equal(classifyRouteTransition(scansList, scansDetail), 'forward')
  assert.equal(transitionClassName('forward'), 'motion-enter-forward')

  // Detail -> List = back
  assert.equal(classifyRouteTransition(icpDetail, icpList), 'back')
  assert.equal(classifyRouteTransition(subDetail, subList), 'back')
  assert.equal(classifyRouteTransition(scansDetail, scansList), 'back')
  assert.equal(transitionClassName('back'), 'motion-enter-back')

  // Cross-module navigation = module
  assert.equal(classifyRouteTransition(icpList, subList), 'module')
  assert.equal(classifyRouteTransition(icpDetail, scansList), 'module')
  assert.equal(classifyRouteTransition(scansDetail, infraProxies), 'module')
  assert.equal(transitionClassName('module'), 'motion-enter-module')

  // Query or intra-page tab change = none
  assert.equal(classifyRouteTransition(icpList, icpListPage2), 'none')
  assert.equal(classifyRouteTransition(infraProxies, infraSources), 'none')
  assert.equal(transitionClassName('none'), '')
})

test('shouldReloadOnPreloadError throttles reloads within 30s window and handles unavailable storage', () => {
  const store = new Map()
  const storage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => store.set(k, String(v)),
  }

  assert.equal(shouldReloadOnPreloadError(storage, 100_000), true)
  assert.equal(store.get(PRELOAD_RELOAD_KEY), '100000')
  assert.equal(shouldReloadOnPreloadError(storage, 115_000), false)
  assert.equal(shouldReloadOnPreloadError(storage, 130_001), true)
  assert.equal(shouldReloadOnPreloadError(null, 200_000), false)
})

test('SwrCache discards stale in-flight writeback after invalidate() or clear()', async () => {
  const cache = new SwrCache(10)
  const pending1 = deferred()
  let calls = 0

  const p1 = cache.fetch(
    '/history?page=1',
    () => {
      calls += 1
      return pending1.promise
    },
    { ttlMs: 10_000 },
  )
  assert.equal(calls, 1)
  assert.equal(cache.inFlightCount, 1)

  // Mutation invalidates while GET #1 is still in flight
  cache.invalidate('/history')
  assert.equal(cache.inFlightCount, 0)

  // Subsequent GET #2 starts fresh instead of joining invalidated GET #1
  const pending2 = deferred()
  const p2 = cache.fetch(
    '/history?page=1',
    () => {
      calls += 1
      return pending2.promise
    },
    { ttlMs: 10_000 },
  )
  assert.equal(calls, 2)

  // Resolve GET #1 with old data AFTER invalidate() — must NOT populate cache!
  pending1.resolve({ version: 'old' })
  assert.deepEqual(await p1, { version: 'old' })
  assert.equal(cache.peek('/history?page=1'), undefined)

  // Resolve GET #2 with fresh data -> cached cleanly
  pending2.resolve({ version: 'fresh' })
  assert.deepEqual(await p2, { version: 'fresh' })
  assert.deepEqual(cache.peek('/history?page=1')?.data, { version: 'fresh' })

  // Unfiltered invalidate() also discards in-flight writebacks
  const pending3 = deferred()
  const p3 = cache.fetch('/other', () => pending3.promise, { ttlMs: 10_000 })
  cache.invalidate()
  assert.equal(cache.inFlightCount, 0)
  pending3.resolve({ stale: true })
  await p3
  assert.equal(cache.peek('/other'), undefined)
})

test('SwrCache fetch({ force: true }) bypasses existing in-flight request and ignores stale finish', async () => {
  const cache = new SwrCache(10)
  const slowInflight = deferred()
  const forcedFresh = deferred()
  let calls = 0

  const pSlow = cache.fetch(
    '/runs',
    () => {
      calls += 1
      return slowInflight.promise
    },
    { ttlMs: 10_000 },
  )
  assert.equal(calls, 1)

  const pForced = cache.fetch(
    '/runs',
    () => {
      calls += 1
      return forcedFresh.promise
    },
    { ttlMs: 10_000, force: true },
  )
  assert.equal(calls, 2)

  forcedFresh.resolve({ seq: 2 })
  assert.deepEqual(await pForced, { seq: 2 })
  assert.deepEqual(cache.peek('/runs')?.data, { seq: 2 })

  // Even when earlier in-flight resolves later, it must NOT overwrite the forced refresh entry
  slowInflight.resolve({ seq: 1 })
  assert.deepEqual(await pSlow, { seq: 1 })
  assert.deepEqual(cache.peek('/runs')?.data, { seq: 2 })
})
