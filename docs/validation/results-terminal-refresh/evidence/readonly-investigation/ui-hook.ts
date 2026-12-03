import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
type LoadCacheEntry = { data: unknown; at: number }
const loadCache = new Map<string, LoadCacheEntry>()
const LOAD_CACHE_LIMIT = 120
const LOAD_CACHE_FRESH_MS = 10_000
const PERSISTED_LOAD_PATH = '/runs?summary=true'
const PERSISTED_LOAD_KEY = 'scan-platform:runs-cache'
const PERSISTED_LOAD_MAX_AGE_MS = 5 * 60_000

const apiIdentities = new WeakMap<ApiClient, number>()
let apiIdentitySequence = 0
function apiIdentity(api: ApiClient) {
  let identity = apiIdentities.get(api)
  if (identity === undefined) {
    identity = ++apiIdentitySequence
    apiIdentities.set(api, identity)
  }
  return identity
}
function loadCacheKey(api: ApiClient, path: string) {
  return `${apiIdentity(api)}:${path}`
}
function readCache<T>(api: ApiClient, path: string | null) {
  if (!path) return undefined
  const entry = loadCache.get(loadCacheKey(api, path)) as LoadCacheEntry & { data: T } | undefined
  if (entry || path !== PERSISTED_LOAD_PATH) return entry
  try {
    const persisted = JSON.parse(sessionStorage.getItem(PERSISTED_LOAD_KEY) || 'null') as LoadCacheEntry | null
    if (persisted && typeof persisted.at === 'number' && Date.now() - persisted.at < PERSISTED_LOAD_MAX_AGE_MS) return persisted as LoadCacheEntry & { data: T }
  } catch { /* session storage may be unavailable */ }
  return undefined
}
function writeCache(api: ApiClient, path: string, data: unknown) {
  const key = loadCacheKey(api, path)
  const entry = { data, at: Date.now() }
  loadCache.delete(key)
  loadCache.set(key, entry)
  while (loadCache.size > LOAD_CACHE_LIMIT) {
    const oldest = loadCache.keys().next().value
    if (oldest === undefined) break
    loadCache.delete(oldest)
  }
  if (path === PERSISTED_LOAD_PATH) {
    try { sessionStorage.setItem(PERSISTED_LOAD_KEY, JSON.stringify(entry)) } catch { /* session storage may be unavailable */ }
  }
}
export function clearLoadCache() {
  loadCache.clear()
  try { sessionStorage.removeItem(PERSISTED_LOAD_KEY) } catch { /* session storage may be unavailable */ }
}

const PageActiveContext = createContext(true)
type LoadState<T> = { path: string | null; data?: T; error: string; loading: boolean }

export function useLoad<T>(api: ApiClient, path: string | null, interval = 0) {
  const active = useContext(PageActiveContext)
  const cached = readCache<T>(api, path)
  const [state, setState] = useState<LoadState<T>>(() => ({ path, data: cached?.data, error: '', loading: !!path && !cached }))
  const sequence = useRef(0)
  const activeRequest = useRef<AbortController | null>(null)
  const wasActive = useRef(active)

  const fetchData = useCallback(async (options?: { background?: boolean }) => {
    const target = path
    if (!target) {
      setState(previous => previous.path === null ? previous : { path: null, error: '', loading: false })
      return
    }
    const cachedValue = readCache<T>(api, target)
    const seq = ++sequence.current
    activeRequest.current?.abort()
    const controller = new AbortController()
    activeRequest.current = controller
    setState(previous => {
      const data = previous.path === target ? previous.data : cachedValue?.data
      return { path: target, data, error: '', loading: !options?.background || data === undefined }
    })
    try {
      const value = await api.request<T>(target, { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(90000)]) })
      if (controller.signal.aborted || seq !== sequence.current || api.signal.aborted) return
      writeCache(api, target, value)
      if (seq === sequence.current) setState({ path: target, data: value, error: '', loading: false })
    } catch (reason) {
      if (seq === sequence.current && !controller.signal.aborted) {
        const message = reason instanceof Error ? reason.message : '加载失败'
        setState(previous => previous.path === target
          ? { ...previous, error: message, loading: false }
          : { path: target, data: cachedValue?.data, error: message, loading: false })
      }
    } finally {
      if (seq === sequence.current) {
        activeRequest.current = null
        setState(previous => previous.loading ? { ...previous, loading: false } : previous)
      }
    }
  }, [api, path])

  useEffect(() => {
    const cachedValue = readCache<T>(api, path)
    setState(previous => previous.path === path
      ? { ...previous, data: previous.data ?? cachedValue?.data, error: '', loading: previous.data === undefined && !cachedValue }
      : { path, data: cachedValue?.data, error: '', loading: !!path && !cachedValue })
    if (path && (!cachedValue || Date.now() - cachedValue.at > LOAD_CACHE_FRESH_MS)) void fetchData({ background: true })
    return () => { ++sequence.current; activeRequest.current?.abort(); activeRequest.current = null }
  }, [api, path, fetchData])

  useEffect(() => {
    if (active && !wasActive.current && path) {
      const cachedValue = readCache<T>(api, path)
      if (!cachedValue || Date.now() - cachedValue.at > LOAD_CACHE_FRESH_MS) void fetchData({ background: true })
    }
    wasActive.current = active
  }, [active, api, path, fetchData])

  useEffect(() => {
    if (!path || !interval || !active) return
    let stopped = false
    let timer: number | undefined
    const poll = async () => {
      if (!document.hidden && !activeRequest.current) await fetchData({ background: true })
      if (!stopped) timer = window.setTimeout(poll, interval)
    }
    timer = window.setTimeout(poll, interval)
    return () => { stopped = true; if (timer !== undefined) clearTimeout(timer) }
  }, [active, fetchData, interval, path])

  const reload = useCallback(() => fetchData(), [fetchData])
  const current = state.path === path
  const visible = current ? state : undefined
  const fallback = current ? undefined : readCache<T>(api, path)
  return {
    data: visible ? visible.data : fallback?.data,
    error: visible ? visible.error : '',
    loading: visible ? visible.loading : !!path && !fallback,
    reload,
  }
}

