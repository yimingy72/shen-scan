import { SwrCache, type SwrFetchOptions, type SwrPeekResult } from '../swrCache.js'
import type {
  CollectionCreateValues,
  CollectionRun,
  CollectionRunDetail,
  CollectionRunListResponse,
  HistoryItem,
  HistoryListResponse,
  IcpCompaniesResponse,
  IcpDomainRun,
  IcwHealth,
  IntelKind,
  OverviewResponse,
  PipelineProgress,
  QueryResponse,
  SettingsOverviewResponse,
  SourceCatalog,
  SourceExecutionsResponse,
  SubdomainOptions,
  SubdomainResultItem,
  SubdomainResultCounts,
  SubdomainResultsResponse,
  SubdomainResultView,
  SubdomainRun,
  SubdomainRunListResponse,
} from './icwTypes.js'

export class IcwApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message)
    this.name = 'IcwApiError'
  }
}

export interface SseEventFrame {
  id?: string
  event: string
  data: string
  retry?: number
}

export interface SseParser {
  feed(chunk: string): SseEventFrame[]
  flush(): SseEventFrame[]
}

/**
 * Incremental WHATWG Server-Sent Events frame parser that safely handles chunks
 * split mid-line, CRLF/CR/LF endings, multi-line data fields, comments, and
 * Last-Event-ID tracking.
 */
export function createSseParser(): SseParser {
  let buffer = ''
  let eventName = 'message'
  let dataLines: string[] = []
  let eventId: string | undefined
  let retry: number | undefined
  let hasField = false

  const dispatch = (): SseEventFrame | null => {
    if (!hasField && dataLines.length === 0) {
      eventName = 'message'
      retry = undefined
      return null
    }
    const frame: SseEventFrame = {
      event: eventName || 'message',
      data: dataLines.join('\n'),
      ...(eventId !== undefined ? { id: eventId } : {}),
      ...(retry !== undefined ? { retry } : {}),
    }
    eventName = 'message'
    dataLines = []
    hasField = false
    retry = undefined
    return frame
  }

  const processLine = (rawLine: string, out: SseEventFrame[]) => {
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine
    if (line === '') {
      const frame = dispatch()
      if (frame) out.push(frame)
      return
    }
    if (line.startsWith(':')) return
    const colon = line.indexOf(':')
    const field = colon === -1 ? line : line.slice(0, colon)
    let value = colon === -1 ? '' : line.slice(colon + 1)
    if (value.startsWith(' ')) value = value.slice(1)

    hasField = true
    if (field === 'event') {
      eventName = value
    } else if (field === 'data') {
      dataLines.push(value)
    } else if (field === 'id') {
      if (!value.includes('\0')) eventId = value
    } else if (field === 'retry') {
      if (/^\d+$/.test(value)) retry = Number(value)
    }
  }

  return {
    feed(chunk: string): SseEventFrame[] {
      const frames: SseEventFrame[] = []
      buffer += chunk
      // Normalize standalone \r not followed by \n (unless at end of chunk) to \n,
      // while preserving trailing \r in case \n arrives in the next chunk.
      let start = 0
      for (let i = 0; i < buffer.length; i++) {
        const ch = buffer[i]
        if (ch === '\n') {
          processLine(buffer.slice(start, i), frames)
          start = i + 1
        } else if (ch === '\r') {
          if (i + 1 < buffer.length) {
            if (buffer[i + 1] === '\n') {
              processLine(buffer.slice(start, i), frames)
              i += 1
              start = i + 1
            } else {
              processLine(buffer.slice(start, i), frames)
              start = i + 1
            }
          }
        }
      }
      buffer = buffer.slice(start)
      return frames
    },
    flush(): SseEventFrame[] {
      const frames: SseEventFrame[] = []
      if (buffer.length > 0) {
        processLine(buffer, frames)
        buffer = ''
      }
      const trailing = dispatch()
      if (trailing) frames.push(trailing)
      return frames
    },
  }
}

export async function parseIcwErrorMessage(response: Response): Promise<string> {
  const text = await response.text().catch(() => '')
  if (text) {
    try {
      const parsed = JSON.parse(text) as {
        detail?: unknown
        error?: { message?: string } | string
      }
      if (typeof parsed.error === 'string' && parsed.error) return parsed.error
      if (typeof parsed.error === 'object' && parsed.error?.message) return parsed.error.message
      if (typeof parsed.detail === 'string' && parsed.detail) return parsed.detail
      if (Array.isArray(parsed.detail)) {
        const messages = parsed.detail
          .map((item) =>
            typeof item === 'object' && item && 'msg' in item
              ? String((item as { msg: unknown }).msg)
              : '输入不符合要求',
          )
          .filter(Boolean)
        if (messages.length) return messages.join('；')
      }
    } catch {
      // Ignore non-JSON error payloads.
    }
  }
  return `请求失败（HTTP ${response.status}）`
}

export function icwErrorText(error: unknown): string {
  if (error instanceof Error && error.message) return error.message
  return '请求失败，请稍后重试'
}

function icwInvalidationPrefixes(path: string): string[] | undefined {
  if (path.startsWith('/history') || path.startsWith('/collection-runs') || path.startsWith('/subdomain-runs')) {
    return ['/history', '/overview', '/collection-runs', '/subdomain-runs', '/icp-domain-runs', '/queries']
  }
  if (path.startsWith('/proxy') || path.startsWith('/settings')) {
    return ['/overview', '/settings', '/proxy-pool', '/proxy-sources', '/proxy-source-runs']
  }
  return undefined
}

export class IcwApiClient {
  private readonly lifetime = new AbortController()
  private readonly cache = new SwrCache(160)

  constructor(
    private readonly base = '/api/icw',
    private readonly onUnauthorized?: () => void,
    private readonly parentSignal?: AbortSignal,
  ) {}

  get signal() {
    return this.parentSignal
      ? AbortSignal.any([this.lifetime.signal, this.parentSignal])
      : this.lifetime.signal
  }

  dispose() {
    this.lifetime.abort()
    this.cache.clear()
  }

  invalidateCache(prefixes?: string[]) {
    if (!prefixes) {
      this.cache.clear()
      return
    }
    for (const prefix of prefixes) {
      this.cache.invalidate(prefix)
    }
  }

  peekSwr<T>(path: string, ttlMs = 8_000, staleMs = 60_000): SwrPeekResult<T> | undefined {
    return this.cache.peek<T>(path, ttlMs, staleMs)
  }

  fetchSwr<T>(path: string, options: SwrFetchOptions<T> = {}): Promise<T> {
    return this.cache.fetch<T>(
      path,
      (sig) => this.execRequest<T>(path, { signal: sig }),
      options,
    )
  }

  private async execRequest<T>(path: string, init: RequestInit = {}, timeoutMs = 90000): Promise<T> {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    const signals = [
      this.lifetime.signal,
      ...(this.parentSignal ? [this.parentSignal] : []),
      controller.signal,
      ...(init.signal ? [init.signal] : []),
    ]
    const signal = AbortSignal.any(signals)

    try {
      signal.throwIfAborted()
      const response = await fetch(`${this.base}${path}`, {
        credentials: 'same-origin',
        cache: 'no-store',
        ...init,
        headers: {
          Accept: 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
          ...(init.body ? { 'Content-Type': 'application/json' } : {}),
          ...init.headers,
        },
        signal,
      })
      signal.throwIfAborted()
      if (response.status === 401) {
        this.dispose()
        this.onUnauthorized?.()
        throw new IcwApiError('登录会话已失效，请重新登录', 401)
      }
      if (!response.ok) {
        throw new IcwApiError(await parseIcwErrorMessage(response), response.status)
      }
      if (response.status === 204) return undefined as T
      const body = await response.text()
      signal.throwIfAborted()
      return (body ? JSON.parse(body) : undefined) as T
    } catch (error) {
      if (controller.signal.aborted && !init.signal?.aborted && !this.lifetime.signal.aborted) {
        throw new IcwApiError('请求超时，请稍后重试', 0)
      }
      throw error
    } finally {
      clearTimeout(timer)
    }
  }

  private async request<T>(path: string, init: RequestInit = {}, timeoutMs = 90000): Promise<T> {
    const method = (init.method || 'GET').toUpperCase()
    if (method === 'GET' && !init.headers) {
      return this.cache.dedupe(
        `req:${path}`,
        (sig) => this.execRequest<T>(path, { ...init, signal: sig }, timeoutMs),
        { signal: init.signal ?? undefined, cacheResult: false },
      )
    }
    const result = await this.execRequest<T>(path, init, timeoutMs)
    if (method !== 'GET') {
      this.invalidateCache(icwInvalidationPrefixes(path))
    }
    return result
  }

  historyPath(
    page: number,
    pageSize: number,
    keyword = '',
    status = '',
    kind = '',
  ): string {
    const query = new URLSearchParams({
      limit: String(pageSize),
      offset: String((page - 1) * pageSize),
    })
    if (keyword.trim()) query.set('keyword', keyword.trim())
    if (status.trim()) query.set('status', status.trim())
    if (kind.trim()) query.set('kind', kind.trim())
    return `/history?${query.toString()}`
  }

  async getHealth(signal?: AbortSignal): Promise<IcwHealth> {
    return this.request<IcwHealth>('/health', { signal }, 15000)
  }

  async getOverview(signal?: AbortSignal): Promise<OverviewResponse> {
    return this.request<OverviewResponse>('/overview', { signal })
  }

  async listHistory(
    page: number,
    pageSize: number,
    keyword = '',
    status = '',
    kind = '',
    signal?: AbortSignal,
  ): Promise<HistoryListResponse> {
    return this.request<HistoryListResponse>(
      this.historyPath(page, pageSize, keyword, status, kind),
      { signal },
    )
  }

  async deleteHistory(items: Array<Pick<HistoryItem, 'id' | 'kind'>>): Promise<{ deleted: number }> {
    return this.request<{ deleted: number }>('/history/batch-delete', {
      method: 'POST',
      body: JSON.stringify({ items }),
    })
  }

  async listCollectionRuns(
    page = 1,
    pageSize = 20,
    keyword = '',
    status = '',
    signal?: AbortSignal,
  ): Promise<CollectionRunListResponse> {
    const query = new URLSearchParams({
      limit: String(pageSize),
      offset: String((page - 1) * pageSize),
    })
    if (keyword.trim()) query.set('keyword', keyword.trim())
    if (status.trim()) query.set('status', status.trim())
    return this.request<CollectionRunListResponse>(`/collection-runs?${query.toString()}`, { signal })
  }

  async getCollectionRun(runId: string, signal?: AbortSignal): Promise<CollectionRunDetail> {
    return this.request<CollectionRunDetail>(`/collection-runs/${encodeURIComponent(runId)}`, { signal })
  }

  async createCollectionRun(values: CollectionCreateValues): Promise<CollectionRun> {
    return this.request<CollectionRun>('/collection-runs', {
      method: 'POST',
      body: JSON.stringify({
        keyword: values.keyword,
        providers: values.providers,
        depth: values.depth,
        holding_percent: values.holding_percent,
        fields: ['invest'],
        include_branches: false,
      }),
    })
  }

  async cancelCollectionRun(runId: string): Promise<CollectionRun> {
    return this.request<CollectionRun>(`/collection-runs/${encodeURIComponent(runId)}/cancel`, {
      method: 'POST',
    })
  }

  async getQuery(runId: string, signal?: AbortSignal): Promise<QueryResponse> {
    return this.request<QueryResponse>(`/queries/${encodeURIComponent(runId)}`, { signal })
  }

  async getIcpCompanies(
    runId: string,
    view: string,
    page: number,
    pageSize: number,
    signal?: AbortSignal,
  ): Promise<IcpCompaniesResponse> {
    const query = new URLSearchParams({
      view,
      limit: String(pageSize),
      offset: String((page - 1) * pageSize),
    })
    return this.request<IcpCompaniesResponse>(
      `/collection-runs/${encodeURIComponent(runId)}/icp-companies?${query.toString()}`,
      { signal },
    )
  }

  async retryIcpCompanies(runId: string, companyNames?: string[]): Promise<CollectionRun> {
    return this.request<CollectionRun>(`/collection-runs/${encodeURIComponent(runId)}/retry-icp`, {
      method: 'POST',
      body: JSON.stringify({ company_names: companyNames }),
    })
  }

  async createSubdomainRun(values: {
    domains: string[]
    source_run_ids?: string[]
    options: SubdomainOptions
  }): Promise<SubdomainRun> {
    return this.request<SubdomainRun>('/subdomain-runs', {
      method: 'POST',
      body: JSON.stringify(values),
    })
  }

  async listSubdomainRuns(page = 1, pageSize = 20, signal?: AbortSignal): Promise<SubdomainRunListResponse> {
    const query = new URLSearchParams({
      limit: String(pageSize),
      offset: String((page - 1) * pageSize),
    })
    return this.request<SubdomainRunListResponse>(`/subdomain-runs?${query.toString()}`, { signal })
  }

  async getSubdomainRun(runId: string, signal?: AbortSignal): Promise<SubdomainRun> {
    return this.request<SubdomainRun>(`/subdomain-runs/${encodeURIComponent(runId)}`, { signal })
  }

  async cancelSubdomainRun(runId: string): Promise<SubdomainRun> {
    return this.request<SubdomainRun>(`/subdomain-runs/${encodeURIComponent(runId)}/cancel`, {
      method: 'POST',
    })
  }

  async getSubdomainResults(
    runId: string,
    limit = 200,
    afterId?: number,
    offset = 0,
    keyword = '',
    view: SubdomainResultView = 'all',
    source = '',
    httpAlive = 'all',
    signal?: AbortSignal,
  ): Promise<SubdomainResultsResponse> {
    const query = new URLSearchParams({
      limit: String(limit),
      offset: String(offset),
    })
    if (afterId !== undefined) query.set('after_id', String(afterId))
    if (keyword.trim()) query.set('keyword', keyword.trim())
    if (view !== 'all') query.set('view', view)
    if (source) query.set('source', source)
    if (httpAlive !== 'all') query.set('http_alive', httpAlive)
    return this.request<SubdomainResultsResponse>(
      `/subdomain-runs/${encodeURIComponent(runId)}/results?${query.toString()}`,
      { signal },
    )
  }

  async getAllSubdomainResults(
    runId: string,
    options: { allowPartial?: boolean } = {},
  ): Promise<SubdomainResultsResponse> {
    const items: SubdomainResultItem[] = []
    let cursor = 0
    let total = 0
    let counts: SubdomainResultCounts = { all: 0, web: 0, wildcard: 0 }
    while (true) {
      const response = await this.getSubdomainResults(runId, 2000, cursor)
      total = response.total
      counts = response.counts
      if (!response.items.length) break
      const next = response.items.reduce((value, item) => Math.max(value, item.id), cursor)
      if (next <= cursor) {
        throw new Error('导出游标未推进，请重新导出以避免结果截断')
      }
      items.push(...response.items)
      cursor = next
      if (response.items.length < 2000 && items.length >= total) break
    }
    if (items.length < total && !options.allowPartial) {
      throw new Error('导出结果尚未完整，请等待任务结束后重试')
    }
    return { run_id: runId, items, total, counts }
  }

  async listIcpDomainRuns(limit = 100, signal?: AbortSignal): Promise<{ items: IcpDomainRun[] }> {
    return this.request<{ items: IcpDomainRun[] }>(`/icp-domain-runs?limit=${limit}`, { signal })
  }

  async getPipeline(kind: IntelKind, id: string, signal?: AbortSignal): Promise<PipelineProgress> {
    return this.request<PipelineProgress>(
      `/${kind}-runs/${encodeURIComponent(id)}/progress`,
      { signal },
    )
  }

  async getSourceCatalog(signal?: AbortSignal): Promise<SourceCatalog> {
    return this.request<SourceCatalog>('/settings/subdomain-sources', { signal })
  }

  async getSourceExecutions(
    runId: string,
    queryOrSignal?:
      | {
          limit?: number
          offset?: number
          status?: string
          source_id?: string
          q?: string
        }
      | AbortSignal,
    maybeSignal?: AbortSignal,
  ): Promise<SourceExecutionsResponse> {
    const isSignal =
      queryOrSignal != null &&
      typeof queryOrSignal === 'object' &&
      'aborted' in queryOrSignal
    const query = isSignal ? {} : (queryOrSignal ?? {})
    const signal = isSignal ? (queryOrSignal as AbortSignal) : maybeSignal
    const params = new URLSearchParams({
      limit: String(query.limit ?? 200),
      offset: String(query.offset ?? 0),
    })
    if (query.status) params.set('status', query.status)
    if (query.source_id) params.set('source_id', query.source_id)
    if (query.q?.trim()) params.set('q', query.q.trim())
    return this.request<SourceExecutionsResponse>(
      `/subdomain-runs/${encodeURIComponent(runId)}/sources?${params.toString()}`,
      { signal },
    )
  }

  async getSettingsOverview(signal?: AbortSignal): Promise<SettingsOverviewResponse> {
    return this.request<SettingsOverviewResponse>('/settings', { signal })
  }

  collectionEventPath(runId: string, relationshipCursor: number, resultCursor: number): string {
    const query = new URLSearchParams({
      relationship_cursor: String(relationshipCursor),
      result_cursor: String(resultCursor),
    })
    return `/collection-runs/${encodeURIComponent(runId)}/events?${query.toString()}`
  }

  subdomainEventPath(runId: string, afterSeq = 0): string {
    return `/subdomain-runs/${encodeURIComponent(runId)}/events?after_seq=${afterSeq}`
  }

  /**
   * Stream SSE events via fetch() + ReadableStream so HttpOnly session cookies
   * and custom headers (Last-Event-ID, X-Requested-With) work seamlessly without
   * EventSource auth limitations.
   */
  async streamSse(
    path: string,
    options: {
      lastEventId?: string
      signal?: AbortSignal
      onOpen?: () => void
      onEvent: (frame: SseEventFrame) => void
    },
  ): Promise<{ lastEventId?: string }> {
    const signal = options.signal
      ? AbortSignal.any([this.signal, options.signal])
      : this.signal
    signal.throwIfAborted()

    const headers: Record<string, string> = {
      Accept: 'text/event-stream',
      'X-Requested-With': 'XMLHttpRequest',
    }
    if (options.lastEventId) {
      headers['Last-Event-ID'] = options.lastEventId
    }

    const response = await fetch(`${this.base}${path}`, {
      method: 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      headers,
      signal,
    })

    signal.throwIfAborted()

    if (response.status === 401) {
      this.dispose()
      this.onUnauthorized?.()
      throw new IcwApiError('登录会话已失效，请重新登录', 401)
    }
    if (!response.ok) {
      throw new IcwApiError(await parseIcwErrorMessage(response), response.status)
    }
    if (!response.body) {
      throw new IcwApiError('实时流响应体不可用', response.status)
    }

    options.onOpen?.()

    const reader = response.body.getReader()
    const decoder = new TextDecoder('utf-8')
    const parser = createSseParser()
    let latestId = options.lastEventId

    const emit = (frames: SseEventFrame[]) => {
      for (const frame of frames) {
        if (frame.id !== undefined) latestId = frame.id
        options.onEvent(frame)
      }
    }

    try {
      while (true) {
        signal.throwIfAborted()
        const { done, value } = await reader.read()
        if (done) {
          emit(parser.feed(decoder.decode()))
          emit(parser.flush())
          break
        }
        emit(parser.feed(decoder.decode(value, { stream: true })))
      }
    } finally {
      try {
        await reader.cancel()
      } catch {
        // Reader may already be closed or aborted.
      }
    }

    return { lastEventId: latestId }
  }
}
