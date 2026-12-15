import { IcwApiClient, IcwApiError, icwErrorText } from './icwApi.js'
import { isHoldingUnknown, isTerminalIcwStatus } from './icwFormatters.js'
import type {
  CollectionDelta,
  CollectionRun,
  IcpRow,
  IntelKind,
  InvestmentRow,
  PipelineProgress,
  QueryResponse,
  SubdomainResultItem,
  SubdomainResultsResponse,
  SubdomainRun,
} from './icwTypes.js'

export const STREAM_RETRY_LIMIT = 3
export const PIPELINE_REFRESH_MS = 4000

export function isGoneStatus(status?: number): boolean {
  return status === 404 || status === 410
}

export function streamRetryDelay(attempt: number): number {
  return Math.min(8000, 1000 * 2 ** Math.max(0, attempt))
}

function investmentKey(row: InvestmentRow): string {
  return [row.parent_name, row.child_name, row.depth, row.holding_percent ?? 'unknown'].join('\0')
}

function icpKey(row: IcpRow): string {
  return [row.unit_name, row.main_licence, row.service_licence, row.domain].join('\0')
}

function mergeRows<T extends { source: string }>(
  current: T[],
  incoming: T[],
  key: (row: T) => string,
): T[] {
  const map = new Map(current.map((row) => [key(row), row]))
  for (const row of incoming) {
    const prior = map.get(key(row))
    const source = [
      ...new Set(
        `${prior?.source ?? ''}、${row.source}`
          .split(/[、,]/)
          .map((item) => item.trim())
          .filter(Boolean),
      ),
    ].join('、')
    map.set(key(row), { ...prior, ...row, source })
  }
  return [...map.values()]
}

export type StreamConnectionState = 'loading' | 'live' | 'reconnecting' | 'ended'

export interface IntelTaskStreamCallbacks {
  onRun: (run: CollectionRun | SubdomainRun) => void
  onQuery: (updater: (prior: QueryResponse | undefined) => QueryResponse | undefined) => void
  onResults: (
    updater: (prior: SubdomainResultsResponse | undefined) => SubdomainResultsResponse | undefined,
  ) => void
  onPipeline: (pipeline: PipelineProgress | undefined) => void
  onConnection: (state: StreamConnectionState) => void
  onError: (error: string | undefined) => void
}

export function startIntelTaskStream(
  icw: IcwApiClient,
  kind: IntelKind,
  id: string,
  callbacks: IntelTaskStreamCallbacks,
  options: {
    pipelineRefreshMs?: number
    retryDelay?: (attempt: number) => number
    isHidden?: () => boolean
  } = {},
): () => void {
  let mounted = true
  let flushTimer: ReturnType<typeof setTimeout> | undefined
  let progressTimer: ReturnType<typeof setInterval> | undefined
  let reconnectTimer: ReturnType<typeof setTimeout> | undefined
  let streamController: AbortController | undefined
  let attempts = 0
  let pipelineBusy = false
  let lastPipelineAt = 0
  let lastEventId: string | undefined
  let terminalReached = false

  const pipelineRefreshMs = options.pipelineRefreshMs ?? PIPELINE_REFRESH_MS
  const getRetryDelay = options.retryDelay ?? streamRetryDelay
  const isHidden = options.isHidden ?? (() => typeof document !== 'undefined' && document.hidden)

  const requestController = new AbortController()
  const pendingResults = new Map<number, SubdomainResultItem>()
  const pendingInvestments: InvestmentRow[] = []
  const pendingIcp: IcpRow[] = []
  const cursors = { relationship: 0, result: 0, seq: 0 }

  let currentRun: CollectionRun | SubdomainRun | undefined

  const updateRun = (next: CollectionRun | SubdomainRun) => {
    if (!mounted) return
    const merged: CollectionRun | SubdomainRun =
      currentRun &&
      'domains' in currentRun &&
      'domains' in next &&
      currentRun.id === next.id &&
      (currentRun.domains?.length ?? 0) > (next.domains?.length ?? 0)
        ? {
            ...next,
            domains: currentRun.domains,
            domain_count:
              next.domain_count ?? currentRun.domain_count ?? currentRun.domains.length,
          }
        : next
    currentRun = merged
    callbacks.onRun(merged)
    callbacks.onQuery((prior) => (prior ? { ...prior, run: merged as CollectionRun } : prior))
  }

  const flush = () => {
    flushTimer = undefined
    if (!mounted) return
    if (pendingResults.size) {
      const incoming = [...pendingResults.values()]
      pendingResults.clear()
      callbacks.onResults((prior) => {
        const map = new Map((prior?.items ?? []).map((row) => [row.id, row]))
        for (const row of incoming) {
          if ((map.get(row.id)?.stream_seq ?? -1) <= row.stream_seq) {
            map.set(row.id, row)
          }
        }
        return {
          run_id: id,
          items: [...map.values()].sort((a, b) => b.id - a.id),
          total: Math.max(prior?.total ?? 0, map.size),
          counts: prior?.counts ?? { all: 0, web: 0, wildcard: 0 },
        }
      })
    }
    if (pendingInvestments.length || pendingIcp.length) {
      const investments = pendingInvestments.splice(0)
      const records = pendingIcp.splice(0)
      callbacks.onQuery((prior) => {
        if (!prior) return prior
        const nextInvestments = mergeRows(prior.investments, investments, investmentKey)
        return {
          ...prior,
          investments: nextInvestments,
          unknown_holding_percent_count: nextInvestments.filter((item) => isHoldingUnknown(item))
            .length,
          icp_records: mergeRows(prior.icp_records, records, icpKey),
        }
      })
    }
  }

  const scheduleFlush = () => {
    flushTimer ??= setTimeout(flush, 80)
  }

  const loadPipeline = async (force = false) => {
    if (!mounted || pipelineBusy) return
    if (!force && Date.now() - lastPipelineAt < pipelineRefreshMs) return
    pipelineBusy = true
    try {
      const next = await icw.getPipeline(kind, id, requestController.signal)
      if (!mounted) return
      callbacks.onPipeline(next)
      lastPipelineAt = Date.now()
    } catch {
      // Keep the last good telemetry snapshot if progress endpoint transiently lags.
    } finally {
      pipelineBusy = false
    }
  }

  const snapshot = async () => {
    if (kind === 'collection') {
      const view = await icw.getQuery(id, requestController.signal)
      if (!mounted) return undefined
      callbacks.onQuery(() => view)
      updateRun(view.run)
      cursors.relationship = view.relationship_cursor
      cursors.result = view.result_cursor
      return { run: view.run }
    }
    const [next, page] = await Promise.all([
      icw.getSubdomainRun(id, requestController.signal),
      icw.getSubdomainResults(id, 20, undefined, 0, '', 'all', '', 'all', requestController.signal),
    ])
    if (!mounted) return undefined
    updateRun(next)
    callbacks.onResults(() => page)
    cursors.seq = Math.max(0, ...page.items.map((row) => row.stream_seq))
    return { run: next }
  }

  const stopTimers = () => {
    if (progressTimer) clearInterval(progressTimer)
    progressTimer = undefined
    if (flushTimer) clearTimeout(flushTimer)
    flushTimer = undefined
    if (reconnectTimer) clearTimeout(reconnectTimer)
    reconnectTimer = undefined
  }

  const calibrate = async () => {
    if (!mounted) return undefined
    terminalReached = true
    streamController?.abort()
    streamController = undefined
    stopTimers()
    flush()
    try {
      const next = await snapshot()
      if (!mounted) return undefined
      await loadPipeline(true)
      callbacks.onError(undefined)
      callbacks.onConnection('ended')
      return next
    } catch (err) {
      if (!mounted || requestController.signal.aborted) return undefined
      if (err instanceof IcwApiError && err.status === 401) return undefined
      if (err instanceof IcwApiError && isGoneStatus(err.status)) {
        callbacks.onError('任务不存在或已被删除，已停止实时同步')
        callbacks.onConnection('ended')
        return undefined
      }
      callbacks.onConnection('reconnecting')
      callbacks.onError(`终态快照尚未校准：${icwErrorText(err)}`)
      return undefined
    }
  }

  const fetchRun = () =>
    kind === 'collection'
      ? icw.getCollectionRun(id, requestController.signal)
      : icw.getSubdomainRun(id, requestController.signal)

  const parseJson = <T,>(raw: string): T | undefined => {
    try {
      return JSON.parse(raw) as T
    } catch {
      callbacks.onError('实时数据格式异常，正在等待下一条增量')
      return undefined
    }
  }

  const openStream = async () => {
    if (!mounted || requestController.signal.aborted || terminalReached) return
    streamController?.abort()
    const localStreamController = new AbortController()
    streamController = localStreamController
    const combinedSignal = AbortSignal.any([requestController.signal, localStreamController.signal])
    const path =
      kind === 'collection'
        ? icw.collectionEventPath(id, cursors.relationship, cursors.result)
        : icw.subdomainEventPath(id, cursors.seq)
    let doneReceived = false

    try {
      const result = await icw.streamSse(path, {
        lastEventId,
        signal: combinedSignal,
        onOpen: () => {
          if (!mounted || terminalReached) return
          attempts = 0
          callbacks.onConnection('live')
          callbacks.onError(undefined)
        },
        onEvent: (frame) => {
          if (!mounted || terminalReached) return
          if (frame.id !== undefined) lastEventId = frame.id
          if (frame.event === 'delta') {
            const delta = parseJson<CollectionDelta>(frame.data)
            if (!delta) return
            callbacks.onError(undefined)
            cursors.relationship = Math.max(cursors.relationship, delta.relationship_cursor ?? 0)
            cursors.result = Math.max(cursors.result, delta.result_cursor ?? 0)
            pendingInvestments.push(...(delta.investments ?? []))
            pendingIcp.push(...(delta.icp_records ?? []))
            scheduleFlush()
          } else if (frame.event === 'result') {
            const row = parseJson<SubdomainResultItem>(frame.data)
            if (!row) return
            callbacks.onError(undefined)
            cursors.seq = Math.max(cursors.seq, row.stream_seq ?? 0)
            const prior = pendingResults.get(row.id)
            if (!prior || prior.stream_seq <= row.stream_seq) {
              pendingResults.set(row.id, row)
            }
            scheduleFlush()
          } else if (frame.event === 'progress') {
            const next = parseJson<CollectionRun | SubdomainRun | PipelineProgress>(frame.data)
            if (!next) return
            callbacks.onError(undefined)
            if ('stages' in next) {
              callbacks.onPipeline(next)
            } else {
              updateRun(next)
              void loadPipeline()
            }
          } else if (frame.event === 'done') {
            doneReceived = true
            terminalReached = true
            void calibrate()
          } else if (frame.event === 'error') {
            const payload = parseJson<{ detail?: string }>(frame.data)
            if (payload?.detail) callbacks.onError(payload.detail)
          }
        },
      })
      if (result.lastEventId !== undefined) lastEventId = result.lastEventId
      if (doneReceived || terminalReached || !mounted || requestController.signal.aborted) return
      // Stream ended cleanly without a done event; verify run status and reconcile.
      const next = await fetchRun()
      if (!mounted || terminalReached) return
      updateRun(next)
      if (isTerminalIcwStatus(next.status)) {
        await calibrate()
        return
      }
      throw new Error('实时流意外中断')
    } catch (err) {
      if (
        !mounted ||
        requestController.signal.aborted ||
        doneReceived ||
        terminalReached ||
        localStreamController.signal.aborted
      ) {
        return
      }
      if (err instanceof IcwApiError && err.status === 401) return
      if (err instanceof IcwApiError && isGoneStatus(err.status)) {
        stopTimers()
        callbacks.onError('任务不存在或已被删除，已停止实时同步')
        callbacks.onConnection('ended')
        return
      }
      callbacks.onConnection('reconnecting')
      try {
        const next = await fetchRun()
        if (!mounted || terminalReached) return
        updateRun(next)
        if (isTerminalIcwStatus(next.status)) {
          await calibrate()
          return
        }
      } catch (nextErr) {
        if (!mounted || requestController.signal.aborted || terminalReached) return
        if (nextErr instanceof IcwApiError && nextErr.status === 401) return
        if (nextErr instanceof IcwApiError && isGoneStatus(nextErr.status)) {
          stopTimers()
          callbacks.onError('任务不存在或已被删除，已停止实时同步')
          callbacks.onConnection('ended')
          return
        }
        callbacks.onError(icwErrorText(nextErr))
      }
      if (attempts >= STREAM_RETRY_LIMIT) {
        stopTimers()
        callbacks.onConnection('reconnecting')
        callbacks.onError('实时连接多次中断，已停止自动重连；请点击刷新或重试。')
        return
      }
      const delay = getRetryDelay(attempts)
      attempts += 1
      reconnectTimer = setTimeout(() => {
        void openStream()
      }, delay)
    }
  }

  const start = async () => {
    const initial = await snapshot()
    if (!mounted || !initial) return
    await loadPipeline(true)
    if (!mounted) return
    if (isTerminalIcwStatus(initial.run.status)) {
      terminalReached = true
      callbacks.onConnection('ended')
      return
    }
    progressTimer = setInterval(() => {
      if (!isHidden()) void loadPipeline()
    }, pipelineRefreshMs)
    void openStream()
  }

  void start().catch((err) => {
    if (!mounted || requestController.signal.aborted) return
    if (err instanceof IcwApiError && err.status === 401) return
    if (err instanceof IcwApiError && isGoneStatus(err.status)) {
      callbacks.onError('任务不存在或已被删除，已停止实时同步')
      callbacks.onConnection('ended')
      return
    }
    callbacks.onError(icwErrorText(err))
    callbacks.onConnection('reconnecting')
  })

  return () => {
    mounted = false
    streamController?.abort()
    requestController.abort()
    stopTimers()
  }
}
