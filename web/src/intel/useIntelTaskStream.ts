import { useEffect, useState } from 'react'
import { IcwApiClient, IcwApiError, icwErrorText } from './icwApi'
import { isHoldingUnknown, isTerminalIcwStatus } from './icwFormatters'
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
} from './icwTypes'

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

export function useIntelTaskStream(icw: IcwApiClient, kind: IntelKind, id: string, active = true) {
  const [run, setRun] = useState<CollectionRun | SubdomainRun>()
  const [query, setQuery] = useState<QueryResponse>()
  const [results, setResults] = useState<SubdomainResultsResponse>()
  const [pipeline, setPipeline] = useState<PipelineProgress>()
  const [connection, setConnection] = useState<StreamConnectionState>('loading')
  const [error, setError] = useState<string>()
  const [version, setVersion] = useState(0)

  useEffect(() => {
    if (!id) {
      setRun(undefined)
      setQuery(undefined)
      setResults(undefined)
      setPipeline(undefined)
      setError(undefined)
      setConnection('ended')
      return
    }
    if (!active) return

    let mounted = true
    let flushTimer: ReturnType<typeof setTimeout> | undefined
    let progressTimer: ReturnType<typeof setInterval> | undefined
    let reconnectTimer: ReturnType<typeof setTimeout> | undefined
    let streamController: AbortController | undefined
    let attempts = 0
    let pipelineBusy = false
    let lastPipelineAt = 0
    let lastEventId: string | undefined

    const requestController = new AbortController()
    const pendingResults = new Map<number, SubdomainResultItem>()
    const pendingInvestments: InvestmentRow[] = []
    const pendingIcp: IcpRow[] = []
    const cursors = { relationship: 0, result: 0, seq: 0 }

    setRun(undefined)
    setQuery(undefined)
    setResults(undefined)
    setPipeline(undefined)
    setError(undefined)
    setConnection('loading')

    const updateRun = (next: CollectionRun | SubdomainRun) => {
      if (!mounted) return
      setRun(next)
      setQuery((prior) => (prior ? { ...prior, run: next as CollectionRun } : prior))
    }

    const flush = () => {
      flushTimer = undefined
      if (!mounted) return
      if (pendingResults.size) {
        const incoming = [...pendingResults.values()]
        pendingResults.clear()
        setResults((prior) => {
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
        setQuery((prior) => {
          if (!prior) return prior
          const nextInvestments = mergeRows(prior.investments, investments, investmentKey)
          return {
            ...prior,
            investments: nextInvestments,
            unknown_holding_percent_count: nextInvestments.filter((item) =>
              isHoldingUnknown(item),
            ).length,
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
      if (!force && Date.now() - lastPipelineAt < PIPELINE_REFRESH_MS) return
      pipelineBusy = true
      try {
        const next = await icw.getPipeline(kind, id, requestController.signal)
        if (!mounted) return
        setPipeline(next)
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
        setQuery(view)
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
      setResults(page)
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
      streamController?.abort()
      streamController = undefined
      stopTimers()
      flush()
      try {
        const next = await snapshot()
        if (!mounted) return undefined
        await loadPipeline(true)
        setError(undefined)
        setConnection('ended')
        return next
      } catch (err) {
        if (mounted) {
          setConnection('reconnecting')
          setError(`终态快照尚未校准：${icwErrorText(err)}`)
        }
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
        setError('实时数据格式异常，正在等待下一条增量')
        return undefined
      }
    }

    const openStream = async () => {
      if (!mounted || requestController.signal.aborted) return
      streamController?.abort()
      streamController = new AbortController()
      const combinedSignal = AbortSignal.any([requestController.signal, streamController.signal])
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
            if (!mounted) return
            attempts = 0
            setConnection('live')
            setError(undefined)
          },
          onEvent: (frame) => {
            if (!mounted) return
            if (frame.id !== undefined) lastEventId = frame.id
            if (frame.event === 'delta') {
              const delta = parseJson<CollectionDelta>(frame.data)
              if (!delta) return
              setError(undefined)
              cursors.relationship = Math.max(cursors.relationship, delta.relationship_cursor ?? 0)
              cursors.result = Math.max(cursors.result, delta.result_cursor ?? 0)
              pendingInvestments.push(...(delta.investments ?? []))
              pendingIcp.push(...(delta.icp_records ?? []))
              scheduleFlush()
            } else if (frame.event === 'result') {
              const row = parseJson<SubdomainResultItem>(frame.data)
              if (!row) return
              setError(undefined)
              cursors.seq = Math.max(cursors.seq, row.stream_seq ?? 0)
              const prior = pendingResults.get(row.id)
              if (!prior || prior.stream_seq <= row.stream_seq) {
                pendingResults.set(row.id, row)
              }
              scheduleFlush()
            } else if (frame.event === 'progress') {
              const next = parseJson<CollectionRun | SubdomainRun | PipelineProgress>(frame.data)
              if (!next) return
              setError(undefined)
              if ('stages' in next) {
                setPipeline(next)
              } else {
                updateRun(next)
                void loadPipeline()
              }
            } else if (frame.event === 'done') {
              doneReceived = true
              void calibrate()
            } else if (frame.event === 'error') {
              const payload = parseJson<{ detail?: string }>(frame.data)
              if (payload?.detail) setError(payload.detail)
            }
          },
        })
        if (result.lastEventId !== undefined) lastEventId = result.lastEventId
        if (doneReceived || !mounted || requestController.signal.aborted) return
        // Stream ended cleanly without a done event; verify run status and reconcile.
        const next = await fetchRun()
        if (!mounted) return
        updateRun(next)
        if (isTerminalIcwStatus(next.status)) {
          await calibrate()
          return
        }
        throw new Error('实时流意外中断')
      } catch (err) {
        if (!mounted || requestController.signal.aborted) return
        if (err instanceof IcwApiError && err.status === 401) return
        if (err instanceof IcwApiError && isGoneStatus(err.status)) {
          stopTimers()
          setError('任务不存在或已被删除，已停止实时同步')
          setConnection('ended')
          return
        }
        setConnection('reconnecting')
        try {
          const next = await fetchRun()
          if (!mounted) return
          updateRun(next)
          if (isTerminalIcwStatus(next.status)) {
            await calibrate()
            return
          }
        } catch (nextErr) {
          if (!mounted || requestController.signal.aborted) return
          if (nextErr instanceof IcwApiError && nextErr.status === 401) return
          if (nextErr instanceof IcwApiError && isGoneStatus(nextErr.status)) {
            stopTimers()
            setError('任务不存在或已被删除，已停止实时同步')
            setConnection('ended')
            return
          }
          setError(icwErrorText(nextErr))
        }
        if (attempts >= STREAM_RETRY_LIMIT) {
          stopTimers()
          setConnection('reconnecting')
          setError('实时连接多次中断，已停止自动重连；请点击刷新或重试。')
          return
        }
        const delay = streamRetryDelay(attempts)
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
        setConnection('ended')
        return
      }
      progressTimer = setInterval(() => {
        if (!document.hidden) void loadPipeline()
      }, PIPELINE_REFRESH_MS)
      void openStream()
    }

    void start().catch((err) => {
      if (!mounted || requestController.signal.aborted) return
      if (err instanceof IcwApiError && err.status === 401) return
      setError(icwErrorText(err))
      setConnection('reconnecting')
    })

    return () => {
      mounted = false
      streamController?.abort()
      requestController.abort()
      stopTimers()
    }
  }, [icw, kind, id, active, version])

  return {
    run,
    query,
    results,
    pipeline,
    connection,
    error,
    reload: () => setVersion((value) => value + 1),
  }
}
