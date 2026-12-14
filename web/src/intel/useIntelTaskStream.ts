import { useEffect, useState } from 'react'
import { IcwApiClient } from './icwApi'
import {
  startIntelTaskStream,
  type StreamConnectionState,
} from './intelStreamRunner'
import type {
  CollectionRun,
  IntelKind,
  PipelineProgress,
  QueryResponse,
  SubdomainResultsResponse,
  SubdomainRun,
} from './icwTypes'

export {
  PIPELINE_REFRESH_MS,
  STREAM_RETRY_LIMIT,
  isGoneStatus,
  streamRetryDelay,
  type StreamConnectionState,
} from './intelStreamRunner'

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

    setRun(undefined)
    setQuery(undefined)
    setResults(undefined)
    setPipeline(undefined)
    setError(undefined)
    setConnection('loading')

    return startIntelTaskStream(icw, kind, id, {
      onRun: setRun,
      onQuery: setQuery,
      onResults: setResults,
      onPipeline: setPipeline,
      onConnection: setConnection,
      onError: setError,
    })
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
