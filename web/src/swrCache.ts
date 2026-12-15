export interface SwrEntry<T = unknown> {
  data: T
  at: number
}

export interface SwrPeekResult<T> {
  data: T
  fresh: boolean
  ageMs: number
}

interface InFlightRecord<T = unknown> {
  key: string
  promise: Promise<T>
  controller: AbortController
  refs: number
  invalidated: boolean
  globalEpoch: number
  keyEpoch: number
}

export interface SwrFetchOptions<T> {
  ttlMs?: number
  staleMs?: number
  force?: boolean
  signal?: AbortSignal
  onRevalidate?: (data: T) => void
}

function createAbortError(reason?: unknown): Error {
  if (reason instanceof Error && reason.name === 'AbortError') return reason
  const err = new Error('The operation was aborted.')
  err.name = 'AbortError'
  return err
}

function raceWithSignal<T>(promise: Promise<T>, signal?: AbortSignal, onCancel?: () => void): Promise<T> {
  if (!signal) return promise
  if (signal.aborted) {
    onCancel?.()
    return Promise.reject(createAbortError(signal.reason))
  }
  return new Promise<T>((resolve, reject) => {
    let settled = false
    const onAbort = () => {
      if (settled) return
      settled = true
      onCancel?.()
      reject(createAbortError(signal.reason))
    }
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(
      (value) => {
        if (settled) return
        settled = true
        signal.removeEventListener('abort', onAbort)
        resolve(value)
      },
      (err) => {
        if (settled) return
        settled = true
        signal.removeEventListener('abort', onAbort)
        reject(err)
      },
    )
  })
}

/**
 * Bounded in-memory SWR + in-flight request deduplication cache.
 * - Concurrent callers for the same key share a single underlying fetch.
 * - Individual caller AbortSignals detach without cancelling other waiters;
 *   only when all waiters abort is the underlying fetch aborted.
 * - Errors are never cached.
 */
export class SwrCache {
  private readonly entries = new Map<string, SwrEntry>()
  private readonly inflight = new Map<string, InFlightRecord>()
  private readonly activeRecords = new Set<InFlightRecord>()
  private readonly keyEpochs = new Map<string, number>()
  private globalEpoch = 0

  constructor(private readonly maxEntries = 160) {}

  private getKeyEpoch(key: string): number {
    return this.keyEpochs.get(key) ?? 0
  }

  private bumpKeyEpoch(key: string): number {
    const next = this.getKeyEpoch(key) + 1
    this.keyEpochs.set(key, next)
    return next
  }

  private hasActiveRecordForKey(key: string): boolean {
    for (const record of this.activeRecords) {
      if (record.key === key) return true
    }
    return false
  }

  get size() {
    return this.entries.size
  }

  get inFlightCount() {
    return this.inflight.size
  }

  peek<T>(key: string, ttlMs = 8_000, staleMs = 60_000, now = Date.now()): SwrPeekResult<T> | undefined {
    const entry = this.entries.get(key) as SwrEntry<T> | undefined
    if (!entry) return undefined
    const ageMs = Math.max(0, now - entry.at)
    if (ageMs > staleMs) {
      this.entries.delete(key)
      return undefined
    }
    // Refresh LRU order on read
    this.entries.delete(key)
    this.entries.set(key, entry)
    return {
      data: entry.data,
      fresh: ageMs <= ttlMs,
      ageMs,
    }
  }

  set<T>(key: string, data: T, now = Date.now()): void {
    this.entries.delete(key)
    this.entries.set(key, { data, at: now })
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next().value
      if (oldest === undefined) break
      this.entries.delete(oldest)
    }
  }

  invalidate(matcher?: string | RegExp | ((key: string) => boolean)): void {
    if (!matcher) {
      this.globalEpoch += 1
      this.entries.clear()
      this.inflight.clear()
      this.keyEpochs.clear()
      for (const record of this.activeRecords) {
        record.invalidated = true
      }
      return
    }
    const matches = (key: string) =>
      typeof matcher === 'string'
        ? key.startsWith(matcher)
        : matcher instanceof RegExp
          ? matcher.test(key)
          : matcher(key)

    const matchedKeys = new Set<string>()
    for (const key of this.entries.keys()) {
      if (matches(key)) matchedKeys.add(key)
    }
    for (const key of this.inflight.keys()) {
      if (matches(key)) matchedKeys.add(key)
    }
    for (const record of this.activeRecords) {
      if (matches(record.key)) {
        record.invalidated = true
        matchedKeys.add(record.key)
      }
    }
    for (const key of matchedKeys) {
      this.entries.delete(key)
      this.inflight.delete(key)
      this.bumpKeyEpoch(key)
    }
  }

  clear(): void {
    this.globalEpoch += 1
    this.entries.clear()
    this.keyEpochs.clear()
    for (const record of this.activeRecords) {
      record.invalidated = true
      record.controller.abort()
    }
    this.inflight.clear()
  }

  /**
   * Deduplicates concurrent fetches for `key`. Uses ref-counted caller signals
   * so one caller aborting does not cancel sibling callers.
   */
  dedupe<T>(
    key: string,
    fetcher: (signal: AbortSignal) => Promise<T>,
    options: { signal?: AbortSignal; cacheResult?: boolean; force?: boolean } = {},
  ): Promise<T> {
    if (options.signal?.aborted) {
      return Promise.reject(createAbortError(options.signal.reason))
    }

    let record = !options.force ? (this.inflight.get(key) as InFlightRecord<T> | undefined) : undefined
    if (!record) {
      if (options.force) {
        this.bumpKeyEpoch(key)
        for (const active of this.activeRecords) {
          if (active.key === key) {
            active.invalidated = true
          }
        }
      }
      const controller = new AbortController()
      const startGlobalEpoch = this.globalEpoch
      const startKeyEpoch = this.getKeyEpoch(key)
      let rawPromise: Promise<T>
      try {
        rawPromise = Promise.resolve(fetcher(controller.signal))
      } catch (err) {
        rawPromise = Promise.reject(err)
      }
      const newRecord: InFlightRecord<T> = {
        key,
        promise: undefined as unknown as Promise<T>,
        controller,
        refs: 0,
        invalidated: false,
        globalEpoch: startGlobalEpoch,
        keyEpoch: startKeyEpoch,
      }
      this.activeRecords.add(newRecord)
      newRecord.promise = rawPromise
        .then((value) => {
          if (
            options.cacheResult !== false &&
            !controller.signal.aborted &&
            !newRecord.invalidated &&
            newRecord.globalEpoch === this.globalEpoch &&
            newRecord.keyEpoch === this.getKeyEpoch(key)
          ) {
            this.set(key, value)
          }
          return value
        })
        .finally(() => {
          this.activeRecords.delete(newRecord)
          if (this.inflight.get(key) === newRecord) {
            this.inflight.delete(key)
          }
          if (!this.hasActiveRecordForKey(key)) {
            this.keyEpochs.delete(key)
          }
        })
      record = newRecord
      this.inflight.set(key, record)
    }

    record.refs += 1
    let released = false
    const release = () => {
      if (released) return
      released = true
      record.refs = Math.max(0, record.refs - 1)
      if (record.refs === 0) {
        record.controller.abort()
        if (this.inflight.get(key) === record) {
          this.inflight.delete(key)
        }
      }
    }

    const wrapped = raceWithSignal(record.promise, options.signal, release)
    return wrapped.finally(() => {
      if (!released) {
        released = true
        record.refs = Math.max(0, record.refs - 1)
      }
    })
  }

  async fetch<T>(
    key: string,
    fetcher: (signal: AbortSignal) => Promise<T>,
    options: SwrFetchOptions<T> = {},
  ): Promise<T> {
    const ttlMs = options.ttlMs ?? 8_000
    const staleMs = options.staleMs ?? 60_000

    if (options.signal?.aborted) {
      throw createAbortError(options.signal.reason)
    }

    if (!options.force) {
      const hit = this.peek<T>(key, ttlMs, staleMs)
      if (hit) {
        if (!hit.fresh) {
          void this.dedupe(key, fetcher)
            .then((freshData) => {
              options.onRevalidate?.(freshData)
            })
            .catch(() => undefined)
        }
        return hit.data
      }
    }

    return this.dedupe(key, fetcher, {
      signal: options.signal,
      cacheResult: true,
      force: options.force,
    })
  }
}
