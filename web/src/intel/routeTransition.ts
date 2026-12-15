import type { AppRoute } from './route.js'

export type RouteTransitionKind = 'none' | 'module' | 'forward' | 'back'

export function getRouteDetailKey(route: AppRoute): string {
  if (route.page === 'icp' && route.intelId) return `icp:${route.intelId}`
  if (route.page === 'subdomain' && route.intelId) return `subdomain:${route.intelId}`
  if (route.page === 'scans' && route.runId) return `scans:${route.runId}`
  return ''
}

/**
 * Classifies route transitions to drive directional GPU-composited motion:
 * - Switching top-level sidebar modules -> `module` (160ms fade-slide-up)
 * - Drilling from list into detail (`#icp -> #icp/<id>`, etc.) -> `forward` (180ms slide-left)
 * - Returning from detail to list -> `back` (160ms slide-right)
 * - Same-view query/tab changes or initial F5 render -> `none`
 */
export function classifyRouteTransition(prev: AppRoute, next: AppRoute): RouteTransitionKind {
  if (prev.page !== next.page) {
    return 'module'
  }
  const prevDetail = getRouteDetailKey(prev)
  const nextDetail = getRouteDetailKey(next)
  if (!prevDetail && nextDetail) return 'forward'
  if (prevDetail && !nextDetail) return 'back'
  if (prevDetail && nextDetail && prevDetail !== nextDetail) return 'forward'
  return 'none'
}

export function transitionClassName(kind: RouteTransitionKind): string {
  if (kind === 'module') return 'motion-enter-module'
  if (kind === 'forward') return 'motion-enter-forward'
  if (kind === 'back') return 'motion-enter-back'
  return ''
}

export const PRELOAD_RELOAD_KEY = 'shen-scan:vite-preload-reloaded-at'
export const PRELOAD_RELOAD_WINDOW_MS = 30_000

/**
 * Decides whether a `vite:preloadError` event should trigger a single reload
 * within the 30s anti-loop window.
 */
export function shouldReloadOnPreloadError(
  storage: Pick<Storage, 'getItem' | 'setItem'> | null | undefined,
  now = Date.now(),
  windowMs = PRELOAD_RELOAD_WINDOW_MS,
): boolean {
  if (!storage) return false
  try {
    const raw = storage.getItem(PRELOAD_RELOAD_KEY)
    const last = raw ? Number(raw) : 0
    if (Number.isFinite(last) && last > 0 && now - last < windowMs) {
      return false
    }
    storage.setItem(PRELOAD_RELOAD_KEY, String(now))
    return true
  } catch {
    return false
  }
}
