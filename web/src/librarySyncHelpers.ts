import type { LibraryOverviewData, SyncJob, SyncSourceDiff } from './api'

export const SYNC_STAGE_LABELS: Record<string, string> = {
  queued: '排队中',
  fetching: '拉取上游',
  validating: '校验编译',
  compiling_ir: '增量 IR 编译',
  publishing: '原子发布',
  done: '已完成',
  failed: '失败',
}

export const EXECUTION_MODE_META: Record<string, { label: string; color: string }> = {
  'passive-ir': { label: '被动 IR', color: 'green' },
  active: { label: '主动探测', color: 'geekblue' },
  wappalyzer: { label: 'Wappalyzer', color: 'cyan' },
  'catalog-only': { label: '仅目录', color: 'default' },
}

export const SOURCE_DISPLAY_NAMES: Record<string, string> = {
  fingers: 'HTTP 指纹合集（Fingers / Hub / EHole / Goby）',
  wappalyzer: 'Wappalyzer 指纹库',
  'nuclei-templates': 'Nuclei 上游模板目录',
}

export const MAX_SYNC_JOB_POLL_ERRORS = 4

export function syncJobPollDelayMs(consecutiveErrors: number): number {
  if (consecutiveErrors <= 0) return 1500
  return Math.min(12000, 1500 * Math.pow(2, consecutiveErrors))
}

export function evaluateSyncJobPollError(
  error: unknown,
  consecutiveErrors: number,
): { stopPolling: boolean; clearTrackedJob: boolean; reloadOverview: boolean; nextDelayMs: number } {
  const status = typeof error === 'object' && error !== null && 'status' in error ? Number((error as { status: unknown }).status) : 0
  if (status === 404) {
    return { stopPolling: true, clearTrackedJob: true, reloadOverview: true, nextDelayMs: 0 }
  }
  const nextErrors = consecutiveErrors + 1
  if (nextErrors >= MAX_SYNC_JOB_POLL_ERRORS) {
    return { stopPolling: true, clearTrackedJob: true, reloadOverview: true, nextDelayMs: 0 }
  }
  return {
    stopPolling: false,
    clearTrackedJob: false,
    reloadOverview: false,
    nextDelayMs: syncJobPollDelayMs(nextErrors),
  }
}

export function shouldPollSync(overview?: LibraryOverviewData | null, trackedJob?: SyncJob | null): boolean {
  if (trackedJob && trackedJob.status === 'running') return true
  if (overview?.active_sync_job && overview.active_sync_job.status === 'running') return true
  return !!overview?.sources.some(source => source.status === 'updating')
}

export function formatSyncDiffBadges(diff?: SyncSourceDiff | null): { label: string; value: number; tone: 'green' | 'blue' | 'red' | 'amber' | 'neutral' }[] {
  if (!diff) return []
  const badges: { label: string; value: number; tone: 'green' | 'blue' | 'red' | 'amber' | 'neutral' }[] = []
  if (diff.added > 0) badges.push({ label: '新增', value: diff.added, tone: 'green' })
  if (diff.updated > 0) badges.push({ label: '变更', value: diff.updated, tone: 'blue' })
  if (diff.removed > 0) badges.push({ label: '撤回', value: diff.removed, tone: 'neutral' })
  if (diff.preserved_local_edits > 0) badges.push({ label: '保留本地', value: diff.preserved_local_edits, tone: 'amber' })
  if (diff.conflicts > 0) badges.push({ label: '冲突', value: diff.conflicts, tone: 'red' })
  return badges
}

export function computeSyncJobPercent(job?: SyncJob | null): number {
  if (!job || job.total <= 0) return 0
  if (job.status !== 'running') return 100
  const runningCount = Object.values(job.sources || {}).filter(item => item.status === 'running').length
  const fraction = (job.done + runningCount * 0.45) / job.total
  return Math.max(8, Math.min(95, Math.round(fraction * 100)))
}

export function executionModeInfo(mode?: string, capabilities?: string[], engine?: string, catalogOnly?: boolean): { label: string; color: string } {
  if (mode && EXECUTION_MODE_META[mode]) return EXECUTION_MODE_META[mode]
  if (catalogOnly) return EXECUTION_MODE_META['catalog-only']
  if (engine === 'httpx-cff') return EXECUTION_MODE_META.wappalyzer
  if (capabilities?.includes('http_active') || engine === 'nuclei') return EXECUTION_MODE_META.active
  return EXECUTION_MODE_META['passive-ir']
}
