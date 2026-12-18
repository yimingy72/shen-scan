import { SwrCache, type SwrFetchOptions, type SwrPeekResult } from '../../swrCache.js'
import type { OverviewResponse } from '../icwTypes.js'
import type {
  HunterBalance,
  HunterQuery,
  HunterQueryList,
  HunterQueryRunResponse,
  HunterQueryValues,
  InfraSettingsResponse,
  ManualProxy,
  ManualProxyImportResponse,
  ManualProxyProbeAllParams,
  ManualProxyRequest,
  ManualProxyTestResponse,
  ProxyInventoryMode,
  ProxyInventoryResult,
  ProxyInventoryStatus,
  ProxyPoolCleanupScope,
  ProxyPoolManualResponse,
  ProxyPoolNode,
  ProxyPoolNodeList,
  ProxyPoolNodeTestResponse,
  ProxyPoolProbeResponse,
  ProxyPoolQueryParams,
  ProxyPoolSettings,
  ProxyPoolSettingsUpdate,
  ProxyPoolSummary,
  ProxyProbeAllParams,
  ProxyProbeStatus,
  ProxySource,
  ProxySourceEnqueueResponse,
  ProxySourceRun,
  SubdomainSourceBatchTestResponse,
  SubdomainSourceCatalog,
  SubdomainSourceItem,
  SubdomainSourcePatch,
  SubdomainSourceTestRequest,
  SourceTestResult,
} from './infraTypes.js'

export class InfraApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
    readonly retryable?: boolean,
    readonly retryAfterMs?: number | null,
  ) {
    super(message)
    this.name = 'InfraApiError'
  }
}

export const REVISION_CONFLICT_MESSAGE =
  '配置已被其他会话更新，已刷新最新版本，请核对后重新保存'

export function isRevisionConflictError(error: unknown): boolean {
  if (!(error instanceof InfraApiError)) return false
  if (error.status === 412) return true
  if (error.status === 409 && (!error.code || error.code === 'REVISION_CONFLICT')) {
    return true
  }
  return error.code === 'REVISION_CONFLICT'
}

export function isIcwUnavailableError(error: unknown): boolean {
  return error instanceof InfraApiError && (error.status === 503 || error.status === 502)
}

export function sanitizeProxyError(text: string): string {
  return String(text || '').replace(
    /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/@\s]+):([^/@\s]*)@/g,
    '$1$2:***@',
  )
}

export async function parseInfraError(response: Response): Promise<{
  message: string
  code?: string
  retryable?: boolean
  retryAfterMs?: number | null
}> {
  const retryHeader = response.headers?.get?.('Retry-After')
  const retryHeaderMs =
    retryHeader && /^\d+(\.\d+)?$/.test(retryHeader.trim())
      ? Math.ceil(Number(retryHeader.trim()) * 1000)
      : null

  const rawText = await response.text().catch(() => '')
  if (rawText) {
    try {
      const parsed = JSON.parse(rawText) as {
        detail?: unknown
        error?:
          | {
              code?: string
              message?: string
              retryable?: boolean
              retry_after_ms?: number | null
            }
          | string
      }
      if (parsed.error && typeof parsed.error === 'object') {
        const msg = parsed.error.message || (typeof parsed.detail === 'string' ? parsed.detail : '')
        if (msg) {
          return {
            message: sanitizeProxyError(msg),
            code: parsed.error.code,
            retryable: parsed.error.retryable,
            retryAfterMs: parsed.error.retry_after_ms ?? retryHeaderMs,
          }
        }
      }
      if (typeof parsed.error === 'string' && parsed.error) {
        return { message: sanitizeProxyError(parsed.error), retryAfterMs: retryHeaderMs }
      }
      if (typeof parsed.detail === 'string' && parsed.detail) {
        return { message: sanitizeProxyError(parsed.detail), retryAfterMs: retryHeaderMs }
      }
      if (Array.isArray(parsed.detail)) {
        const items = parsed.detail
          .map((item) =>
            typeof item === 'object' && item && 'msg' in item
              ? String((item as { msg: unknown }).msg)
              : '请求字段格式无效',
          )
          .filter(Boolean)
        if (items.length) {
          return {
            message: sanitizeProxyError(items.join('；')),
            code: 'VALIDATION_ERROR',
            retryAfterMs: retryHeaderMs,
          }
        }
      }
    } catch {
      // Non-JSON error body: fall back to safe HTTP status message to avoid
      // reflecting unexpected raw HTML or upstream payload fragments.
    }
  }

  if (response.status === 401) {
    return { message: '登录会话已失效，请重新登录', code: 'UNAUTHORIZED' }
  }
  if (response.status === 412 || response.status === 409) {
    return {
      message: REVISION_CONFLICT_MESSAGE,
      code: 'REVISION_CONFLICT',
      retryable: true,
    }
  }
  if (response.status === 503) {
    return {
      message: '信息收集服务当前不可用或正在重启',
      code: 'SERVICE_UNAVAILABLE',
      retryable: true,
    }
  }
  return {
    message: `请求失败（HTTP ${response.status}）`,
    retryAfterMs: retryHeaderMs,
  }
}

export function infraErrorText(error: unknown): string {
  if (error instanceof InfraApiError) return error.message
  if (error instanceof Error && error.message) return sanitizeProxyError(error.message)
  return '请求失败，请稍后重试'
}

export function hostForUrl(host: string): string {
  const trimmed = String(host || '').trim()
  return trimmed.includes(':') && !trimmed.startsWith('[') ? `[${trimmed}]` : trimmed
}

/**
 * Masks any embedded password in a proxy URL while keeping scheme, username
 * (if present), host, and port readable for operators.
 */
export function maskProxyUrlCredentials(rawUrl: string): string {
  const trimmed = String(rawUrl || '').trim()
  if (!trimmed) return ''

  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//)
  const schemePrefix = schemeMatch ? `${schemeMatch[1].toLowerCase()}://` : ''

  try {
    const parsed = new URL(hasScheme ? trimmed : `http://${trimmed}`)
    const portSuffix = parsed.port ? `:${parsed.port}` : ''
    const hostPart = `${parsed.hostname}${portSuffix}`
    if (parsed.username || parsed.password) {
      const user = decodeURIComponent(parsed.username || '')
      const maskedAuth = parsed.password ? `${user}:***` : user
      return `${schemePrefix}${maskedAuth}@${hostPart}`
    }
    return `${schemePrefix}${hostPart}`
  } catch {
    return trimmed.replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)?([^/@\s]+):([^/@\s]*)@/g, '$1$2:***@')
  }
}

export function formatManualProxyDisplayUrl(
  node: Pick<ManualProxy, 'scheme' | 'host' | 'port' | 'username' | 'has_password'>,
  includeScheme = true,
): string {
  const hostPort = `${hostForUrl(node.host)}:${node.port}`
  const user = (node.username || '').trim()
  const auth = user
    ? node.has_password
      ? `${user}:***@`
      : `${user}@`
    : node.has_password
      ? ':***@'
      : ''
  return includeScheme ? `${node.scheme}://${auth}${hostPort}` : `${auth}${hostPort}`
}

export interface ParsedProxyBatchPreview {
  valid: number
  duplicates: number
  invalid: number
  hasSocks4: boolean
  error?: string
}

export function parseProxyBatchInput(content: string): ParsedProxyBatchPreview {
  const trimmed = String(content || '').trim()
  if (!trimmed) {
    return { valid: 0, duplicates: 0, invalid: 0, hasSocks4: false }
  }
  let lines: string[] = []
  try {
    if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
      const parsed = JSON.parse(trimmed) as
        | unknown[]
        | { proxies?: unknown[]; items?: unknown[] }
      const items = Array.isArray(parsed) ? parsed : (parsed.proxies ?? parsed.items)
      if (!Array.isArray(items)) {
        return {
          valid: 0,
          duplicates: 0,
          invalid: 1,
          hasSocks4: false,
          error: 'JSON 应为代理字符串数组，或包含 proxies / items 字段的对象',
        }
      }
      lines = items.map((item) => {
        if (typeof item === 'string') return item.trim()
        if (item && typeof item === 'object') {
          const obj = item as { proxy_url?: unknown; url?: unknown }
          return String(obj.proxy_url ?? obj.url ?? '').trim()
        }
        return ''
      })
    } else {
      lines = trimmed
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line && !line.startsWith('#'))
    }
  } catch {
    return {
      valid: 0,
      duplicates: 0,
      invalid: 1,
      hasSocks4: false,
      error: 'JSON 格式无效，请检查括号与引号',
    }
  }

  let invalid = 0
  let duplicates = 0
  let hasSocks4 = false
  const seen = new Set<string>()
  for (const line of lines) {
    try {
      const normalized = line.includes('://') ? line : `http://${line}`
      const url = new URL(normalized)
      if (
        !['http:', 'https:', 'socks4:', 'socks5:', 'socks5h:'].includes(url.protocol) ||
        !url.hostname ||
        url.search ||
        url.hash ||
        !(url.port || /:\d+\/?$/.test(line)) ||
        (url.pathname !== '/' && url.pathname !== '')
      ) {
        throw new Error('invalid proxy url')
      }
      if (url.protocol === 'socks4:') hasSocks4 = true
      if (seen.has(url.href)) duplicates += 1
      else seen.add(url.href)
    } catch {
      invalid += 1
    }
  }
  return { valid: seen.size, duplicates, invalid, hasSocks4 }
}

export interface ManualProxyEditDraft {
  scheme: ManualProxy['scheme']
  host: string
  port: number
  region_hint: ManualProxy['region_hint']
  username: string
  password: string
  enabled: boolean
  mode: 'keep' | 'replace'
}

export type ManualProxyEditPlan =
  | { action: 'toggle'; clearsPassword: false }
  | { action: 'update'; body: ManualProxyRequest; clearsPassword: boolean }

export function planManualProxyEdit(
  node: Pick<
    ManualProxy,
    'scheme' | 'host' | 'port' | 'region_hint' | 'username' | 'has_password' | 'enabled'
  >,
  draft: ManualProxyEditDraft,
): ManualProxyEditPlan {
  const keepCredentials = draft.mode === 'keep' && node.has_password
  const addressChanged =
    draft.scheme !== node.scheme ||
    draft.host.trim() !== node.host ||
    Number(draft.port) !== node.port ||
    draft.region_hint !== (node.region_hint || 'unknown') ||
    (keepCredentials ? false : draft.username.trim() !== (node.username || ''))

  if (keepCredentials && !addressChanged && draft.enabled !== node.enabled) {
    return { action: 'toggle', clearsPassword: false }
  }

  const trimmedUser = draft.username.trim()
  const auth = trimmedUser
    ? keepCredentials
      ? `${encodeURIComponent(trimmedUser)}@`
      : `${encodeURIComponent(trimmedUser)}${
          draft.password ? `:${encodeURIComponent(draft.password)}` : ''
        }@`
    : draft.password
      ? `:${encodeURIComponent(draft.password)}@`
      : ''
  const proxyUrl = `${draft.scheme}://${auth}${hostForUrl(draft.host.trim())}:${Number(draft.port)}`

  if (keepCredentials) {
    return {
      action: 'update',
      body: {
        proxy_url: proxyUrl,
        enabled: draft.enabled,
        region_hint: draft.region_hint,
        keep_password: true,
      },
      clearsPassword: false,
    }
  }

  const clearsPassword = Boolean(node.has_password && !draft.password)
  return {
    action: 'update',
    body: clearsPassword
      ? {
          proxy_url: proxyUrl,
          enabled: draft.enabled,
          region_hint: draft.region_hint,
          clear_password: true,
        }
      : {
          proxy_url: proxyUrl,
          enabled: draft.enabled,
          region_hint: draft.region_hint,
        },
    clearsPassword,
  }
}

export type ProbeOutcome = 'ok' | 'cooling' | 'failed'

export function classifyProbeOutcome(status?: number): ProbeOutcome {
  return status === 429 || status === 409 ? 'cooling' : 'failed'
}

export function cooldownSecondsFromMessage(text: string): number | undefined {
  const match = String(text || '').match(/(\d+(?:\.\d+)?)\s*(?:秒|s\b)/i)
  return match ? Math.ceil(Number(match[1])) : undefined
}

export function summarizeProxyImport(
  result: Pick<
    ManualProxyImportResponse,
    'added' | 'duplicates' | 'invalid' | 'failed' | 'deferred_cooldown'
  >,
  probed: boolean,
): {
  addedThrough: number | null
  coolingKept: number | null
  skipped: number
} {
  const deferred = Math.max(0, result.deferred_cooldown ?? 0)
  const probedByServer = probed || deferred > 0
  return {
    addedThrough: probedByServer ? Math.max(0, result.added - deferred) : null,
    coolingKept: probedByServer ? deferred : null,
    skipped: result.duplicates + result.invalid + (result.failed ?? 0),
  }
}

export const PROXY_SOURCE_LABELS: Record<string, string> = {
  hunter: 'Hunter 精准代理',
  maximilianfeix: '全网免费代理聚合',
  manual: '手动加入池',
}

export const PROXY_SOURCE_STATUS_META: Record<
  string,
  { label: string; color: 'success' | 'warning' | 'error' | 'processing' | 'default' }
> = {
  succeeded: { label: '成功', color: 'success' },
  partial: { label: '部分完成', color: 'warning' },
  failed: { label: '失败', color: 'error' },
  blocked: { label: '已拦截 / 已跳过', color: 'warning' },
  running: { label: '运行中', color: 'processing' },
  queued: { label: '排队中', color: 'default' },
  done: { label: '完成', color: 'success' },
}

export const PROXY_SKIPPED_REASON_LABELS: Record<string, string> = {
  automatic_budget_disabled: '每日积分上限为 0',
  no_enabled_queries: '未启用 Hunter 检索规则',
  source_cooldown: '冷却中',
  source_disabled: '渠道已停用',
  daily_budget_exhausted: '当日积分预算已用尽',
  no_hunter_key: '未配置 Hunter Key',
  query_not_due: '未到规则刷新间隔',
  blocked_or_rate_limited: '出口受阻或触发限流',
  bootstrap_direct_disabled: '池空且未开启冷启动直连',
}

export function proxySourceStatusMeta(status?: string | null): {
  label: string
  color: 'success' | 'warning' | 'error' | 'processing' | 'default'
} {
  if (!status) return { label: '暂无记录', color: 'default' }
  return PROXY_SOURCE_STATUS_META[status] || { label: status, color: 'default' }
}

export function formatProxySkippedReasons(
  reasons?: string[] | null,
  fallbackError?: string | null,
): string {
  const mapped: string[] = []
  for (const item of reasons || []) {
    const code = String(item || '').trim()
    if (!code) continue
    const label = PROXY_SKIPPED_REASON_LABELS[code] || code
    if (!mapped.includes(label)) mapped.push(label)
  }
  if (mapped.length) return mapped.join('；')
  return sanitizeProxyError(String(fallbackError || '').trim())
}

export function proxySourceReasonSummary(
  source: Pick<ProxySource, 'last_error' | 'status_note' | 'stats'>,
): string {
  const explicit =
    source.stats?.reason_message ||
    source.stats?.error ||
    source.last_error ||
    ''
  if (explicit.trim()) return sanitizeProxyError(explicit.trim())
  const skipped = formatProxySkippedReasons(source.stats?.skipped_reasons)
  if (skipped) return skipped
  return ''
}

export function proxyRunReasonSummary(
  run: Pick<ProxySourceRun, 'error' | 'reason_message' | 'skipped_reasons' | 'summary'>,
): string {
  const explicit =
    run.reason_message ||
    run.summary?.reason_message ||
    run.error ||
    run.summary?.error ||
    ''
  if (explicit.trim()) return sanitizeProxyError(explicit.trim())
  return formatProxySkippedReasons(run.skipped_reasons ?? run.summary?.skipped_reasons)
}

export function proxySourceLabel(id?: string | null): string {
  return (id && PROXY_SOURCE_LABELS[id]) || id || '来源未记录'
}

export function regionLabel(region?: string | null): string {
  if (region === 'cn') return '中国大陆'
  if (region === 'overseas') return '海外'
  return '未知地区'
}

export function formatRefreshInterval(seconds: number): string {
  if (seconds % 86400 === 0) return `${seconds / 86400} 天`
  if (seconds % 3600 === 0) return `${seconds / 3600} 小时`
  if (seconds % 60 === 0) return `${seconds / 60} 分钟`
  return `${seconds} 秒`
}

export const SUBDOMAIN_CATEGORY_OPTIONS = [
  { value: 'all', label: '全部来源' },
  { value: 'certificates', label: '证书透明度' },
  { value: 'datasets', label: '数据集' },
  { value: 'intelligence', label: '威胁情报' },
  { value: 'search', label: '测绘搜索' },
  { value: 'check', label: 'DNS 与轻探' },
] as const

export type SubdomainCategoryFilter =
  | (typeof SUBDOMAIN_CATEGORY_OPTIONS)[number]['value']
  | 'brute'

export type SubdomainStatusFilter =
  | 'all'
  | 'ready'
  | 'unconfigured'
  | 'disabled'
  | 'abnormal'
  | 'experimental'
  | 'retired'

export const PROXY_STRATEGY_LABELS: Record<string, string> = {
  pool: '全局池 (pool)',
  cn_pool: '国内池 (cn_pool)',
  overseas_pool: '境外池 (overseas_pool)',
  direct: '直连（禁止）',
}

export function isHttpSubdomainSource(
  source: Pick<SubdomainSourceItem, 'network_transport'>,
): boolean {
  return source.network_transport !== 'system_dns'
}

export function isRetiredSubdomainSource(
  source: Pick<SubdomainSourceItem, 'availability' | 'blocked_reason'>,
): boolean {
  return source.availability === 'retired' || source.blocked_reason === 'retired'
}

export function normalizeProxyMode(
  source: Pick<SubdomainSourceItem, 'proxy_mode' | 'allowed_proxy_modes'>,
  requested?: string | null,
): string {
  const allowed = source.allowed_proxy_modes?.length ? source.allowed_proxy_modes : ['pool']
  const candidate = requested || source.proxy_mode
  if (!candidate || candidate === 'direct') {
    return allowed.includes('pool') ? 'pool' : allowed[0]
  }
  return allowed.includes(candidate) ? candidate : allowed[0]
}

export function allowedProxyModeOptions(
  source: Pick<SubdomainSourceItem, 'allowed_proxy_modes' | 'proxy_mode'>,
  proxyPools: Record<string, { available_count: number }>,
): Array<{ value: string; label: string; disabled: boolean }> {
  const base = source.allowed_proxy_modes?.length ? [...source.allowed_proxy_modes] : ['pool']
  if (source.proxy_mode === 'direct' && !base.includes('direct')) {
    base.push('direct')
  }
  return base.map((mode) => {
    const count = proxyPools[mode]?.available_count ?? 0
    const baseLabel = PROXY_STRATEGY_LABELS[mode] ?? mode
    return {
      value: mode,
      label: mode === 'direct' ? baseLabel : `${baseLabel} · 可用 ${count}`,
      disabled: mode === 'direct',
    }
  })
}

export function poolAvailabilityForSource(
  source: Pick<SubdomainSourceItem, 'network_transport' | 'proxy_mode' | 'allowed_proxy_modes'>,
  proxyPools: Record<string, { available_count: number }>,
  overrideMode?: string | null,
): number {
  if (!isHttpSubdomainSource(source)) return 0
  const mode = normalizeProxyMode(source, overrideMode)
  return proxyPools[mode]?.available_count ?? 0
}

export function credentialStatusBadge(
  source: Pick<SubdomainSourceItem, 'auth_mode' | 'configured' | 'credential_error'>,
): {
  label: string
  tone: 'neutral' | 'success' | 'warning' | 'danger'
} {
  if (source.credential_error) {
    return { label: '密钥不可读', tone: 'danger' }
  }
  if (source.auth_mode === 'required') {
    return source.configured
      ? { label: '已配置密钥', tone: 'success' }
      : { label: '待配置密钥', tone: 'warning' }
  }
  if (source.auth_mode === 'optional' && source.configured) {
    return { label: '已配置可选密钥', tone: 'success' }
  }
  return { label: '免密开箱', tone: 'neutral' }
}

export function availabilityBadge(availability: string): {
  label: string
  color: string
} {
  if (availability === 'retired') return { label: '已退役', color: 'default' }
  if (availability === 'experimental') return { label: '试验性', color: 'gold' }
  return { label: '稳定支持', color: 'blue' }
}

export const BLOCKED_REASON_LABELS: Record<string, string> = {
  not_configured: '缺必填密钥',
  proxy_unavailable: '缺可用代理',
  disabled: '已停用',
  retired: '已退役',
  credentials_key_unavailable: '主密钥未就绪',
  credentials_corrupted: '密钥密文损坏',
}

export function blockedReasonLabel(reason?: string | null): string {
  if (!reason) return ''
  return BLOCKED_REASON_LABELS[reason] || `不可用：${reason}`
}

export function getSourceTestBlocker(
  source: Pick<
    SubdomainSourceItem,
    | 'availability'
    | 'blocked_reason'
    | 'auth_mode'
    | 'configured'
    | 'credential_error'
    | 'network_transport'
  >,
  availableProxyCount: number,
): string | undefined {
  if (isRetiredSubdomainSource(source)) return '历史来源已退役，不可测试或派发'
  if (source.credential_error) return '保存的密钥无法解密，请先清空后重新配置'
  if (source.auth_mode === 'required' && !source.configured) {
    return '缺少必填密钥；配置密钥后即可测试'
  }
  if (isHttpSubdomainSource(source) && availableProxyCount === 0) {
    return '所选代理池暂无可用出口，请先到代理池添加并测活'
  }
  return undefined
}

/**
 * Allows clearing stored credentials when either credentials are configured OR
 * a decryption fault (`credential_error`) leaves `configured=false` and blocks
 * normal PATCH saves until the unreadable ciphertext is discarded.
 */
export function canClearSourceCredentials(
  source: Pick<
    SubdomainSourceItem,
    'availability' | 'blocked_reason' | 'configured' | 'credential_error' | 'credential_fields'
  >,
): boolean {
  if (isRetiredSubdomainSource(source)) return false
  if (!source.credential_fields?.some((field) => field.secret)) return false
  return Boolean(source.configured || source.credential_error)
}

export function filterSubdomainSources(
  items: SubdomainSourceItem[],
  options: {
    category?: string
    status?: SubdomainStatusFilter
    keyword?: string
  },
): SubdomainSourceItem[] {
  const category = options.category || 'all'
  const status = options.status || 'all'
  const term = (options.keyword || '').trim().toLowerCase()

  return items.filter((source) => {
    if (category !== 'all') {
      if (category === 'check') {
        if (source.category !== 'check' && source.category !== 'brute') return false
      } else if (source.category !== category) {
        return false
      }
    }
    if (status === 'ready' && !(source.enabled && source.eligible)) return false
    if (status === 'unconfigured' && !(source.auth_mode === 'required' && !source.configured)) {
      return false
    }
    if (status === 'disabled' && source.enabled) return false
    if (
      status === 'abnormal' &&
      !(source.last_test && !source.last_test.ok) &&
      !source.blocked_reason &&
      !source.credential_error
    ) {
      return false
    }
    if (status === 'experimental' && source.availability !== 'experimental') return false
    if (status === 'retired' && !isRetiredSubdomainSource(source)) return false
    if (term) {
      const hay = `${source.id} ${source.name} ${source.description}`.toLowerCase()
      if (!hay.includes(term)) return false
    }
    return true
  })
}

function infraInvalidationPrefixes(path: string): string[] | undefined {
  if (path.startsWith('/settings/subdomain-sources')) {
    return ['/settings/subdomain-sources', '/settings', '/overview']
  }
  if (path.startsWith('/settings/manual-proxies')) {
    return ['/settings', '/overview', '/proxy-pool']
  }
  if (path.startsWith('/proxy-pool') || path.startsWith('/proxy-sources')) {
    return ['/proxy-pool', '/proxy-sources', '/proxy-source-runs', '/settings', '/overview']
  }
  return undefined
}

export class IcwInfraClient {
  private readonly lifetime = new AbortController()
  private readonly cache = new SwrCache(120)

  constructor(
    private readonly base = '/api/icw',
    private readonly onUnauthorized?: () => void,
    private readonly parentSignal?: AbortSignal,
    private readonly onMutate?: (prefixes: string[] | undefined) => void,
  ) {}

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

  private async execRequest<T>(
    path: string,
    init: RequestInit = {},
    timeoutMs = 90000,
  ): Promise<T> {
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
        throw new InfraApiError('登录会话已失效，请重新登录', 401, 'UNAUTHORIZED')
      }
      if (!response.ok) {
        const parsed = await parseInfraError(response)
        throw new InfraApiError(
          parsed.message,
          response.status,
          parsed.code,
          parsed.retryable,
          parsed.retryAfterMs,
        )
      }
      if (response.status === 204) return undefined as T
      const body = await response.text()
      signal.throwIfAborted()
      return (body ? JSON.parse(body) : undefined) as T
    } catch (error) {
      if (controller.signal.aborted && !init.signal?.aborted && !this.lifetime.signal.aborted) {
        throw new InfraApiError('请求超时，请稍后重试', 0, 'TIMEOUT', true)
      }
      throw error
    } finally {
      clearTimeout(timer)
    }
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    timeoutMs = 90000,
  ): Promise<T> {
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
      const prefixes = infraInvalidationPrefixes(path)
      this.invalidateCache(prefixes)
      this.onMutate?.(prefixes)
    }
    return result
  }

  proxyPoolPath(params: ProxyPoolQueryParams = {}): string {
    const query = new URLSearchParams()
    if (params.status) query.set('status', params.status)
    if (params.source) query.set('source', params.source)
    if (params.protocol) query.set('protocol', params.protocol)
    if (params.region) query.set('region', params.region)
    if (params.capability) query.set('capability', params.capability)
    if (params.keyword?.trim()) query.set('keyword', params.keyword.trim())
    query.set('limit', String(params.limit ?? 50))
    query.set('offset', String(params.offset ?? 0))
    return `/proxy-pool?${query.toString()}`
  }

  async getOverview(signal?: AbortSignal): Promise<OverviewResponse> {
    return this.request<OverviewResponse>('/overview', { signal })
  }

  async getSettings(signal?: AbortSignal): Promise<InfraSettingsResponse> {
    return this.request<InfraSettingsResponse>('/settings', { signal })
  }

  async createManualProxy(payload: ManualProxyRequest): Promise<ManualProxy> {
    return this.request<ManualProxy>('/settings/manual-proxies', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  }

  async updateManualProxy(proxyId: string, payload: ManualProxyRequest): Promise<ManualProxy> {
    return this.request<ManualProxy>(`/settings/manual-proxies/${encodeURIComponent(proxyId)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    })
  }

  async importManualProxies(
    content: string,
    options: { enabled?: boolean; only_healthy?: boolean } = {},
  ): Promise<ManualProxyImportResponse> {
    return this.request<ManualProxyImportResponse>('/settings/manual-proxies/batch-import', {
      method: 'POST',
      body: JSON.stringify({
        content,
        enabled: options.enabled ?? true,
        only_healthy: options.only_healthy ?? false,
      }),
    })
  }

  async deleteManualProxies(ids: string[]): Promise<{ deleted: number }> {
    return this.request<{ deleted: number }>('/settings/manual-proxies/batch-delete', {
      method: 'POST',
      body: JSON.stringify({ ids }),
    })
  }

  async cleanupManualProxies(
    scope: ProxyPoolCleanupScope = 'dead',
  ): Promise<{ deleted: number }> {
    return this.request<{ deleted: number }>('/settings/manual-proxies/cleanup', {
      method: 'POST',
      body: JSON.stringify({ scope }),
    })
  }

  async toggleManualProxy(proxyId: string): Promise<ManualProxy> {
    return this.request<ManualProxy>(
      `/settings/manual-proxies/${encodeURIComponent(proxyId)}/toggle`,
      { method: 'POST' },
    )
  }

  async deleteManualProxy(proxyId: string): Promise<{ deleted: number }> {
    return this.request<{ deleted: number }>(
      `/settings/manual-proxies/${encodeURIComponent(proxyId)}`,
      { method: 'DELETE' },
    )
  }

  async testManualProxy(proxyId: string): Promise<ManualProxyTestResponse> {
    return this.request<ManualProxyTestResponse>(
      `/settings/manual-proxies/${encodeURIComponent(proxyId)}/test`,
      { method: 'POST' },
    )
  }

  async probeAllManualProxies(
    params: ManualProxyProbeAllParams = {},
  ): Promise<ProxyProbeStatus> {
    return this.request<ProxyProbeStatus>('/settings/manual-proxies/probe-all', {
      method: 'POST',
      body: JSON.stringify(params),
    })
  }

  async getManualProxyProbeStatus(signal?: AbortSignal): Promise<ProxyProbeStatus> {
    return this.request<ProxyProbeStatus>('/settings/manual-proxies/probe-status', { signal })
  }

  async listProxyPool(
    params: ProxyPoolQueryParams = {},
    signal?: AbortSignal,
  ): Promise<ProxyPoolNodeList> {
    return this.request<ProxyPoolNodeList>(this.proxyPoolPath(params), { signal })
  }

  async addManualProxyPoolNodes(
    content: string,
    probe = true,
    onlyHealthy = false,
  ): Promise<ProxyPoolManualResponse> {
    return this.request<ProxyPoolManualResponse>('/proxy-pool/manual', {
      method: 'POST',
      body: JSON.stringify({ content, probe, only_healthy: onlyHealthy }),
    })
  }

  async deleteProxyPoolNodes(ids: string[]): Promise<{ deleted: number }> {
    return this.request<{ deleted: number }>('/proxy-pool/batch-delete', {
      method: 'POST',
      body: JSON.stringify({ ids }),
    })
  }

  async deleteProxyPoolNode(nodeId: string): Promise<{ deleted: number }> {
    return this.request<{ deleted: number }>(`/proxy-pool/${encodeURIComponent(nodeId)}`, {
      method: 'DELETE',
    })
  }

  async cleanupProxyPool(
    options: { ids?: string[]; days?: number; scope?: ProxyPoolCleanupScope } = {},
  ): Promise<{
    deleted: number
  }> {
    return this.request<{ deleted: number }>('/proxy-pool/cleanup', {
      method: 'POST',
      body: JSON.stringify(options),
    })
  }

  async probeProxyPool(ids: string[] = [], includeDead = false): Promise<ProxyPoolProbeResponse> {
    return this.request<ProxyPoolProbeResponse>('/proxy-pool/probe', {
      method: 'POST',
      body: JSON.stringify({ ids, include_dead: includeDead }),
    })
  }

  async getProxyPoolSummary(signal?: AbortSignal): Promise<ProxyPoolSummary> {
    return this.request<ProxyPoolSummary>('/proxy-pool/summary', { signal })
  }

  async probeAllProxyPool(params: ProxyProbeAllParams = {}): Promise<ProxyProbeStatus> {
    return this.request<ProxyProbeStatus>('/proxy-pool/probe-all', {
      method: 'POST',
      body: JSON.stringify(params),
    })
  }

  async getProxyPoolProbeStatus(signal?: AbortSignal): Promise<ProxyProbeStatus> {
    return this.request<ProxyProbeStatus>('/proxy-pool/probe-status', { signal })
  }

  async probeProxyPoolNode(nodeId: string): Promise<ProxyPoolNodeTestResponse> {
    return this.request<ProxyPoolNodeTestResponse>(
      `/proxy-pool/${encodeURIComponent(nodeId)}/probe`,
      { method: 'POST' },
    )
  }

  async approveProxyPoolNode(nodeId: string, approved: boolean): Promise<ProxyPoolNode> {
    return this.request<ProxyPoolNode>(`/proxy-pool/${encodeURIComponent(nodeId)}`, {
      method: 'PATCH',
      body: JSON.stringify({ approved }),
    })
  }

  async listHunterQueries(signal?: AbortSignal): Promise<HunterQueryList> {
    return this.request<HunterQueryList>('/proxy-pool/queries', { signal })
  }

  async createHunterQuery(values: HunterQueryValues): Promise<HunterQuery> {
    return this.request<HunterQuery>('/proxy-pool/queries', {
      method: 'POST',
      body: JSON.stringify(values),
    })
  }

  async updateHunterQuery(queryId: string, values: HunterQueryValues): Promise<HunterQuery> {
    return this.request<HunterQuery>(`/proxy-pool/queries/${encodeURIComponent(queryId)}`, {
      method: 'PUT',
      body: JSON.stringify(values),
    })
  }

  async deleteHunterQuery(queryId: string): Promise<{ deleted: number }> {
    return this.request<{ deleted: number }>(`/proxy-pool/queries/${encodeURIComponent(queryId)}`, {
      method: 'DELETE',
    })
  }

  async runHunterQuery(queryId: string): Promise<HunterQueryRunResponse> {
    return this.request<HunterQueryRunResponse>(
      `/proxy-pool/queries/${encodeURIComponent(queryId)}/run`,
      { method: 'POST' },
    )
  }

  async getHunterBalance(signal?: AbortSignal): Promise<HunterBalance> {
    return this.request<HunterBalance>('/proxy-pool/hunter/balance', { signal })
  }

  async getProxyPoolSettings(signal?: AbortSignal): Promise<ProxyPoolSettings> {
    return this.request<ProxyPoolSettings>('/proxy-pool/settings', { signal })
  }

  async saveProxyPoolSettings(values: ProxyPoolSettingsUpdate): Promise<ProxyPoolSettings> {
    return this.request<ProxyPoolSettings>('/proxy-pool/settings', {
      method: 'PUT',
      body: JSON.stringify(values),
    })
  }

  async listProxySources(signal?: AbortSignal): Promise<{ items: ProxySource[]; total: number }> {
    return this.request<{ items: ProxySource[]; total: number }>('/proxy-sources', { signal })
  }

  async patchProxySource(
    sourceId: string,
    patch: { enabled?: boolean; refresh_seconds?: number },
  ): Promise<ProxySource> {
    return this.request<ProxySource>(`/proxy-sources/${encodeURIComponent(sourceId)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    })
  }

  async refreshProxySources(sourceId?: string): Promise<ProxySourceEnqueueResponse> {
    const path = sourceId
      ? `/proxy-sources/${encodeURIComponent(sourceId)}/refresh`
      : '/proxy-sources/refresh-all'
    return this.request<ProxySourceEnqueueResponse>(path, { method: 'POST' })
  }

  async listProxySourceRuns(
    limit = 10,
    signal?: AbortSignal,
  ): Promise<{ items: ProxySourceRun[]; total: number }> {
    return this.request<{ items: ProxySourceRun[]; total: number }>(
      `/proxy-source-runs?limit=${limit}`,
      { signal },
    )
  }

  async getProxyInventoryStatus(signal?: AbortSignal): Promise<ProxyInventoryStatus> {
    return this.request<ProxyInventoryStatus>('/proxy-pool/inventory', { signal })
  }

  async syncProxyInventory(mode: ProxyInventoryMode): Promise<ProxyInventoryResult> {
    return this.request<ProxyInventoryResult>('/proxy-pool/sync', {
      method: 'POST',
      body: JSON.stringify({ mode }),
    })
  }

  async listSubdomainSources(signal?: AbortSignal): Promise<SubdomainSourceCatalog> {
    return this.request<SubdomainSourceCatalog>('/settings/subdomain-sources', { signal })
  }

  async patchSubdomainSource(
    sourceId: string,
    revision: number,
    patch: SubdomainSourcePatch,
  ): Promise<SubdomainSourceItem> {
    return this.request<SubdomainSourceItem>(
      `/settings/subdomain-sources/${encodeURIComponent(sourceId)}`,
      {
        method: 'PATCH',
        headers: { 'If-Match': `"${revision}"` },
        body: JSON.stringify(patch),
      },
    )
  }

  async clearSubdomainSourceCredentials(
    sourceId: string,
    revision: number,
    includePublic = false,
  ): Promise<{ source: SubdomainSourceItem; cleared_fields: string[] }> {
    const query = includePublic ? '?include_public=true' : ''
    return this.request<{ source: SubdomainSourceItem; cleared_fields: string[] }>(
      `/settings/subdomain-sources/${encodeURIComponent(sourceId)}/credentials${query}`,
      {
        method: 'DELETE',
        headers: { 'If-Match': `"${revision}"` },
      },
    )
  }

  async testSubdomainSourceBatch(
    sourceIds: string[],
    mode: 'connectivity' | 'credentials' = 'connectivity',
  ): Promise<SubdomainSourceBatchTestResponse> {
    return this.request<SubdomainSourceBatchTestResponse>(
      '/settings/subdomain-sources/test-batch',
      {
        method: 'POST',
        body: JSON.stringify({ source_ids: sourceIds, mode }),
      },
    )
  }

  async testSubdomainSource(
    sourceId: string,
    body: SubdomainSourceTestRequest,
    revision?: number,
  ): Promise<SourceTestResult> {
    return this.request<SourceTestResult>(
      `/settings/subdomain-sources/${encodeURIComponent(sourceId)}/test`,
      {
        method: 'POST',
        headers: revision !== undefined ? { 'If-Match': `"${revision}"` } : undefined,
        body: JSON.stringify({
          mode: body.mode ?? 'connectivity',
          allow_quota_consumption: body.allow_quota_consumption ?? false,
          ...(body.credentials && Object.keys(body.credentials).length
            ? { credentials: body.credentials }
            : {}),
          ...(body.proxy_mode ? { proxy_mode: body.proxy_mode } : {}),
        }),
      },
    )
  }
}

export interface ProxyPoolKpiInput {
  summary?: ProxyPoolSummary | null
  overview?: OverviewResponse | null
  settings?: InfraSettingsResponse | null
  poolData?: ProxyPoolNodeList | null
  manualProxies: ManualProxy[]
  poolNodes: ProxyPoolNode[]
}

export interface ProxyPoolKpis {
  readyTotal: number
  routableTotal: number
  poolActiveCount: number
  poolTotalCount: number
  manualReadyCount: number
  icpOkTotal: number
  cnReady: number
  globalReady: number
  totalTycCount: number
  manualTycCount: number
  poolTycOkCount: number
}

export function manualStatusInfo(
  status: string,
  cooldownSeconds = 0,
): { value: string; label: string } {
  if (
    status === 'cooling' ||
    (cooldownSeconds > 0 && status !== 'dead' && status !== 'testing')
  ) {
    return { value: 'paused', label: '冷却中' }
  }
  if (status === 'ok' || status === 'ready') return { value: 'ready', label: '健康' }
  if (status === 'testing') return { value: 'running', label: '检测中' }
  if (status === 'configured') return { value: 'unknown', label: '待检测' }
  if (status === 'error') return { value: 'failed', label: '异常' }
  if (status === 'dead') return { value: 'offline', label: '失效' }
  return { value: status, label: status }
}

export function poolStatusInfo(status: ProxyPoolNode['status']): { value: string; label: string } {
  if (status === 'active') return { value: 'ready', label: '健康' }
  if (status === 'degraded') return { value: 'partial', label: '降级' }
  if (status === 'probing') return { value: 'running', label: '探测中' }
  if (status === 'error') return { value: 'paused', label: '异常' }
  return { value: 'offline', label: '失效' }
}

export interface PoolCapabilitiesView {
  tags: Array<{ key: 'global_ok' | 'icp_ok' | 'tyc_ok'; color: string; label: string }>
  emptyLabel: '' | '待探测' | '无可用能力'
  isUnusable: boolean
}

export function poolCapabilitiesState(
  node: Pick<ProxyPoolNode, 'capabilities' | 'last_probe_at'>,
): PoolCapabilitiesView {
  const tags: PoolCapabilitiesView['tags'] = []
  if (node.capabilities?.global_ok) tags.push({ key: 'global_ok', color: 'blue', label: 'global_ok' })
  if (node.capabilities?.icp_ok) tags.push({ key: 'icp_ok', color: 'success', label: 'icp_ok' })
  if (node.capabilities?.tyc_ok) tags.push({ key: 'tyc_ok', color: 'cyan', label: 'tyc_ok' })
  if (tags.length > 0) {
    return { tags, emptyLabel: '', isUnusable: false }
  }
  if (!node.last_probe_at) {
    return { tags, emptyLabel: '待探测', isUnusable: false }
  }
  return { tags, emptyLabel: '无可用能力', isUnusable: true }
}

export function summarizeProxyError(
  lastError?: string | null,
  maxLen = 44,
): { summary: string; full: string } {
  const full = sanitizeProxyError(String(lastError || '').trim())
  if (!full) return { summary: '', full: '' }
  const summary = full.length > maxLen ? `${full.slice(0, maxLen)}…` : full
  return { summary, full }
}

export function resolveAutoPoolTabCount(
  poolData?: Pick<ProxyPoolNodeList, 'total' | 'counts'> | null,
  summary?: Pick<ProxyPoolSummary, 'pool_total'> | null,
): number {
  if (typeof poolData?.counts?.total === 'number') return poolData.counts.total
  if (typeof summary?.pool_total === 'number') return summary.pool_total
  if (poolData?.counts) {
    const bucketSum =
      (poolData.counts.active ?? 0) +
      (poolData.counts.degraded ?? 0) +
      (poolData.counts.probing ?? 0) +
      (poolData.counts.error ?? 0) +
      (poolData.counts.dead ?? 0)
    if (bucketSum > 0) return bucketSum
  }
  return poolData?.total ?? 0
}

export function resolveAutoPoolCleanableStats(
  poolData?: Pick<ProxyPoolNodeList, 'counts'> | null,
  summary?: Pick<ProxyPoolSummary, 'pool_dead' | 'pool_error'> | null,
): { cleanable: number; dead: number; error: number; unusable: number } {
  const dead = poolData?.counts?.dead ?? summary?.pool_dead ?? 0
  const error = poolData?.counts?.error ?? summary?.pool_error ?? 0
  const cleanable = poolData?.counts?.cleanable ?? dead + error
  const unusable = Math.max(0, cleanable - dead)
  return { cleanable, dead, error, unusable }
}

export function resolveImportOnlyHealthy(probeOnAdd: boolean, onlyHealthy: boolean): boolean {
  return probeOnAdd ? onlyHealthy : false
}

export function computeProxyPoolKpis({
  summary,
  overview,
  settings,
  poolData,
  manualProxies,
  poolNodes,
}: ProxyPoolKpiInput): ProxyPoolKpis {
  const localManualReady = manualProxies.filter(
    (n) => n.enabled && ['ok', 'ready'].includes(n.status) && !(n.cooldown_seconds > 0),
  ).length
  const localManualTyc = manualProxies.filter(
    (n) => n.enabled && n.tyc_ok && !(n.cooldown_seconds > 0),
  ).length
  const hasAnyCap = (n: ProxyPoolNode) =>
    Boolean(n.capabilities?.global_ok || n.capabilities?.icp_ok || n.capabilities?.tyc_ok)
  const localPoolIcp = poolNodes.filter(
    (n) => (n.status === 'active' || n.status === 'degraded') && n.capabilities?.icp_ok,
  ).length
  const localPoolTyc = poolNodes.filter(
    (n) => (n.status === 'active' || n.status === 'degraded') && n.capabilities?.tyc_ok,
  ).length
  const localPoolActive = poolNodes.filter(
    (n) => (n.status === 'active' || n.status === 'degraded') && hasAnyCap(n),
  ).length

  const countsActiveAndDegraded =
    typeof poolData?.counts?.active === 'number' || typeof poolData?.counts?.degraded === 'number'
      ? (poolData?.counts?.active ?? 0) + (poolData?.counts?.degraded ?? 0)
      : undefined

  const poolActiveCount =
    summary?.pool_active ??
    overview?.proxies?.pool_active ??
    countsActiveAndDegraded ??
    settings?.proxy_summary?.pool_active ??
    localPoolActive
  const poolTotalCount = resolveAutoPoolTabCount(poolData, summary)
  const manualReadyCount =
    summary?.manual_ready ??
    overview?.proxies?.manual_ready ??
    localManualReady
  const readyTotal =
    summary?.ready ??
    overview?.proxies?.ready ??
    settings?.proxy_summary?.total_routable ??
    manualReadyCount + poolActiveCount
  const routableTotal =
    summary?.routable ??
    overview?.proxies?.routable ??
    settings?.proxy_summary?.total_routable ??
    readyTotal

  const icpOkTotal =
    summary?.icp_ok ??
    overview?.proxies?.icp_ready ??
    settings?.proxy_summary?.cn_routable ??
    manualReadyCount + localPoolIcp
  const cnReady =
    summary?.cn_ok ??
    overview?.proxies?.cn_ready ??
    0
  const globalReady =
    summary?.global_ok ??
    overview?.proxies?.global_ready ??
    settings?.proxy_summary?.global_routable ??
    poolActiveCount

  const manualTycCount =
    summary?.manual_tyc_ok ??
    overview?.proxies?.manual_tyc_ok ??
    localManualTyc
  const poolTycOkCount =
    summary?.pool_tyc_ok ??
    overview?.proxies?.pool_tyc_ok ??
    localPoolTyc
  const totalTycCount =
    summary?.tyc_ok ??
    overview?.proxies?.tyc_ready ??
    manualTycCount + poolTycOkCount

  return {
    readyTotal,
    routableTotal,
    poolActiveCount,
    poolTotalCount,
    manualReadyCount,
    icpOkTotal,
    cnReady,
    globalReady,
    totalTycCount,
    manualTycCount,
    poolTycOkCount,
  }
}

export interface ProxyProbePollingOptions {
  poll: (signal: AbortSignal) => Promise<ProxyProbeStatus>
  onProgress: (status: ProxyProbeStatus) => void
  onComplete: (status: ProxyProbeStatus) => void
  onError?: (error: unknown) => void
  intervalMs?: number
  maxBackoffMs?: number
  maxConsecutiveErrors?: number
  signal?: AbortSignal
}

export function startProxyProbePolling(options: ProxyProbePollingOptions): () => void {
  const intervalMs = Math.max(10, options.intervalMs ?? 1200)
  const maxBackoffMs = Math.max(intervalMs, options.maxBackoffMs ?? 15000)
  const maxErrors = Math.max(1, options.maxConsecutiveErrors ?? 6)
  const controller = new AbortController()
  let timer: ReturnType<typeof setTimeout> | undefined
  let stopped = Boolean(options.signal?.aborted)
  let consecutiveErrors = 0

  const isHidden = () => typeof document !== 'undefined' && document.visibilityState === 'hidden'

  const stop = () => {
    if (stopped) return
    stopped = true
    if (timer !== undefined) {
      clearTimeout(timer)
      timer = undefined
    }
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', onVisibility)
    }
    controller.abort()
    options.signal?.removeEventListener('abort', stop)
  }

  const schedule = (delayMs: number) => {
    if (stopped || isHidden()) return
    if (timer !== undefined) clearTimeout(timer)
    timer = setTimeout(() => {
      timer = undefined
      void tick()
    }, delayMs)
  }

  const tick = async () => {
    if (stopped || isHidden()) return
    try {
      const status = await options.poll(controller.signal)
      if (stopped) return
      consecutiveErrors = 0
      if (status.running) {
        options.onProgress(status)
        schedule(intervalMs)
      } else {
        stop()
        options.onComplete(status)
      }
    } catch (error) {
      if (stopped || controller.signal.aborted) return
      const httpStatus = error instanceof InfraApiError ? error.status : undefined
      if (httpStatus === 404 || httpStatus === 410 || httpStatus === 401 || httpStatus === 403) {
        stop()
        options.onError?.(error)
        return
      }
      consecutiveErrors += 1
      if (consecutiveErrors >= maxErrors) {
        stop()
        options.onError?.(error)
        return
      }
      const backoff = Math.min(maxBackoffMs, intervalMs * 2 ** (consecutiveErrors - 1))
      schedule(backoff)
    }
  }

  const onVisibility = () => {
    if (stopped) return
    if (isHidden()) {
      if (timer !== undefined) {
        clearTimeout(timer)
        timer = undefined
      }
    } else if (timer === undefined) {
      void tick()
    }
  }

  if (stopped) {
    controller.abort()
    return stop
  }
  options.signal?.addEventListener('abort', stop, { once: true })
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onVisibility)
  }

  schedule(intervalMs)
  return stop
}
