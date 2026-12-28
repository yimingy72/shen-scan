import { SwrCache, type SwrFetchOptions } from './swrCache.js'

export type WebScanOptions = { passive: boolean; active: boolean; js_dom: boolean; screenshot: boolean; fingerprint_mode?: string }
export type ScanSpeed = { scan_speed_profile: 'safe' | 'fast-nomiss' | 'custom'; port_rate_pps: number; port_wait_seconds: number; http_rate_profile: 'safe' | 'fast-nomiss' }

export interface Run {
  scan_speed?: ScanSpeed
  web_scan_options?: WebScanOptions
  id: string
  name: string
  targets: string[]
  input_count?: number
  poc_enabled?: boolean
  poc_dispatch_mode?: 'fingerprint' | 'direct'
  poc_rules_count?: number
  finding_count?: number
  verification_finding_count?: number
  discovery_match_count?: number
  check_match_count?: number
  poc_checked_count?: number
  modes: ('port' | 'service' | 'http')[]
  status: string
  created_at: string
  updated_at: string
  task_total: number
  task_done: number
  task_failed: number
  asset_count: number
  target_count: number
  target_done: number
  open_port_count: number
  http_count: number
  error?: string
}

export interface Technology {
  rule_id?: string; rule_ids?: string[]
  candidate?: boolean; candidate_reason?: string
  name: string
  version?: string
  evidence?: string
}

export interface Verification {
  id: string; cves: string[]; category: string; evidence_level: string; summary: string; references?: string[]
  source_pin: { source_id: string; repository: string; revision: string; path: string; sha256: string }
}

export type WebStage = { state: string; error?: string; stop_reason?: string }
export interface Asset {
  web_scan_options?: WebScanOptions
  http_progress?: { complete: boolean; stop_reason?: string }
  screenshot?: WebStage & { id?: string; url?: string; width?: number; height?: number; sha256?: string; bytes?: number; dhash?: string; media_type?: string }
  browser?: { profile: string; state: string; stop_reason?: string; requests?: number; js_dom?: WebStage; screenshot?: WebStage }
  positive_port_receipt?: { id: string; source_task_id: string; source_attempt_no: number; batch_seq: number; batch_sha256: string; accepted_at: string; coverage_independent: boolean }
  purpose?: string
  verification?: Verification
  checks?: { request_raw: string; response_raw: string }[]
  matched_products?: string[]
  trigger_reason?: string
  rule_id?: string
  rule_name?: string
  rule_revision?: number
  template_id?: string
  content_sha256?: string
  engine?: string
  engine_version?: string
  severity?: string
  finding_status?: string
  matched_at?: string
  host?: string
  matcher_name?: string
  matched_product?: string
  extracted_results?: string[]
  curl_command?: string
  evidence?: string
  execution_profile?: string
  source_target?: string
  id: string
  run_id: string
  observed_at: string
  kind: 'port' | 'service' | 'http' | 'poc'
  target: string
  ip: string
  port: number
  protocol: string
  service?: string
  product?: string
  version?: string
  url?: string
  status_code?: number
  title?: string
  server?: string
  technologies?: Technology[]
  headers?: Record<string, string[]>
  body_excerpt?: string
  banner?: string
  request_raw?: string
  response_raw?: string
  truncated?: boolean
  error?: string
}

export interface Worker {
  maintenance?: boolean
  session_id?: string
  id: string
  instance_id: string
  hostname: string
  status: string
  agent_version: string
  last_heartbeat: string
  current_task_id?: string
  az?: string
  spec?: Record<string, string | number | boolean | null>
  nuclei_ready?: boolean
  nuclei_version?: string
  metrics?: Record<string, number>
  active_tasks?: { id: string; type: string; target: string; targets?: string[]; run_id: string; run_name: string }[]
}

export interface TargetResult {
  port_coverage?: 'complete' | 'partial' | 'unconfirmed' | 'not_scanned'
  target: string; state: string; port_state: string; task_total: number; task_done: number; task_failed: number; failure_reason?: string
  open_port_count: number; ports: number[]; open_flood?: boolean; fingerprint_limited?: boolean; fingerprint_count?: number; http_count: number; error_count: number; ips: string[]
  services: string[]; products: string[]; technologies: string[]; titles: string[]; updated_at: string
}
export interface PortResult {
  port_observation_id?: string
  positive_port_receipt_id?: string
  port: number; is_open: boolean; service?: string; product?: string; version?: string; error?: string
  service_observation_id?: string
  service_state?: string
  service_reason?: string
  http: { id: string; url: string; title?: string; status_code: number; technologies?: Technology[] }[]
}
export interface CloudAccount {
  name: string; account_id: string; region: string; zone: string; verified_at?: string; revision: number
}
export interface CloudOptions {
  image_id?: string
  effective_image_id?: string
  instance_types?: string[]
  effective_instance_types?: string[]
  min_memory_gib?: number
  public_bandwidth_mbit?: number
  price_limit?: number | null
  registration_timeout?: string
}
export interface CloudRuntimeInfo {
  pool_id?: string
  pool_id_source?: 'env' | 'saved' | 'auto' | 'missing'
  control_public_url?: string
  control_public_url_source?: 'env' | 'saved' | 'auto' | 'missing'
  detected_control_public_url?: string
  control_ca_file?: string
  control_ca_source?: 'env' | 'auto' | 'inline' | 'missing'
  control_ca_ready?: boolean
  agent_package_url?: string
  agent_package_url_source?: 'env' | 'saved' | 'auto' | 'missing'
  agent_package_sha256?: string
  agent_package_sha256_source?: 'env' | 'saved' | 'auto' | 'missing'
  agent_package_file?: string
  agent_package_detected?: boolean
  download_dir?: string
  join_token_ready?: boolean
}
export interface CloudDefaults {
  region: string
  zone: string
  region_source?: string
  min_memory_gib: number
  public_bandwidth_mbit: number
  registration_timeout: string
  image_policy?: string
  instance_types_policy?: string
}
export interface CloudConfig {
  provider?: string
  provider_mode?: string
  manual_locked?: boolean
  account: CloudAccount; has_credentials: boolean; access_key_masked: string; ready: boolean; error?: string
  resources: { region: string; zone: string; vpc_id?: string; vswitch_ids?: string[]; security_group_id?: string; image_id?: string; instance_types?: string[]; vpc_cidr?: string; vswitch_cidr?: string }
  options?: CloudOptions
  runtime?: CloudRuntimeInfo
  defaults?: CloudDefaults
}
export interface CloudInstance {
  instance_id: string; state: string; released: boolean; drain_started?: string; created_at: string; updated_at: string
  details: Record<string, string | number | boolean | undefined>
}
export interface PageData<T> { items: T[]; total: number }
export interface TargetAlerts {
  targets_total: number
  targets_with_failed_tasks: number
  targets_with_errors: number
  limited_targets: number
  http_no_response: number
  targets_with_no_response: number
  http_redirect_blocked: number
  targets_with_redirect_blocked: number
  http_waf_blocked: number
  targets_with_waf: number
  http_non_html: number
  targets_with_non_html: number
  http_partial: number
  targets_with_partial_http: number
}
export interface RunOverview {
  http_fetch?: { actual_wire_requests: number | null; reused_requests: number | null; checkpointed_executions: number; last_checkpoint_at?: string | null; scope: string }
  stages: { stage: string; total: number; completed: number; queued: number; running: number; failed: number; cancelled: number; partial: number; wall_seconds: number | null; queue_seconds: number | null; timing_tasks: number }[]
  failures: { category: string; count: number }[]
  recent_failures: { id: string; target: string; stage: string; state: string; error: string; updated_at: string }[]
  target_alerts?: TargetAlerts
  poc_summary?: {
    poc_enabled: boolean
    poc_dispatch_mode?: 'fingerprint' | 'direct'
    poc_rules_count: number
    findings_total: number
    findings_matched: number
    findings_not_matched: number
    findings_error: number
    findings_incomplete: number
  }
}
export type Snapshot<T> = { text: string; data: T }

export interface Pool {
  desired_workers: number
  enabled: boolean
  generation: number
  healthy_workers: number
  starting_workers: number
  draining_workers: number
  provider: string
  configured: boolean
  error?: string
}

export interface AuthUser {
  authenticated: boolean
  username: string
  must_change_password?: boolean
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message)
  }
}

async function parseErrorMessage(response: Response, fallback: string) {
  const text = await response.text().catch(() => '')
  if (!text) return fallback
  try {
    const data = JSON.parse(text) as unknown
    if (typeof data === 'object' && data && 'error' in data) {
      return String((data as { error: unknown }).error)
    }
  } catch { /* non-JSON body */ }
  return fallback
}

export async function fetchAuthMe(base = '/api', signal?: AbortSignal): Promise<AuthUser> {
  const response = await fetch(`${base}/auth/me`, {
    method: 'GET',
    credentials: 'same-origin',
    headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
    signal: signal ?? AbortSignal.timeout(15000),
  })
  if (!response.ok) {
    throw new ApiError(await parseErrorMessage(response, `认证检查失败（HTTP ${response.status}）`), response.status)
  }
  const text = await response.text()
  let user: AuthUser | undefined
  try { user = text ? JSON.parse(text) as AuthUser : undefined } catch { user = undefined }
  if (!user || user.authenticated !== true || typeof user.username !== 'string') {
    throw new Error('API 地址返回了无效响应，请检查连接设置')
  }
  return user
}

export async function loginWithCredentials(
  base: string,
  payload: { username: string; password: string },
  signal?: AbortSignal,
): Promise<AuthUser> {
  const response = await fetch(`${base}/auth/login`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
    },
    body: JSON.stringify(payload),
    signal: signal ?? AbortSignal.timeout(30000),
  })
  if (!response.ok) {
    throw new ApiError(await parseErrorMessage(response, `登录失败（HTTP ${response.status}）`), response.status)
  }
  const text = await response.text()
  let user: AuthUser | undefined
  try { user = text ? JSON.parse(text) as AuthUser : undefined } catch { user = undefined }
  if (!user || user.authenticated !== true || typeof user.username !== 'string') {
    throw new Error('API 地址返回了无效响应，请检查连接设置')
  }
  return user
}

export async function logoutSession(base = '/api'): Promise<void> {
  await fetch(`${base}/auth/logout`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      Accept: 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
    },
    signal: AbortSignal.timeout(10000),
  }).catch(() => undefined)
}

const cacheInvalidators = new Set<(prefixes: string[] | undefined) => void>()

export function registerApiCacheInvalidator(fn: (prefixes: string[] | undefined) => void): () => void {
  cacheInvalidators.add(fn)
  return () => cacheInvalidators.delete(fn)
}

function domainPrefixesForPath(path: string): string[] | undefined {
  if (path.startsWith('/auth')) return undefined
  if (path.startsWith('/runs')) return ['/runs']
  if (path.startsWith('/workers') || path.startsWith('/worker-pool') || path.startsWith('/cloud')) {
    return ['/workers', '/worker-pool', '/cloud']
  }
  if (path.startsWith('/library')) return ['/library']
  return [path.split('?')[0]]
}

export class ApiClient {
  private readonly lifetime = new AbortController()
  private readonly cache = new SwrCache(120)

  constructor(
    private readonly base: string,
    private readonly onUnauthorized?: () => void,
  ) {}

  get signal() { return this.lifetime.signal }

  dispose() {
    this.lifetime.abort()
    this.cache.clear()
  }

  invalidateCache(prefixes?: string[]) {
    if (!prefixes) {
      this.cache.clear()
    } else {
      for (const prefix of prefixes) {
        this.cache.invalidate(prefix)
      }
    }
    for (const fn of cacheInvalidators) {
      fn(prefixes)
    }
  }

  private async fetch(path: string, options: RequestInit, timeout: number) {
    const signal = AbortSignal.any([this.signal, options.signal ?? AbortSignal.timeout(timeout)])
    signal.throwIfAborted()
    const response = await fetch(`${this.base}${path}`, { credentials: 'same-origin', ...options, signal })
    // A response belongs only to the client/session that sent it, even if the
    // transport finishes after cancellation or a later login uses the same token.
    signal.throwIfAborted()
    if (response.status === 401) {
      this.dispose()
      this.onUnauthorized?.()
      throw new ApiError('登录会话已失效，请重新登录', 401)
    }
    return { response, signal }
  }

  async verify() {
    const pool = await this.request<Pool>('/worker-pool')
    // A wrong API base can return the SPA's HTML with HTTP 200.
    if (!pool || typeof pool.enabled !== 'boolean' || typeof pool.desired_workers !== 'number') {
      throw new Error('API 地址返回了无效响应，请检查连接设置')
    }
  }

  async changePassword(currentPassword: string, newPassword: string) {
    return this.request<{ changed: boolean; username: string }>('/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    })
  }

  async blob(path: string, signal?: AbortSignal): Promise<Blob> {
    const result = await this.fetch(path, {
      signal,
      headers: {
        'X-Requested-With': 'XMLHttpRequest',
      },
    }, 120000)
    const response = result.response
    if (!response.ok) {
      const data = await response.json().catch(() => undefined)
      result.signal.throwIfAborted()
      throw new ApiError(data?.error || `下载失败（HTTP ${response.status}）`, response.status)
    }
    const blob = await response.blob()
    result.signal.throwIfAborted()
    return blob
  }

  private async requestText(path: string, options: RequestInit = {}): Promise<string> {
    const { response, signal } = await this.fetch(path, {
      ...options,
      headers: {
        Accept: 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
        ...options.headers,
      },
    }, 90000)
    const text = await response.text()
    signal.throwIfAborted()
    if (!response.ok) {
      let data: unknown
      try { data = text ? JSON.parse(text) : undefined } catch { data = undefined }
      const message = typeof data === 'object' && data && 'error' in data
        ? String((data as { error: unknown }).error)
        : `请求失败（HTTP ${response.status}）`
      throw new ApiError(message, response.status)
    }
    return text
  }

  private async execRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
    const text = await this.requestText(path, options)
    this.signal.throwIfAborted()
    options.signal?.throwIfAborted()
    try { return (text ? JSON.parse(text) : undefined) as T } catch { return undefined as T }
  }

  async request<T>(path: string, options: RequestInit = {}): Promise<T> {
    const method = (options.method || 'GET').toUpperCase()
    if (method === 'GET' && options.cache !== 'no-store') {
      return this.cache.dedupe(
        `req:${path}`,
        (sig) => this.execRequest<T>(path, { ...options, signal: sig }),
        { signal: options.signal ?? undefined, cacheResult: false },
      )
    }
    const result = await this.execRequest<T>(path, options)
    if (method !== 'GET') {
      this.invalidateCache(domainPrefixesForPath(path))
    }
    return result
  }

  peekCached<T>(path: string, ttlMs = 10_000, staleMs = 60_000) {
    return this.cache.peek<T>(path, ttlMs, staleMs)
  }

  async requestCached<T>(path: string, options: SwrFetchOptions<T> = {}): Promise<T> {
    return this.cache.fetch<T>(
      path,
      (sig) => this.execRequest<T>(path, { signal: sig }),
      options,
    )
  }

  async snapshot<T>(path: string, signal: AbortSignal, previous?: Snapshot<T>): Promise<Snapshot<T>> {
    const text = await this.cache.dedupe(
      `snap:${path}`,
      (sig) => this.requestText(path, { signal: sig }),
      { signal, cacheResult: false },
    )
    this.signal.throwIfAborted()
    signal.throwIfAborted()
    return previous?.text === text ? previous : { text, data: JSON.parse(text) as T }
  }
}

export const formatTime = (value?: string) => {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString('zh-CN', { hour12: false })
}

export type RuleKind = 'http' | 'port' | 'poc'
export interface NucleiMetadata {
  template_id: string; execution_profile?: string; compatible_profile?: string; compatibility_reason?: string; content_sha256?: string; catalog_only?: boolean
  protocols?: string[]; raw?: boolean; capabilities?: string[]; request_count?: number
  purpose_class?: 'fingerprint' | 'vulnerability' | 'mixed' | 'unknown' | 'invalid'
  purpose_reasons?: string[]; risk_flags?: string[]
  default_disabled_reason?: string; runtime_reason?: string; info?: unknown; classification?: unknown
}
export interface NucleiValidateResponse {
  valid: boolean
  kind?: string
  execution_profile?: string
  compatible_profile?: string
  compatibility_reason?: string
  template_id?: string
  name?: string
  severity?: string
  tags?: string[]
  protocols?: string[]
  suggested_applies_to?: string[]
  execution_risk_flags?: string[]
  auto_run_eligible?: boolean
  errors?: string[]
}
export interface LibraryRule {
  source_managed?: boolean; bundle?: string; capabilities?: string[]
  execution_mode?: 'passive-ir' | 'active' | 'wappalyzer' | 'catalog-only' | string
  contributing_sources?: string[]
  duplicate_of?: string; similar_to?: string
  local_modified?: boolean; has_enabled_override?: boolean; upstream_retired?: boolean
  record?: { stable_id?: string; duplicate_of?: string; similar_to?: string; engine: string; source: string; source_revision: string; original_id: string; path: string; index: number; content_hash: string; capabilities: string[]; load_status: string; original_reference: string }
  original?: unknown
	collection?: { path: string; products: string[]; source_rule_id?: string; source_rule_revision?: number }
  purpose?: string; verification?: Verification
  cves?: string[]
  http_basic_compatible?: boolean; tcp_basic_compatible?: boolean; ssl_basic_compatible?: boolean; dns_basic_compatible?: boolean; compatible?: boolean; compatible_profile?: string; compatibility_reason?: string; promoted?: boolean
  nuclei?: NucleiMetadata; execution_profile?: string; template_id?: string; content_sha256?: string
  purpose_class?: string; purpose_reasons?: string[]; purpose_risk_flags?: string[]; execution_risk_flags?: string[]; auto_run_eligible?: boolean
  fingerprint?: Record<string, unknown>; execution_available?: boolean; runtime_reason?: string
  catalog_only?: boolean; default_disabled_reason?: string
  id: string; kind: RuleKind; name: string; description?: string; engine: 'native' | 'nuclei' | 'httpx-cff' | 'fingers' | 'fingerprinthub' | 'ehole' | 'goby'
  severity: string; enabled: boolean; builtin: boolean; revision: number; tags?: string[]; source?: string
  definition?: Record<string, unknown>; template?: string; match_summary?: string; applies_to?: string[]; source_id?: string
}

export interface SyncSourceDiff {
  revision?: string; snapshot_id?: string
  added: number; updated: number; removed: number; unchanged: number
  preserved_local_edits: number; conflicts: number
  ir_equivalent: number; ir_retained: number
}

export interface SyncSourceProgress {
  source_id: string; name: string
  status: 'queued' | 'running' | 'ready' | 'failed'
  stage: 'queued' | 'fetching' | 'validating' | 'compiling_ir' | 'publishing' | 'done' | 'failed'
  error?: string; started_at?: string; finished_at?: string
  diff?: SyncSourceDiff
}

export interface SyncJob {
  id: string; trigger: 'single' | 'sync_all'; scope: string
  status: 'running' | 'completed' | 'completed_with_errors'
  source_ids: string[]; sources: Record<string, SyncSourceProgress>
  total: number; done: number; succeeded: number; failed: number
  started_at: string; updated_at: string; finished_at?: string
}

export interface SourceSubEngineSummary {
  key: string; label: string; total: number; loaded: number
  exact_duplicates: number; similar_records: number
  ir_equivalent: number; ir_retained: number; ir_catalog_only: number; ir_rejected: number
}

export interface SourceOverviewCard {
  id: string; name: string; repository: string; license: string
  status: 'idle' | 'updating' | 'ready' | 'failed'
  revision?: string; updated_at?: string; error?: string
  ir_snapshot_id?: string; ir_candidate_id?: string; ir_current?: boolean
  kind: 'http_bundle' | 'http_rules' | 'nuclei_catalog'
  merged_contribution: number; dedup_shared: number; enabled_count: number
  local_overrides: number; conflicts_count: number
  ir_breakdown: { equivalent: number; retained: number; catalog_only: number; rejected: number }
  diff_summary?: SyncSourceDiff
  sub_sources?: SourceSubEngineSummary[]
  stats?: {
    bundle?: string; engine_revision?: string
    validation?: Record<string, { total: number; loaded: number; exact_duplicates?: number; similar_records?: number; excluded_active: number; excluded_unsupported: number; compile_failed: number }>
    catalog?: { total: number; purpose: Record<string, number>; protocols: Record<string, number>; risks: Record<string, number>; severities: Record<string, number>; duplicates: { exact_groups: number; exact_entries: number; exact_redundant: number; near_groups: number; near_entries: number }; conflicts: { same_template_id: number; shared_cve: number } }
    total: number; accepted: number; skipped: number; reasons: Record<string, number>
    added: number; updated: number; unchanged: number; preserved: number; retired: number
  }
  samples?: { path: string; reason: string }[]
  incremental?: {
    id?: string; outcome: string; snapshot_id: string; error?: string
    result: {
      stats?: { Added: number; Modified: number; Removed: number; Reused: number; Rejected: number; KeptLastGood: number; AdapterCalls: number; LocalPreserved?: number; Unchanged?: number }
      files?: { added: number; modified: number; deleted: number; records_reused: number; files?: number }
      sources?: Record<string, Record<string, number>>
    }
  }
}

export interface ServiceProbeSpec {
  id: string; service: string; mode: 'active_probe' | 'passive_banner' | 'tls_probe'
  default_port?: string; description: string
}

export interface LibraryOverviewData {
  funnel: {
    raw_upstream_records: number; merged_http_catalog: number; unique_http_catalog: number
    exact_duplicates: number; similar_records: number; dedup_rate_pct: number
    active_http_enabled: number; passive_ir_equivalent: number; passive_retained: number
    active_http_capable: number; wappalyzer_rules: number; wappalyzer_js_dom: number
    catalog_only_http: number; local_modified: number; local_overrides: number
    local_custom: number; conflicts_or_pending: number
  }
  port_service: {
    engine: string; fallback: string
    active_probes_count: number; passive_tls_parsers_count: number
    total_native_capabilities: number; distinct_services_count: number
    matcher_rules_count: number; probes: ServiceProbeSpec[]
  }
  poc_templates: {
    library_total: number; library_enabled: number; library_disabled?: number
    http_basic_total?: number; http_basic_enabled?: number
    tcp_basic_total?: number; tcp_basic_enabled?: number
    ssl_basic_total?: number; ssl_basic_enabled?: number
    dns_basic_total?: number; dns_basic_enabled?: number
    verification_count: number
    upstream_catalog_total: number; upstream_vulnerability_count: number; upstream_compatible_count?: number
  }
  sources: SourceOverviewCard[]
  active_sync_job?: SyncJob | null
  latest_sync_job?: SyncJob | null
}

export interface IncrementalDiffItem {
  lineage_id: string; name: string; source: string; path: string
  change: string; disposition: string; ir_status: string; ir_reason?: string
  duplicate_of?: string; local_modified?: boolean; local_deleted?: boolean; conflict?: string
}

export interface IncrementalSnapshotDetail {
  source_id: string; snapshot_id: string; previous_snapshot_id?: string
  revision: string; schema: string; outcome: string; error?: string
  stats?: Record<string, number>; files?: Record<string, number>
  sources?: Record<string, Record<string, number>>
  ir_breakdown: Record<string, number>
  conflicts_count?: number; preserved_count?: number
  total_matching: number; items: IncrementalDiffItem[]
}
