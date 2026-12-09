export type WebScanOptions = { passive: boolean; active: boolean; js_dom: boolean; screenshot: boolean }
export type ScanSpeed = { scan_speed_profile: 'safe' | 'fast-nomiss' | 'custom'; port_rate_pps: number; port_wait_seconds: number; http_rate_profile: 'safe' | 'fast-nomiss' }

export interface Run {
  scan_speed?: ScanSpeed
  web_scan_options?: WebScanOptions
  id: string
  name: string
  targets: string[]
  input_count?: number
  poc_enabled?: boolean
  finding_count?: number
  verification_finding_count?: number
  discovery_match_count?: number
  check_match_count?: number
  poc_checked_count?: number
  modes: ('port' | 'http')[]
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
  engine?: string
  severity?: string
  finding_status?: string
  evidence?: string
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

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message)
  }
}

export class ApiClient {
  private readonly lifetime = new AbortController()

  constructor(
    private readonly base: string,
    private readonly token: string,
    private readonly onUnauthorized?: () => void,
  ) {}

  get signal() { return this.lifetime.signal }

  dispose() { this.lifetime.abort() }

  private async fetch(path: string, options: RequestInit, timeout: number) {
    const signal = AbortSignal.any([this.signal, options.signal ?? AbortSignal.timeout(timeout)])
    signal.throwIfAborted()
    const response = await fetch(`${this.base}${path}`, { ...options, signal })
    // A response belongs only to the client/session that sent it, even if the
    // transport finishes after cancellation or a later login uses the same token.
    signal.throwIfAborted()
    if (response.status === 401) {
      this.dispose()
      this.onUnauthorized?.()
      throw new ApiError('访问令牌不正确', 401)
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

  async blob(path: string, signal?: AbortSignal): Promise<Blob> {
    const result = await this.fetch(path, {
      signal,
      headers: { Authorization: `Bearer ${this.token}` },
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
        Authorization: `Bearer ${this.token}`,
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

  async request<T>(path: string, options: RequestInit = {}): Promise<T> {
    const text = await this.requestText(path, options)
    this.signal.throwIfAborted()
    options.signal?.throwIfAborted()
    try { return (text ? JSON.parse(text) : undefined) as T } catch { return undefined as T }
  }

  async snapshot<T>(path: string, signal: AbortSignal, previous?: Snapshot<T>): Promise<Snapshot<T>> {
    const text = await this.requestText(path, { signal })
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
  template_id: string; execution_profile?: string; content_sha256?: string; catalog_only?: boolean
  protocols?: string[]; raw?: boolean; capabilities?: string[]; request_count?: number
  purpose_class?: 'fingerprint' | 'vulnerability' | 'mixed' | 'unknown' | 'invalid'
  purpose_reasons?: string[]; risk_flags?: string[]
  default_disabled_reason?: string; runtime_reason?: string; info?: unknown; classification?: unknown
}
export interface LibraryRule {
  source_managed?: boolean; bundle?: string; capabilities?: string[]
  record?: { stable_id?: string; duplicate_of?: string; similar_to?: string; engine: string; source: string; source_revision: string; original_id: string; path: string; index: number; content_hash: string; capabilities: string[]; load_status: string; original_reference: string }
  original?: unknown
	collection?: { path: string; products: string[]; source_rule_id?: string; source_rule_revision?: number }
  purpose?: string; verification?: Verification
  nuclei?: NucleiMetadata; execution_profile?: string; template_id?: string; content_sha256?: string
  purpose_class?: string; purpose_reasons?: string[]; purpose_risk_flags?: string[]; execution_risk_flags?: string[]; auto_run_eligible?: boolean
  fingerprint?: Record<string, unknown>; execution_available?: boolean; runtime_reason?: string
  id: string; kind: RuleKind; name: string; description?: string; engine: 'native' | 'nuclei' | 'httpx-cff' | 'fingers' | 'fingerprinthub' | 'ehole' | 'goby'
  severity: string; enabled: boolean; builtin: boolean; revision: number; tags?: string[]; source?: string
  definition?: Record<string, unknown>; template?: string; match_summary?: string; applies_to?: string[]; source_id?: string
}
