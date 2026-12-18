export type ManualProxyScheme = 'http' | 'https' | 'socks5' | 'socks5h'
export type ProxyPoolScheme = ManualProxyScheme | 'socks4'
export type ProxyRegion = 'cn' | 'overseas' | 'unknown'

export interface ManualProxy {
  id: string
  scheme: ManualProxyScheme
  host: string
  region_hint: ProxyRegion
  tyc_ok: boolean
  tyc_checked_at?: string | null
  port: number
  username: string
  has_password: boolean
  egress_ip?: string | null
  egress_checked_at?: string | null
  enabled: boolean
  status: string
  latency_ms?: number | null
  failure_count: number
  cooldown_seconds: number
  last_error: string
  last_tested_at?: string | null
  created_at: string
  updated_at: string
}

export interface ManualProxyRequest {
  proxy_url: string
  enabled: boolean
  region_hint?: ProxyRegion | null
  keep_password?: boolean
  clear_password?: boolean
}

export interface ProxyImportErrorItem {
  line: number
  detail: string
}

export interface ManualProxyImportResponse {
  added: number
  duplicates: number
  invalid: number
  errors: ProxyImportErrorItem[]
  failed?: number
  deferred_cooldown?: number
  notice?: string
}

export interface ManualProxyTestResponse {
  status: 'ok'
  proxy_id: string
  latency_ms: number
  target: string
}

export interface SubdomainApiSettingsView {
  fofa_email: string
  has_fofa_key: boolean
  has_hunter_key: boolean
  updated_at?: string | null
}

export interface InfraSettingsResponse {
  manual_proxies: ManualProxy[]
  proxy_pool: 'manual'
  proxy_pool_notice: string
  subdomain_api: SubdomainApiSettingsView
  proxy_summary?: {
    manual_enabled: number
    manual_routable: number
    pool_active: number
    total_routable: number
    cn_routable: number
    global_routable: number
  } | null
}

export interface ProxyPoolCapabilities {
  global_ok?: boolean
  icp_ok?: boolean
  tyc_ok?: boolean
}

export type ProxyPoolCleanupScope = 'dead' | 'unhealthy'

export interface ProxyPoolNode {
  id: string
  url: string
  scheme: ProxyPoolScheme
  source: string
  hunter_query: string
  status: 'active' | 'degraded' | 'error' | 'probing' | 'dead'
  latency_ms?: number | null
  success_count: number
  fail_count: number
  last_probe_at?: string | null
  last_ok_at?: string | null
  last_error: string
  created_at: string
  disabled_at?: string | null
  has_credentials: boolean
  sources: string[]
  region: ProxyRegion
  capabilities: ProxyPoolCapabilities
  stage1_ok?: boolean | null
  tls_ok?: boolean | null
  approved?: boolean
}

export interface ProxyPoolNodeList {
  items: ProxyPoolNode[]
  total: number
  counts: {
    active?: number
    degraded?: number
    probing?: number
    error?: number
    dead?: number
    total?: number
    cleanable?: number
    [key: string]: number | undefined
  }
  filtered_counts?: Record<string, number>
}

export interface ProxyPoolQueryParams {
  status?: string
  source?: string
  protocol?: string
  region?: string
  capability?: string
  keyword?: string
  limit?: number
  offset?: number
}

export interface ProxyPoolManualResponse {
  added: number
  duplicates: number
  invalid: number
  errors: ProxyImportErrorItem[]
  probing: number
  failed?: number
}

export interface ProxyPoolProbeItem {
  id: string
  status: string
  latency_ms?: number | null
  error: string
  skipped: boolean
  success: boolean
}

export interface ProxyPoolProbeResponse {
  items: ProxyPoolProbeItem[]
  ok: number
  failed: number
  skipped: number
  limited: boolean
  message: string
}

export interface ProxyPoolNodeTestResponse {
  status: 'ok'
  node_id: string
  latency_ms: number
  target: string
}

export interface ProxyPoolSummary {
  total: number
  routable: number
  ready: number
  cooling: number
  probing: number
  dead: number
  disabled: number
  icp_ok: number
  cn_ok: number
  tyc_ok: number
  global_ok: number
  manual_total: number
  manual_ready: number
  manual_icp_ok: number
  manual_tyc_ok: number
  pool_total: number
  pool_active: number
  pool_degraded?: number
  pool_error?: number
  pool_dead?: number
  pool_probing?: number
  pool_icp_ok: number
  pool_tyc_ok: number
}

export interface ProxyProbeAllParams {
  ids?: string[]
  status?: string
  source?: string
  protocol?: string
  region?: string
  capability?: string
  keyword?: string
  include_dead?: boolean
}

export interface ManualProxyProbeAllParams {
  ids?: string[]
  status?: string
  protocol?: string
  keyword?: string
}

export interface ProxyProbeStatus {
  job_id?: string | null
  scope: 'pool' | 'manual'
  status: 'idle' | 'running' | 'succeeded' | 'failed'
  running: boolean
  already_running?: boolean
  total: number
  done: number
  healthy: number
  ok: number
  failed: number
  skipped: number
  limited: boolean
  started_at?: string | null
  finished_at?: string | null
  message: string
  filters?: Record<string, unknown>
}

export interface HunterQuery {
  id: string
  syntax: string
  label: string
  page_size: number
  pages: number
  enabled: boolean
  running: boolean
  last_run_at?: string | null
  last_hit_count: number
  last_total: number
  last_error: string
  created_at: string
  updated_at: string
}

export interface HunterQueryValues {
  syntax: string
  label: string
  page_size: number
  pages: number
  enabled: boolean
}

export interface HunterQueryList {
  items: HunterQuery[]
  total: number
}

export interface HunterQueryRunResponse {
  query: HunterQuery
  total: number
  records: number
  added: number
  duplicate: number
  cooldown_skipped: number
  rejected: number
  probing: number
  message: string
}

export interface HunterBalance {
  configured: boolean
  rest_free_point?: number | null
  day_free_point?: number | null
  rest_equity_point?: number | null
  masked_key: string
  egress: string
}

export type HunterEgressMode = 'proxy' | 'direct'

export interface ProxyPoolSettings {
  hunter_key_masked: string
  has_hunter_key: boolean
  fetch_interval_seconds: number
  probe_interval_seconds: number
  probe_concurrency: number
  failure_threshold: number
  cleanup_days: number
  hunter_source_daily_max_points?: number
  hunter_egress_mode?: HunterEgressMode
  allow_direct_bootstrap?: boolean
  last_fetch_at?: string | null
  last_probe_at?: string | null
  last_error: string
  updated_at?: string | null
}

export interface ProxyPoolSettingsUpdate {
  hunter_key?: string | null
  fetch_interval_seconds?: number
  probe_interval_seconds?: number
  probe_concurrency?: number
  failure_threshold?: number
  cleanup_days?: number
  hunter_source_daily_max_points?: number
  hunter_egress_mode?: HunterEgressMode
  allow_direct_bootstrap?: boolean
}

export interface ProxySourceStats {
  status?: string
  raw?: number
  unique?: number
  added?: number
  duplicate?: number
  cooldown_skipped?: number
  stage1_ok?: number
  tls_ok?: number
  global_ok?: number
  cn_ok?: number
  survival_rate?: number
  p50_ms?: number | null
  error?: string
  reason_message?: string
  skipped_reasons?: string[]
  egress_used?: string
}

export interface ProxySource {
  id: string
  kind: string
  label: string
  protocols: string[]
  enabled: boolean
  tier: string
  refresh_seconds: number
  configured: boolean
  running: boolean
  last_run_id?: string | null
  last_run_at?: string | null
  next_due_at?: string | null
  last_error: string
  effective_daily_max_points?: number
  egress_mode?: HunterEgressMode
  allow_direct_bootstrap?: boolean
  status_note?: string
  stats?: ProxySourceStats
}

export interface ProxySourceEnqueueResponse {
  run_id: string
  status: string
  source_ids: string[]
  message: string
}

export type ProxyInventoryMode = 'add' | 'recheck'

export interface ProxyInventoryStatus {
  enabled: boolean
  count: number | null
  message: string
}

export interface ProxyInventoryResult {
  run_id: string | null
  status: string
  mode: ProxyInventoryMode
  requested: number
  unique: number
  duplicate: number
  existing: number
  added: number
  checked: number
  ok: number
  failed: number
  skipped: number
  missing: number
  errors: string[]
  message: string
}

export interface ProxySourceRun {
  run_id?: string
  id?: string
  status: string
  phase?: string
  fetched?: number
  unique?: number
  added?: number
  rejected?: number
  stage1_done?: number
  stage1_ok?: number
  stage2_done?: number
  tls_ok?: number
  global_ok?: number
  cn_ok?: number
  errors?: number
  error?: string
  reason_message?: string
  skipped_reasons?: string[]
  egress_used?: string
  started_at?: string
  finished_at?: string | null
  message?: string
  source_ids?: string[]
  summary?: Omit<Partial<ProxyInventoryResult>, 'errors'> & {
    errors?: string[] | number
    error?: string
    reason_message?: string
    skipped_reasons?: string[]
    egress_used?: string
  }
}

export interface CredentialFieldSpec {
  name: string
  label: string
  secret: boolean
  required: boolean
  input_type: string
  max_length?: number
  help?: string
}

export interface SourceTestQuota {
  remaining?: number | null
  limit?: number | null
  unit?: string | null
  plan?: string | null
  note?: string | null
}

export interface SourceErrorDetail {
  code?: string
  message?: string
  field?: string | null
  retryable?: boolean
  retry_after_ms?: number | null
  retry_at?: string
}

export interface SourceTestResult {
  source_id?: string
  status?: string
  mode: string
  ok: boolean
  latency_ms: number | null
  checked_at: string
  persisted?: boolean
  wait_ms?: number
  settings_revision?: number
  credential_revision?: number
  checks: Record<string, string>
  quota_consumed?: boolean
  quota?: SourceTestQuota
  error?: SourceErrorDetail | string | null
  hint?: string | null
  http_status?: number | null
}

export type ProxyStrategyMode = 'pool' | 'cn_pool' | 'overseas_pool' | 'direct'

export interface SubdomainSourceItem {
  id: string
  name: string
  category: string
  description: string
  homepage: string
  docs_url?: string
  key_url?: string | null
  availability: 'supported' | 'experimental' | 'retired' | string
  auth_mode: 'none' | 'optional' | 'required' | string
  credential_fields: CredentialFieldSpec[]
  credential_status: Record<string, { configured: boolean }>
  public_values: Record<string, string>
  configured: boolean
  missing_fields: string[]
  enabled: boolean
  eligible: boolean
  blocked_reason?: string | null
  credential_error?: SourceErrorDetail | string | null
  network_transport: 'http' | 'system_dns' | string
  proxy_mode: ProxyStrategyMode | string
  allowed_proxy_modes: string[]
  timeout_seconds: number
  max_concurrency: number
  quota_note?: string
  last_test?: SourceTestResult | null
  revision: number
  credential_revision: number
  updated_at?: string | null
}

export interface SubdomainSourceCatalog {
  catalog_version: string
  policy: {
    http_proxy_required?: boolean
    dns_mode: string
    secret_readback: string
  }
  groups: Array<{ id: string; label: string }>
  proxy_pools: Record<string, { available_count: number }>
  items: SubdomainSourceItem[]
}

export interface SubdomainSourcePatch {
  enabled?: boolean
  proxy_mode?: string
  credentials?: Record<string, string>
}

export interface SubdomainSourceTestRequest {
  mode?: 'connectivity' | 'credentials'
  credentials?: Record<string, string>
  proxy_mode?: string
  allow_quota_consumption?: boolean
}

export interface SubdomainSourceBatchTestResponse {
  items: SourceTestResult[]
  ok: number
  skipped: number
  failed: number
}
