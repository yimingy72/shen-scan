export type IcwRunStatus =
  | 'queued'
  | 'running'
  | 'succeeded'
  | 'partial'
  | 'failed'
  | 'cancelled'
  | string

export type IntelKind = 'collection' | 'subdomain'

export const ICW_PROVIDER_OPTIONS = [
  { value: 'tianyancha', label: '天眼查' },
] as const

export type IcwProviderId = (typeof ICW_PROVIDER_OPTIONS)[number]['value']

export interface IcwHealth {
  enabled?: boolean
  status: string
  credentials_key_ok?: boolean
}

export interface CollectionCreateValues {
  keyword: string
  providers: IcwProviderId[]
  depth: number
  holding_percent: number
}

export interface CollectionRun {
  id: string
  keyword: string
  provider: string
  providers: string[]
  depth: number
  holding_percent: number | string
  include_branches: boolean
  fields: string[]
  status: IcwRunStatus
  attempts: number
  progress: number
  total?: number | null
  icp_cache_hits: number
  icp_live_queries: number
  icp_retry_of?: string | null
  error?: string | null
  created_at: string
  started_at?: string | null
  finished_at?: string | null
}

export interface CollectionRunDetail extends CollectionRun {
  request: {
    kind: 'enterprise'
    keyword: string
    providers: string[]
    provider?: string | null
    depth: number
    holding_percent: number | string
    include_branches: boolean
    fields: string[]
  }
}

export interface CollectionRunListResponse {
  items: CollectionRun[]
  total: number
}

export interface IcpCompanyRow {
  company_name: string
  status: 'unknown' | 'pending' | 'running' | 'complete' | 'incomplete'
  record_count: number
  reported_total: number | null
  attempts: number
  page_requests: number
  from_cache: boolean
  reason: string
  updated_at: string
}

export interface IcpCompaniesResponse {
  items: IcpCompanyRow[]
  total: number
  counts: {
    all_count?: number
    pending_count?: number
    empty_count?: number
    found_count?: number
    pending_state_count?: number
    complete_state_count?: number
    zero_state_count?: number
    failed_state_count?: number
    unknown_state_count?: number
    [key: string]: number | undefined
  }
}

export interface HistoryItem {
  id: string
  kind: IntelKind
  title: string
  status: IcwRunStatus
  created_at: string
  started_at?: string | null
  finished_at?: string | null
  summary: {
    providers?: string[]
    depth?: number
    holding_percent?: number | string
    progress?: number
    total?: number | null
    domains?: string[]
    domain_count?: number
    discovered?: number
    phase?: string
  }
}

export interface HistoryListResponse {
  items: HistoryItem[]
  total: number
}

export interface InvestmentRow {
  parent_name: string
  child_name: string
  holding_percent?: number | string | null
  holding_unknown?: boolean
  depth: number
  source: string
}

export interface IcpRow {
  unit_name: string
  main_licence: string
  service_licence: string
  domain: string
  nature_name: string
  update_time: string
  source: string
}

export interface ShareholderRow {
  name: string
  company: string
  holding_percent?: number | null
  source: string
}

export interface QueryResponse {
  run: CollectionRun
  investments: InvestmentRow[]
  shareholders: ShareholderRow[]
  icp_records: IcpRow[]
  source_errors: string[]
  unknown_holding_percent_count?: number
  relationship_cursor: number
  result_cursor: number
}

export interface CollectionDelta {
  relationship_cursor: number
  result_cursor: number
  investments: InvestmentRow[]
  icp_records: IcpRow[]
}

export interface SubdomainSourceSelection {
  mode: 'all_enabled' | 'free_only' | 'custom'
  source_ids?: string[]
}

export interface SubdomainOptions {
  passive: boolean
  brute_force: boolean
  deep_scan: boolean
  http_probe: boolean
  source_selection?: SubdomainSourceSelection
  dictionary?: 'small' | 'medium' | 'large'
  checks?: 'dns_only' | 'web_metadata'
}

export interface SubdomainRun {
  id: string
  title?: string
  domains: string[]
  domain_count?: number
  source_run_ids: string[]
  options: SubdomainOptions
  status: IcwRunStatus
  phase: string
  attempts: number
  progress: number
  total?: number | null
  discovered: number
  warnings: unknown[]
  error?: string | null
  created_at: string
  started_at?: string | null
  finished_at?: string | null
  selected_sources?: string[]
  skipped_sources?: Array<{ source_id: string; reason: string }>
}

export interface SubdomainRunListResponse {
  items: SubdomainRun[]
  total: number
}

export interface SubdomainResultItem {
  id: number
  run_id: string
  stream_seq: number
  root_domain: string
  hostname: string
  ips: string[]
  canonical_name: string
  dns_status: string
  wildcard: boolean
  http_url: string
  http_status?: number | null
  title: string
  sources: string[]
  discovered_at: string
  cdn?: { is_cdn: boolean; provider: string | null; confidence: string | null } | null
  wildcard_reason?: string | null
}

export type SubdomainResultView = 'all' | 'web' | 'wildcard'

export type SubdomainResultCounts = Record<SubdomainResultView, number>

export interface SubdomainResultsResponse {
  run_id: string
  items: SubdomainResultItem[]
  total: number
  counts: SubdomainResultCounts
}

export interface IcpDomainRun {
  id: string
  keyword: string
  created_at: string
  domains: string[]
}

export interface PipelineStage {
  id: 'discovery' | 'investment' | 'icp' | 'subdomain_sources' | 'dns' | 'http' | 'persist' | string
  label: string
  status: string
  unit: string
  discovered: number
  completed: number
  succeeded: number
  zero: number
  failed: number
  queued: number
  inflight: number
  total: number | null
  total_known: boolean
  rate_per_sec: number | null
  elapsed_ms: number
  wait_reason?: string | null
  retry_at?: string | null
  source_counts?: Record<string, number>
}

export interface PipelineCompletenessDetail {
  id: string
  label: string
  unit: string
  pending_items: number
  incomplete_items: number
}

export interface PipelineCompleteness {
  complete: boolean
  pending_items: number
  incomplete_items: number
  details?: PipelineCompletenessDetail[]
}

export interface PipelinePool {
  routable: number
  healthy: number
  cooling: number
  dead: number
  active_lanes: number
}

export interface PipelineProgress {
  schema_version: number
  run_id: string
  run_kind: IntelKind
  status: string
  observed_at: string
  elapsed_ms: number
  producer_sealed: boolean
  stages: PipelineStage[]
  unknown_holding_percent_count?: number
  completeness: PipelineCompleteness
  pool?: PipelinePool
}

export interface OverviewRuns {
  running: number
  queued: number
  succeeded_today: number | null
  partial_today: number | null
  failed_today: number | null
  total_companies_verified: number | null
  total_subdomains_discovered: number | null
}

export interface OverviewProxies {
  total: number
  routable: number
  ready: number
  cooling: number
  probing: number
  dead: number
  disabled: number
  cn_ready: number
  global_ready: number
  icp_ready?: number
  tyc_ready?: number
  manual_total?: number
  manual_ready?: number
  manual_icp_ok?: number
  manual_tyc_ok?: number
  pool_total?: number
  pool_active?: number
  pool_icp_ok?: number
  pool_tyc_ok?: number
  global_cooldown_until?: string | null
  last_probe_at?: string | null
}

export interface OverviewActiveRun {
  id: string
  kind: IntelKind
  title: string
  status: string
  phase: string
  progress: number
  total: number | null
  elapsed_ms: number
  rate_per_min: number | null
  started_at: string | null
}

export interface OverviewResponse {
  schema_version: number
  server_time: string
  degraded?: boolean
  runs: OverviewRuns
  proxies: OverviewProxies
  active_runs: OverviewActiveRun[]
  recent_runs: HistoryItem[]
}

export interface SubdomainSource {
  id: string
  name: string
  category: string
  description: string
  homepage: string
  key_url?: string | null
  availability: string
  auth_mode: string
  configured: boolean
  missing_fields: string[]
  enabled: boolean
  eligible: boolean
  blocked_reason?: string | null
  network_transport: string
  proxy_mode: string
  allowed_proxy_modes: string[]
  timeout_seconds: number
  max_concurrency: number
  quota_note?: string
  revision: number
  credential_revision: number
  updated_at?: string | null
}

export interface SourceCatalog {
  catalog_version: string
  policy: { dns_mode: string; secret_readback: string }
  groups: { id: string; label: string }[]
  proxy_pools: Record<string, { available_count: number }>
  items: SubdomainSource[]
}

export interface SourceExecution {
  root_domain: string
  source_id: string
  status: string
  candidate_count: number
  pages: number
  requests: number
  cache_hit: boolean
  elapsed_ms: number
  coverage_note?: string
  error?: string | { message?: string } | null
}

export interface SourceExecutionsSummary {
  total_rows: number
  succeeded: number
  partial?: number
  failed: number
  running: number
  skipped: number
  queued: number
  cancelled?: number
}

export interface SourceExecutionsResponse {
  run_id: string
  items: SourceExecution[]
  total: number
  limit: number
  offset: number
  summary: SourceExecutionsSummary
}

export interface SettingsOverviewResponse {
  manual_proxies: Array<{
    id: string
    scheme: string
    host: string
    port: number
    enabled: boolean
    status: string
    cooldown_seconds?: number
  }>
  proxy_pool: 'manual'
  proxy_pool_notice?: string
  proxy_summary?: {
    manual_enabled: number
    manual_routable: number
    pool_active: number
    total_routable: number
    cn_routable: number
    global_routable: number
  }
}

export interface IntelTaskSeed {
  kind: IntelKind
  target?: string
  domains?: string[]
  sourceRunIds?: string[]
}
