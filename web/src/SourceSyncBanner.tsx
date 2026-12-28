import { Button, Progress, Space, Tag } from 'antd'
import { CheckCircleOutlined, CloseCircleOutlined, SyncOutlined } from '@ant-design/icons'
import type { LibraryOverviewData, SyncJob } from './api'
import { number } from './ui'
import {
  computeSyncJobPercent,
  formatSyncDiffBadges,
  SOURCE_DISPLAY_NAMES,
  SYNC_STAGE_LABELS,
} from './librarySyncHelpers'

export function SyncJobBanner({
  job,
  dismiss,
}: {
  job: SyncJob
  dismiss: () => void
}) {
  const running = job.status === 'running'
  const percent = computeSyncJobPercent(job)
  const items = job.source_ids.map(id => job.sources[id]).filter(Boolean)

  return (
    <section className={`fp-sync-banner ${job.status}`} aria-live="polite">
      <div className="fp-sync-banner-head">
        <Space size={8} wrap>
          {running ? (
            <SyncOutlined spin className="blue" />
          ) : job.status === 'completed' ? (
            <CheckCircleOutlined className="green" />
          ) : (
            <CloseCircleOutlined className="red" />
          )}
          <strong>
            {running
              ? `正在同步指纹库（${job.done}/${job.total}）`
              : job.status === 'completed'
                ? `同步完成（成功 ${job.succeeded}/${job.total}）`
                : `同步完成，${job.failed} 个来源失败`}
          </strong>
          <span className="muted mono">{job.scope === 'http' ? 'HTTP 指纹源' : job.scope === 'all' ? '全部来源' : '单源同步'}</span>
        </Space>
        <span className="bar-spacer" />
        {!running && (
          <Button size="small" type="text" onClick={dismiss}>
            收起
          </Button>
        )}
      </div>
      <Progress
        percent={percent}
        size="small"
        status={job.status === 'completed_with_errors' ? 'exception' : running ? 'active' : 'success'}
        showInfo={false}
      />
      <div className="fp-sync-job-sources">
        {items.map(item => {
          const badges = formatSyncDiffBadges(item.diff)
          return (
            <div key={item.source_id} className="fp-sync-job-item">
              <span className="strong">{SOURCE_DISPLAY_NAMES[item.source_id] || item.name}</span>
              <Tag
                color={
                  item.status === 'failed'
                    ? 'error'
                    : item.status === 'ready'
                      ? 'success'
                      : item.status === 'running'
                        ? 'processing'
                        : undefined
                }
              >
                {SYNC_STAGE_LABELS[item.stage] || item.stage}
              </Tag>
              {badges.map(b => (
                <Tag key={b.label} color={b.tone === 'neutral' ? undefined : b.tone === 'amber' ? 'warning' : b.tone === 'red' ? 'error' : b.tone === 'green' ? 'success' : 'processing'}>
                  {b.label} {number(b.value)}
                </Tag>
              ))}
              {item.error && <span className="error-text">{item.error}</span>}
            </div>
          )
        })}
      </div>
    </section>
  )
}

export function MergeFunnelStrip({
  overview,
  onSelectSourcesTab,
  onPrefetchSources,
}: {
  overview?: LibraryOverviewData
  onSelectSourcesTab?: () => void
  onPrefetchSources?: () => void
}) {
  const f = overview?.funnel
  const poc = overview?.poc_templates
  const ps = overview?.port_service
  const sources = overview?.sources || []
  const syncingCount = sources.filter(s => s.status === 'updating').length
  const failedCount = sources.filter(s => s.status === 'failed').length
  const readyCount = sources.filter(s => s.status === 'ready').length

  return (
    <section className="wb-summary-strip" aria-label="指纹库核心指标">
      <div className="wb-summary-item">
        <span>去重 HTTP 指纹</span>
        <div>
          <b>{overview ? number(f?.unique_http_catalog ?? f?.merged_http_catalog) : '—'}</b>
          <small>
            生效 {number(f?.active_http_enabled || 0)} · 去重 {f?.dedup_rate_pct ?? 0}%
          </small>
        </div>
      </div>
      <div className="wb-summary-item">
        <span>漏洞指纹</span>
        <div>
          <b>{overview ? number(poc?.library_enabled || 0) : '—'}</b>
          <small>
            已启用 / 兼容 {number(poc?.upstream_compatible_count ?? ((poc?.http_basic_enabled ?? 0) + (poc?.tcp_basic_enabled ?? 0)))} · 待审 {number(poc?.upstream_catalog_total || 0)}
            {(poc?.http_basic_enabled !== undefined || poc?.tcp_basic_enabled !== undefined) && ` · HTTP ${number(poc?.http_basic_enabled ?? 0)} / TCP ${number(poc?.tcp_basic_enabled ?? 0)}`}
          </small>
        </div>
      </div>
      <div className="wb-summary-item">
        <span>端口指纹</span>
        <div>
          <b>{overview ? number(ps?.total_native_capabilities || 0) : '—'}</b>
          <small>
            主动 {number(ps?.active_probes_count || 0)} + 被动 {number(ps?.passive_tls_parsers_count || 0)}
          </small>
        </div>
      </div>
      <div className="wb-summary-item">
        <span>来源同步状态</span>
        <div>
          <b>
            {syncingCount > 0
              ? `同步中 ${syncingCount}`
              : failedCount > 0
                ? `${failedCount} 个失败`
                : `${readyCount}/${sources.length || 0} 就绪`}
          </b>
          {onSelectSourcesTab && (
            <button
              type="button"
              className="text-link"
              style={{ fontSize: 11 }}
              onClick={onSelectSourcesTab}
              onMouseEnter={onPrefetchSources}
              onFocus={onPrefetchSources}
            >
              查看来源 →
            </button>
          )}
        </div>
      </div>
    </section>
  )
}
