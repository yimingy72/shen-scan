import { useState } from 'react'
import { Alert, App, Button, Input, Modal, Progress, Segmented, Space, Table, Tag, Tooltip } from 'antd'
import {
  CheckCircleOutlined,
  CloseCircleOutlined,
  CloudDownloadOutlined,
  DiffOutlined,
  DownloadOutlined,
  FolderOpenOutlined,
  ImportOutlined,
  SafetyCertificateOutlined,
  SyncOutlined,
} from '@ant-design/icons'
import {
  ApiClient,
  formatTime,
  type IncrementalDiffItem,
  type IncrementalSnapshotDetail,
  type LibraryOverviewData,
  type SourceOverviewCard,
  type SyncJob,
} from './api'
import { LoadError, NoData, number, useLoad } from './ui'
import { downloadSource, saveBlob } from './UpstreamCatalog'
import {
  computeSyncJobPercent,
  formatSyncDiffBadges,
  SOURCE_DISPLAY_NAMES,
  SYNC_STAGE_LABELS,
} from './librarySyncHelpers'

const sourceStatusMeta: Record<SourceOverviewCard['status'], { label: string; color?: string }> = {
  idle: { label: '尚未同步' },
  updating: { label: '同步中', color: 'processing' },
  ready: { label: '已同步', color: 'success' },
  failed: { label: '同步失败', color: 'error' },
}

const changeLabels: Record<string, { label: string; color?: string }> = {
  added: { label: '新增', color: 'success' },
  modified: { label: '变更', color: 'processing' },
  removed: { label: '上游撤回', color: 'default' },
  unchanged: { label: '无变化' },
}

const irStatusLabels: Record<string, { label: string; color?: string }> = {
  equivalent: { label: '被动 IR', color: 'success' },
  retained: { label: '保留执行', color: 'cyan' },
  catalog_only: { label: '仅目录', color: 'default' },
  rejected: { label: '拒绝/冲突', color: 'error' },
}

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
}: {
  overview?: LibraryOverviewData
  onSelectSourcesTab?: () => void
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
        <span>已启用 Nuclei PoC / 兼容</span>
        <div>
          <b>{overview ? number(poc?.library_enabled || 0) : '—'}</b>
          <small>
            兼容 {number(poc?.http_basic_enabled ?? poc?.upstream_compatible_count ?? 0)} · 待审 {number(poc?.upstream_catalog_total || 0)}
          </small>
        </div>
      </div>
      <div className="wb-summary-item">
        <span>端口服务探针</span>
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
            >
              查看来源 →
            </button>
          )}
        </div>
      </div>
    </section>
  )
}

export function SyncDiffModal({
  api,
  target,
  close,
}: {
  api: ApiClient
  target: { source: SourceOverviewCard; snapshotID: string } | null
  close: () => void
}) {
  const { message } = App.useApp()
  const [change, setChange] = useState('changed')
  const [query, setQuery] = useState('')
  const [downloading, setDownloading] = useState(false)

  const path = target
    ? `/library/sources/${encodeURIComponent(target.source.id)}/incremental/${encodeURIComponent(target.snapshotID)}/detail?${new URLSearchParams({
        change,
        q: query.trim(),
        limit: '150',
      })}`
    : null
  const detail = useLoad<IncrementalSnapshotDetail>(api, path)
  const license = useLoad<{ license: string; license_text: string; revision: string }>(
    api,
    target ? `/library/sources/${encodeURIComponent(target.source.id)}/license` : null,
  )

  const downloadLedger = async () => {
    if (!target) return
    setDownloading(true)
    try {
      const blob = await api.blob(
        `/library/sources/${encodeURIComponent(target.source.id)}/incremental/${encodeURIComponent(target.snapshotID)}`,
      )
      saveBlob(`shen-${target.source.id}-${target.snapshotID.slice(0, 12)}.json.gz`, blob)
    } catch (e) {
      message.error(e instanceof Error ? e.message : '下载账本失败')
    } finally {
      setDownloading(false)
    }
  }

  return (
    <Modal
      title={target ? `同步详情与增量差异 · ${SOURCE_DISPLAY_NAMES[target.source.id] || target.source.name}` : '同步详情'}
      open={!!target}
      centered
      width={940}
      footer={null}
      onCancel={close}
      destroyOnHidden
    >
      <div className="wb-modal-body-scroll">
        <LoadError error={detail.error} retry={() => void detail.reload()} />
      {target && (
        <>
          <div className="fp-diff-meta">
            <Space wrap size={6}>
              <Tag color={detail.data?.outcome === 'published' ? 'success' : detail.data?.outcome ? 'warning' : undefined}>
                {detail.data?.outcome === 'published' ? '已原子发布' : detail.data?.outcome || '快照'}
              </Tag>
              <span className="mono muted">Commit {detail.data?.revision?.slice(0, 12) || target.source.revision?.slice(0, 12) || '—'}</span>
              <span className="mono muted">Snapshot {target.snapshotID.slice(0, 12)}</span>
              {detail.data?.ir_breakdown &&
                Object.entries(detail.data.ir_breakdown).map(([k, v]) => (
                  <Tag key={k} color={irStatusLabels[k]?.color}>
                    {irStatusLabels[k]?.label || k} {number(v)}
                  </Tag>
                ))}
            </Space>
            <Space>
              <Button
                size="small"
                icon={<DownloadOutlined />}
                loading={downloading}
                onClick={() => void downloadLedger()}
              >
                下载账本 (.json.gz)
              </Button>
              <Button
                size="small"
                icon={<DownloadOutlined />}
                onClick={() =>
                  void downloadSource(api, target.source.id).catch(e =>
                    message.error(e instanceof Error ? e.message : '下载失败'),
                  )
                }
              >
                下载原库 ZIP
              </Button>
            </Space>
          </div>
          {detail.data?.error && (
            <Alert type="error" showIcon title="增量编译异常" description={detail.data.error} className="inline-alert" />
          )}
          <div className="filter-bar" style={{ paddingInline: 0 }}>
            <Segmented
              size="small"
              value={change}
              onChange={v => setChange(String(v))}
              options={[
                { label: '仅变更项', value: 'changed' },
                { label: '全部条目', value: 'all' },
                { label: '新增', value: 'added' },
                { label: '变更', value: 'modified' },
                { label: '撤回', value: 'removed' },
                { label: '保留本地', value: 'preserved' },
                { label: '冲突/拒绝', value: 'conflict' },
              ]}
            />
            <Input.Search
              className="search-input"
              placeholder="搜索规则名、路径或冲突原因"
              allowClear
              value={query}
              onChange={e => setQuery(e.target.value)}
            />
          </div>
          <Table<IncrementalDiffItem>
            rowKey="lineage_id"
            size="small"
            loading={detail.loading && !detail.data}
            dataSource={detail.data?.items || []}
            pagination={false}
            scroll={{ x: 840, y: 420 }}
            locale={{ emptyText: <NoData text="当前筛选下无差异条目（上游可能无变更）" /> }}
            columns={[
              {
                title: '规则 / 文件',
                key: 'name',
                width: 240,
                render: (_, row) => (
                  <div className="name-cell">
                    <span className="strong">{row.name || row.path}</span>
                    <span className="cell-secondary mono line-clamp">{row.path}</span>
                  </div>
                ),
              },
              {
                title: '子来源',
                dataIndex: 'source',
                width: 115,
                render: (v: string) => <Tag>{v}</Tag>,
              },
              {
                title: '上游变化',
                dataIndex: 'change',
                width: 95,
                render: (v: string) => {
                  const meta = changeLabels[v] || { label: v }
                  return <Tag color={meta.color}>{meta.label}</Tag>
                },
              },
              {
                title: 'IR 编译状态',
                dataIndex: 'ir_status',
                width: 110,
                render: (v: string) => {
                  const meta = irStatusLabels[v] || { label: v }
                  return <Tag color={meta.color}>{meta.label}</Tag>
                },
              },
              {
                title: '保护 / 冲突 / 去重说明',
                key: 'notes',
                render: (_, row) => (
                  <Space size={4} wrap>
                    {row.local_modified && <Tag color="warning">保留本地修改</Tag>}
                    {row.local_deleted && <Tag color="default">本地已删除</Tag>}
                    {row.duplicate_of && <Tag>重复项</Tag>}
                    {row.conflict && <span className="error-text">{row.conflict}</span>}
                    {!row.conflict && row.ir_reason && <span className="muted">{row.ir_reason}</span>}
                  </Space>
                ),
              },
            ]}
          />
          <div className="table-pagination" style={{ paddingInline: 0 }}>
            <span>
              匹配 {number(detail.data?.total_matching || 0)} 条
              {(detail.data?.total_matching || 0) > 150 ? '（仅展示前 150 条）' : ''}
            </span>
            {license.data?.license && (
              <Tooltip title={license.data.license_text}>
                <span className="muted">
                  <SafetyCertificateOutlined /> {license.data.license}
                </span>
              </Tooltip>
            )}
          </div>
        </>
      )}
      </div>
    </Modal>
  )
}

export function SourceSyncPanel({
  api,
  overview,
  activeJob,
  busyIDs,
  onSyncSource,
  onOpenImport,
  onOpenCatalog,
}: {
  api: ApiClient
  overview?: LibraryOverviewData
  activeJob?: SyncJob | null
  busyIDs: string[]
  onSyncSource: (id: string) => void
  onOpenImport: (preset?: 'json' | 'nuclei' | 'fingers') => void
  onOpenCatalog: () => void
}) {
  const [diffTarget, setDiffTarget] = useState<{ source: SourceOverviewCard; snapshotID: string } | null>(null)
  const sources = overview?.sources || []

  if (!sources.length) return null

  return (
    <>
      <section className="fp-source-grid" aria-label="指纹来源同步状态">
        {sources.map(source => {
          const progress = activeJob?.sources?.[source.id]
          const isUpdating =
            source.status === 'updating' ||
            busyIDs.includes(source.id) ||
            progress?.status === 'running' ||
            progress?.status === 'queued'
          const statusMeta = sourceStatusMeta[isUpdating ? 'updating' : source.status]
          const diffBadges = formatSyncDiffBadges(source.diff_summary)
          const snapshotID = source.incremental?.snapshot_id || source.ir_snapshot_id || source.ir_candidate_id

          return (
            <article key={source.id} className="fp-source-card">
              <div className="fp-source-head">
                <div className="fp-source-title">
                  <h3>{SOURCE_DISPLAY_NAMES[source.id] || source.name}</h3>
                  <a href={source.repository} target="_blank" rel="noreferrer" className="muted">
                    {source.repository.replace('https://github.com/', '')}
                  </a>
                </div>
                <Tag color={statusMeta.color}>
                  {isUpdating && progress?.stage
                    ? SYNC_STAGE_LABELS[progress.stage] || statusMeta.label
                    : statusMeta.label}
                </Tag>
              </div>

              <div className="fp-source-meta">
                <span className="mono">{source.revision ? source.revision.slice(0, 10) : '未拉取'}</span>
                <span>·</span>
                <span>{formatTime(source.updated_at)}</span>
                {source.local_overrides > 0 && (
                  <>
                    <span>·</span>
                    <span className="amber">本地覆盖 {number(source.local_overrides)}</span>
                  </>
                )}
              </div>

              <div className="fp-source-counts">
                <div>
                  <span>原始条目</span>
                  <b>{number(source.stats?.total || 0)}</b>
                </div>
                <div>
                  <span>{source.kind === 'nuclei_catalog' ? '指纹候选' : '合并贡献'}</span>
                  <b>{number(source.merged_contribution)}</b>
                </div>
                <div>
                  <span>去重 / 重复</span>
                  <b>{number(source.dedup_shared)}</b>
                </div>
                <div>
                  <span>{source.kind === 'nuclei_catalog' ? 'IR 目录' : '当前生效'}</span>
                  <b>
                    {source.kind === 'nuclei_catalog'
                      ? number(source.ir_breakdown?.catalog_only || source.stats?.accepted || 0)
                      : number(source.enabled_count)}
                  </b>
                </div>
              </div>

              {!!source.sub_sources?.length && (
                <div className="fp-subsource-list">
                  {source.sub_sources.map(sub => (
                    <Tooltip
                      key={sub.key}
                      title={`原始 ${number(sub.total)} · 装载 ${number(sub.loaded)} · 重复 ${number(sub.exact_duplicates)} · IR 等价 ${number(sub.ir_equivalent)}`}
                    >
                      <span className="fp-subsource-chip">
                        {sub.label} <b>{number(sub.loaded)}</b>
                        {sub.exact_duplicates > 0 && <em className="muted"> (-{sub.exact_duplicates})</em>}
                      </span>
                    </Tooltip>
                  ))}
                </div>
              )}

              {!!diffBadges.length && (
                <div className="fp-diff-badges">
                  {diffBadges.map(b => (
                    <Tag
                      key={b.label}
                      color={
                        b.tone === 'neutral'
                          ? undefined
                          : b.tone === 'amber'
                            ? 'warning'
                            : b.tone === 'red'
                              ? 'error'
                              : b.tone === 'green'
                                ? 'success'
                                : 'processing'
                      }
                    >
                      {b.label} {number(b.value)}
                    </Tag>
                  ))}
                </div>
              )}

              {source.error && (
                <Alert
                  type="error"
                  showIcon
                  title="上次同步失败，原生效库已保留"
                  description={source.error}
                  className="fp-source-error"
                />
              )}

              <div className="fp-source-actions">
                <Button
                  size="small"
                  type="primary"
                  ghost
                  icon={<CloudDownloadOutlined />}
                  loading={isUpdating}
                  onClick={() => onSyncSource(source.id)}
                >
                  同步
                </Button>
                <Button
                  size="small"
                  icon={<DiffOutlined />}
                  disabled={!snapshotID}
                  onClick={() => snapshotID && setDiffTarget({ source, snapshotID })}
                >
                  同步详情
                </Button>
                {source.id === 'fingers' ? (
                  <Button size="small" icon={<ImportOutlined />} onClick={() => onOpenImport('fingers')}>
                    导入包
                  </Button>
                ) : source.id === 'nuclei-templates' ? (
                  <Button size="small" icon={<FolderOpenOutlined />} onClick={onOpenCatalog}>
                    上游目录
                  </Button>
                ) : (
                  <Button size="small" icon={<ImportOutlined />} onClick={() => onOpenImport('json')}>
                    手工导入
                  </Button>
                )}
              </div>
            </article>
          )
        })}
      </section>
      <SyncDiffModal api={api} target={diffTarget} close={() => setDiffTarget(null)} />
    </>
  )
}
