import { useState } from 'react'
import { Alert, App, Button, Input, Modal, Segmented, Space, Table, Tag, Tooltip } from 'antd'
import {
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
import { LoadError, NoData, number, saveBlob, useLoad } from './ui'
import {
  formatSyncDiffBadges,
  SOURCE_DISPLAY_NAMES,
  SYNC_STAGE_LABELS,
} from './librarySyncHelpers'
export { MergeFunnelStrip, SyncJobBanner } from './SourceSyncBanner'

async function downloadSource(api: ApiClient, id: string) {
  saveBlob(`shen-${id}-upstream.zip`, await api.blob(`/library/sources/${encodeURIComponent(id)}/export`))
}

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
  onSelectSource,
}: {
  api: ApiClient
  overview?: LibraryOverviewData
  activeJob?: SyncJob | null
  busyIDs: string[]
  onSyncSource: (id: string) => void
  onOpenImport: (preset?: 'json' | 'nuclei' | 'fingers') => void
  onOpenCatalog: () => void
  onSelectSource?: (target: { tab: 'http' | 'poc'; sourceID?: string; engine?: string }) => void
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
                  <h3>
                    {onSelectSource ? (
                      <button
                        type="button"
                        className="text-link fp-source-title-link"
                        onClick={() => onSelectSource({ tab: 'http', sourceID: source.id })}
                      >
                        {SOURCE_DISPLAY_NAMES[source.id] || source.name}
                      </button>
                    ) : (
                      SOURCE_DISPLAY_NAMES[source.id] || source.name
                    )}
                  </h3>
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
                  <span>{source.kind === 'nuclei_catalog' ? 'HTTP 指纹' : '合并贡献'}</span>
                  <b>{number(source.merged_contribution)}</b>
                </div>
                <div>
                  <span>去重 / 重复</span>
                  <b>{number(source.dedup_shared)}</b>
                </div>
                <div>
                  <span>{source.kind === 'nuclei_catalog' ? 'HTTP 生效' : '当前生效'}</span>
                  <b>{number(source.enabled_count)}</b>
                </div>
              </div>

              {source.id === 'fingers' && !!source.sub_sources?.length && (
                <div className="fp-subsource-list">
                  {source.sub_sources.map(sub => {
                    const clickable = !!onSelectSource && sub.key !== 'aliases'
                    const content = (
                      <>
                        {sub.label} <b>{number(sub.loaded)}</b>
                        {sub.exact_duplicates > 0 && <em className="muted"> (-{sub.exact_duplicates})</em>}
                      </>
                    )
                    return (
                      <Tooltip
                        key={sub.key}
                        title={`原始 ${number(sub.total)} · 装载 ${number(sub.loaded)} · 重复 ${number(sub.exact_duplicates)} · IR 等价 ${number(sub.ir_equivalent)}`}
                      >
                        {clickable ? (
                          <button
                            type="button"
                            className="fp-subsource-chip fp-subsource-link"
                            onClick={() => onSelectSource?.({ tab: 'http', sourceID: 'fingers', engine: sub.key })}
                          >
                            {content}
                          </button>
                        ) : (
                          <span className="fp-subsource-chip">{content}</span>
                        )}
                      </Tooltip>
                    )
                  })}
                </div>
              )}
              {source.id === 'wappalyzer' && (
                <div className="fp-subsource-list">
                  <button
                    type="button"
                    className="fp-subsource-chip fp-subsource-link"
                    onClick={() => onSelectSource?.({ tab: 'http', sourceID: 'wappalyzer' })}
                  >
                    Wappalyzer <b>{number(source.merged_contribution)}</b>
                  </button>
                </div>
              )}
              {source.id === 'nuclei-templates' && (
                <div className="fp-subsource-list">
                  <button
                    type="button"
                    className="fp-subsource-chip fp-subsource-link"
                    onClick={() => onSelectSource?.({ tab: 'http', sourceID: 'nuclei-templates' })}
                  >
                    Nuclei HTTP 指纹 <b>{number(source.merged_contribution)}</b>
                  </button>
                  <button
                    type="button"
                    className="fp-subsource-chip fp-subsource-link"
                    onClick={() => onSelectSource?.({ tab: 'poc' })}
                  >
                    兼容漏洞规则 <b>{number(overview?.poc_templates?.upstream_compatible_count ?? 0)}</b>
                  </button>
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
