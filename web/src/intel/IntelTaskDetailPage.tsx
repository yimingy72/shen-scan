import { lazy, Suspense, useMemo, useState } from 'react'
import { App as AntApp, Button, Popconfirm, Space, Tag, Tooltip } from 'antd'
import {
  ArrowLeftOutlined,
  DownloadOutlined,
  ExclamationCircleOutlined,
  SendOutlined,
  StopOutlined,
} from '@ant-design/icons'
import { CopyValue, LoadError, PageSkeleton, Refresh, Status, number } from '../ui'
import { prefetchSendToScanModal } from '../prefetch'
import { IcwApiClient, icwErrorText } from './icwApi'
import { exportPlan, exportQuery, exportSubdomains } from './icwExport'
import {
  formatIcwDate,
  formatIcwDuration,
  formatIntelNotice,
  formatPercent,
  isTerminalIcwStatus,
  providerLabel,
} from './icwFormatters'
import { IntelPipelineMonitor } from './IntelPipelineMonitor'
import { CollectionResultsPanel } from './CollectionResultsPanel'
import { SubdomainResultsPanel } from './SubdomainResultsPanel'
import type { SendToScanSource } from './SendToScanModal'
import { useIntelTaskStream } from './useIntelTaskStream'
import type { CollectionRun, IntelKind, IntelTaskSeed, SubdomainRun } from './icwTypes'

const SendToScanModal = lazy(() => import('./SendToScanModal').then(m => ({ default: m.SendToScanModal })))

const DICT_LABELS: Record<string, string> = {
  small: '小型字典',
  medium: '中型字典',
  large: '大型字典',
}

export function IntelTaskDetailPage({
  icw,
  kind,
  id,
  active,
  onBack,
  onOpenDetail,
  onNewTask,
}: {
  icw: IcwApiClient
  kind: IntelKind
  id: string
  active: boolean
  onBack: () => void
  onOpenDetail: (kind: IntelKind, id: string) => void
  onNewTask: (seed: IntelTaskSeed) => void
}) {
  const { message } = AntApp.useApp()
  const [busy, setBusy] = useState(false)
  const [noticesExpanded, setNoticesExpanded] = useState(false)
  const [sendToScanSource, setSendToScanSource] = useState<SendToScanSource | null>(null)
  const stream = useIntelTaskStream(icw, kind, id, active)
  const { run, query, results, pipeline, connection, error, reload } = stream

  const activeRun = run && run.id === id ? run : undefined
  const ended = !!activeRun && isTerminalIcwStatus(activeRun.status)
  const plan = exportPlan(activeRun?.status ?? 'queued')
  const pipelineAge = pipeline ? Date.now() - Date.parse(pipeline.observed_at) : 0
  const stale = connection === 'reconnecting' || (!!activeRun && !ended && pipelineAge > 15000)

  const notes = useMemo(() => {
    const raw = [activeRun?.error?.trim(), ...(query?.source_errors ?? []).map((item) => item.trim())]
    const seen = new Set<string>()
    const formatted: Array<{ summary: string; raw: string }> = []
    for (const item of raw) {
      if (!item) continue
      const parsed = formatIntelNotice(item)
      if (!parsed.summary || seen.has(parsed.summary)) continue
      seen.add(parsed.summary)
      formatted.push({ summary: parsed.summary, raw: parsed.raw })
    }
    return formatted
  }, [activeRun?.error, query?.source_errors])

  const backLabel = kind === 'collection' ? '返回 ICP 查询' : '返回子域名收集'

  if (!id) {
    return null
  }

  const handleExport = async () => {
    setBusy(true)
    try {
      const options = { partial: plan.mode !== 'complete', status: run?.status, mode: plan.mode }
      if (kind === 'collection') {
        exportQuery(await icw.getQuery(id), options)
      } else {
        const [nextRun, allResults] = await Promise.all([
          icw.getSubdomainRun(id),
          icw.getAllSubdomainResults(id, { allowPartial: plan.mode !== 'complete' }),
        ])
        exportSubdomains(nextRun, allResults.items, options)
      }
      message.success(plan.success)
    } catch (err) {
      message.error(icwErrorText(err))
    } finally {
      setBusy(false)
    }
  }

  const handleCancel = async () => {
    setBusy(true)
    try {
      if (kind === 'collection') await icw.cancelCollectionRun(id)
      else await icw.cancelSubdomainRun(id)
      reload()
      message.success('任务已停止，已采集结果完整保留')
    } catch (err) {
      message.error(icwErrorText(err))
    } finally {
      setBusy(false)
    }
  }

  const collectionRun = activeRun && 'keyword' in activeRun ? (activeRun as CollectionRun) : undefined
  const subdomainRun = activeRun && 'domains' in activeRun ? (activeRun as SubdomainRun) : undefined

  const title = activeRun
    ? kind === 'collection'
      ? collectionRun?.keyword || '企业采集任务'
      : subdomainRun?.title || subdomainRun?.domains?.slice(0, 3).join('、') || '子域名收集任务'
    : error
      ? '无法加载情报任务'
      : '正在加载任务…'

  const streamStatusLabel =
    connection === 'live'
      ? 'SSE 实时同步'
      : connection === 'ended'
        ? '已结束'
        : connection === 'reconnecting'
          ? '重连中'
          : '连接中'
  const streamTone =
    connection === 'live' ? 'green' : connection === 'reconnecting' ? 'amber' : 'muted'

  return (
    <>
      <div className="page-bar">
        <span className="wb-breadcrumb">
          <Button type="text" className="wb-back-btn" icon={<ArrowLeftOutlined />} onClick={onBack}>
            {backLabel}
          </Button>
          <span className="wb-breadcrumb-sep">/</span>
          <h1>{title}</h1>
        </span>
        {activeRun && <Status value={activeRun.status} />}
        <span className={`status-dot ${streamTone}`}>{streamStatusLabel}</span>
        <span className="bar-spacer" />
        <Space>
          <Refresh onClick={reload} loading={connection === 'loading'} />
          {activeRun && !ended && (
            <Popconfirm
              title="停止当前情报任务？"
              description="已经采集落库的结果将保留。"
              onConfirm={() => void handleCancel()}
            >
              <Button icon={<StopOutlined />} disabled={busy}>
                停止任务
              </Button>
            </Popconfirm>
          )}
          <Button
            icon={<DownloadOutlined />}
            loading={busy}
            disabled={!activeRun}
            onClick={() => void handleExport()}
          >
            {plan.label}
          </Button>
          <Button
            type="primary"
            icon={<SendOutlined />}
            disabled={!activeRun}
            onMouseEnter={prefetchSendToScanModal}
            onFocus={prefetchSendToScanModal}
            onClick={() =>
              setSendToScanSource(
                kind === 'collection'
                  ? {
                      kind: 'collection',
                      runId: id,
                      title,
                      icpRecords: ended && query ? query.icp_records : undefined,
                    }
                  : {
                      kind: 'subdomain',
                      runId: id,
                      title,
                    },
              )
            }
          >
            一键送扫
          </Button>
        </Space>
      </div>

      {activeRun && (
        <div className="intel-detail-meta">
          <span>
            任务 ID：<CopyValue value={id} />
          </span>
          <span className="muted">耗时 {formatIcwDuration(activeRun.started_at, activeRun.finished_at)}</span>
          <span className="muted">创建于 {formatIcwDate(activeRun.created_at)}</span>
          {kind === 'collection' && collectionRun ? (
            <>
              <Tag>穿透 {collectionRun.depth} 层</Tag>
              <Tag>持股 ≥{formatPercent(collectionRun.holding_percent)}</Tag>
              {(collectionRun.providers?.length
                ? collectionRun.providers
                : [collectionRun.provider]
              ).map((p) => (
                <Tag key={p}>{providerLabel(p)}</Tag>
              ))}
              <Tag>
                ICP 缓存 {number(collectionRun.icp_cache_hits)} / 实时{' '}
                {number(collectionRun.icp_live_queries)}
              </Tag>
              {collectionRun.icp_retry_of && (
                <button
                  type="button"
                  className="text-link"
                  onClick={() => onOpenDetail('collection', String(collectionRun.icp_retry_of))}
                >
                  查看原任务 →
                </button>
              )}
            </>
          ) : subdomainRun ? (
            <>
              <Tag>共 {number(subdomainRun.domain_count ?? subdomainRun.domains?.length ?? 0)} 个根域</Tag>
              <Tag>被动源 {subdomainRun.options?.passive ? '开启' : '关闭'}</Tag>
              <Tag>
                字典{' '}
                {subdomainRun.options?.brute_force
                  ? DICT_LABELS[subdomainRun.options?.dictionary ?? 'small'] ?? '开启'
                  : '关闭'}
              </Tag>
              <Tag>HTTP 探测 {subdomainRun.options?.http_probe ? '开启' : '关闭'}</Tag>
              <Tag>
                模式 {subdomainRun.options?.checks === 'web_metadata' ? 'web_metadata' : 'dns_only'}
              </Tag>
            </>
          ) : null}
        </div>
      )}

      <LoadError error={error} retry={reload} />

      {notes.length > 0 && (
        <div className={`intel-notice-bar${noticesExpanded ? ' expanded' : ''}`} role="status">
          <div className="intel-notice-main">
            <ExclamationCircleOutlined className="intel-notice-icon" />
            <Tooltip title={notes[0].raw !== notes[0].summary ? `${notes[0].summary}（原始：${notes[0].raw}）` : notes[0].summary}>
              <span className="intel-notice-text">{notes[0].summary}</span>
            </Tooltip>
            {notes.length > 1 && (
              <button
                type="button"
                className="intel-notice-toggle"
                onClick={() => setNoticesExpanded((prev) => !prev)}
              >
                {noticesExpanded ? '收起' : `展开全部 (${notes.length})`}
              </button>
            )}
          </div>
          {noticesExpanded && notes.length > 1 && (
            <ul className="intel-notice-list">
              {notes.map((item, idx) => (
                <li key={`${idx}-${item.summary}`} title={item.raw}>
                  <span>{item.summary}</span>
                  {item.raw !== item.summary && <span className="intel-notice-raw">{item.raw}</span>}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {!activeRun && !error && <PageSkeleton />}

      {activeRun && (
        <>
          <IntelPipelineMonitor pipeline={pipeline} kind={kind} run={activeRun} stale={stale} />
          {kind === 'collection' && query ? (
            <CollectionResultsPanel
              icw={icw}
              query={query}
              onNewTask={onNewTask}
              onRetryRun={(nextRun) => onOpenDetail('collection', nextRun.id)}
              onSendToScan={setSendToScanSource}
            />
          ) : kind === 'subdomain' && subdomainRun ? (
            <SubdomainResultsPanel
              icw={icw}
              run={subdomainRun}
              streamed={results}
              active={active}
              onSendToScan={setSendToScanSource}
            />
          ) : null}
        </>
      )}

      {sendToScanSource && (
        <Suspense fallback={null}>
          <SendToScanModal
            open={!!sendToScanSource}
            icw={icw}
            source={sendToScanSource}
            onClose={() => setSendToScanSource(null)}
          />
        </Suspense>
      )}
    </>
  )
}
