import { useMemo, useState } from 'react'
import { Alert, App as AntApp, Button, Empty, Popconfirm, Space, Tag, Tooltip } from 'antd'
import {
  ArrowLeftOutlined,
  DownloadOutlined,
  RadarChartOutlined,
  SendOutlined,
  StopOutlined,
} from '@ant-design/icons'
import { CopyValue, LoadError, PageSkeleton, Refresh, Status, number } from '../ui'
import { IcwApiClient, icwErrorText } from './icwApi'
import { exportPlan, exportQuery, exportSubdomains } from './icwExport'
import {
  formatIcwDate,
  formatIcwDuration,
  formatPercent,
  isTerminalIcwStatus,
  providerLabel,
} from './icwFormatters'
import { IntelPipelineMonitor } from './IntelPipelineMonitor'
import { CollectionResultsPanel } from './CollectionResultsPanel'
import { SubdomainResultsPanel } from './SubdomainResultsPanel'
import { SendToScanDrawer, type SendToScanSource } from './SendToScanDrawer'
import { useIntelTaskStream } from './useIntelTaskStream'
import type { CollectionRun, IntelKind, IntelTaskSeed, SubdomainRun } from './icwTypes'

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
  onOpenTasks,
}: {
  icw: IcwApiClient
  kind: IntelKind
  id: string
  active: boolean
  onBack: () => void
  onOpenDetail: (kind: IntelKind, id: string) => void
  onNewTask: (seed: IntelTaskSeed) => void
  onOpenTasks: () => void
}) {
  const { message } = AntApp.useApp()
  const [busy, setBusy] = useState(false)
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
    return [...new Set(raw.filter((item): item is string => Boolean(item)))]
  }, [activeRun?.error, query?.source_errors])

  if (!id) {
    return (
      <>
        <div className="page-bar">
          <h1>情报工作区</h1>
          <span className="bar-spacer" />
          <Button type="primary" onClick={onOpenTasks}>
            选择情报任务
          </Button>
        </div>
        <section className="table-panel icw-unavailable-panel">
          <Empty
            image={<RadarChartOutlined className="icw-unavailable-icon" />}
            description={
              <div className="icw-unavailable-copy">
                <strong>尚未选择情报任务</strong>
                <p className="muted">从情报总览或情报任务台账中点击任意任务进入实时工作区。</p>
              </div>
            }
          >
            <Button type="primary" onClick={onOpenTasks}>
              前往情报任务台账
            </Button>
          </Empty>
        </section>
      </>
    )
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
      : subdomainRun?.title || subdomainRun?.domains?.join('、') || '子域名收集任务'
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
        <Button type="text" icon={<ArrowLeftOutlined />} onClick={onBack}>
          返回
        </Button>
        <h1>{title}</h1>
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
              <Tag>根域 {subdomainRun.domains?.length ?? 0} 个</Tag>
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
        <Alert
          className="inline-alert"
          type="warning"
          showIcon
          title="任务说明"
          description={notes.join('；')}
        />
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

      <SendToScanDrawer
        open={!!sendToScanSource}
        icw={icw}
        source={sendToScanSource}
        onClose={() => setSendToScanSource(null)}
      />
    </>
  )
}
