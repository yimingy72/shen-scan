import { useEffect, useState } from 'react'
import { Tooltip } from 'antd'
import { ClockCircleOutlined, ExclamationCircleOutlined } from '@ant-design/icons'
import { number } from '../ui'
import {
  formatCompactDurationMs,
  formatDurationMs,
  formatIntelNotice,
  isTerminalIcwStatus,
} from './icwFormatters'
import type {
  CollectionRun,
  IntelKind,
  PipelineProgress,
  PipelineStage,
  SubdomainRun,
} from './icwTypes'

const UNITS: Record<string, string> = {
  page: '页',
  pages: '页',
  company: '家',
  companies: '家',
  candidate: '候选',
  candidates: '候选',
  host: '主机',
  hosts: '主机',
  http_request: '请求',
  http_requests: '请求',
  request: '请求',
  root: '个根域',
  row: '条',
  source: '个来源',
  source_execution: '次',
  warning: '条',
  item: '项',
}

const STAGE_LABELS: Record<string, [string, string]> = {
  complete: ['已完成', 'green'],
  succeeded: ['已完成', 'green'],
  incomplete: ['部分完成', 'amber'],
  partial: ['部分完成', 'amber'],
  failed: ['失败', 'red'],
  running: ['处理中', 'blue'],
  draining: ['处理中', 'blue'],
  cooling: ['冷却等待', 'amber'],
  waiting: ['冷却等待', 'amber'],
  skipped: ['已跳过', 'muted'],
  pending: ['未开始', 'muted'],
  queued: ['排队中', 'muted'],
  not_started: ['未开始', 'muted'],
  cancelled: ['已取消', 'muted'],
  unknown: ['待核验', 'amber'],
}

const SOURCE_STATES: Record<string, string> = {
  complete: '完整',
  partial: '部分',
  failed: '失败',
  skipped: '跳过',
  cancelled: '取消',
  pending: '待处理',
  running: '处理中',
  missing: '未记录',
}

const IDLE_STAGE_STATES = new Set([
  'skipped',
  'not_started',
  'pending',
  'cancelled',
  'unknown',
])

const TERMINAL_STAGE_STATES = new Set([
  'complete',
  'succeeded',
  'incomplete',
  'partial',
  'failed',
  'cancelled',
  'unknown',
  'not_started',
  'skipped',
])

function CooldownCountdown({ until }: { until: string }) {
  const [secondsLeft, setSecondsLeft] = useState(() =>
    Math.max(0, Math.ceil((Date.parse(until) - Date.now()) / 1000)),
  )

  useEffect(() => {
    const update = () => {
      setSecondsLeft(Math.max(0, Math.ceil((Date.parse(until) - Date.now()) / 1000)))
    }
    update()
    const timer = window.setInterval(update, 1000)
    return () => clearInterval(timer)
  }, [until])

  return (
    <span className="pipeline-stage-badge amber">
      <ClockCircleOutlined /> 冷却 {secondsLeft}s
    </span>
  )
}

function buildStageTooltip(
  stage: PipelineStage,
  index: number,
  statusLabel: string,
  unitLabel: string,
  rate: number | null,
  perSecond: boolean,
) {
  const sourceSummary =
    stage.source_counts && Object.keys(stage.source_counts).length > 0
      ? Object.entries(SOURCE_STATES)
          .filter(([state]) => stage.source_counts?.[state])
          .map(([state, text]) => `${text} ${number(stage.source_counts?.[state])}`)
          .join(' · ')
      : ''

  return (
    <div className="pipeline-tooltip">
      <div className="pipeline-tooltip-title">
        {String(index + 1).padStart(2, '0')} {stage.label} · {statusLabel}
      </div>
      <div>
        进度：{number(stage.completed)} /{' '}
        {stage.total_known ? number(stage.total ?? undefined) : '总量未确认'} {unitLabel}
      </div>
      <div>
        耗时：{formatDurationMs(stage.elapsed_ms)}
        {rate != null ? ` · 速率 ${rate.toFixed(rate < 10 ? 1 : 0)} ${unitLabel}/${perSecond ? '秒' : '分'}` : ''}
      </div>
      {(stage.queued > 0 || stage.inflight > 0 || stage.failed > 0) && (
        <div>
          {[
            stage.queued > 0 ? `待处理 ${number(stage.queued)}` : '',
            stage.inflight > 0 ? `进行中 ${number(stage.inflight)}` : '',
            stage.failed > 0 ? `失败 ${number(stage.failed)}` : '',
          ]
            .filter(Boolean)
            .join(' · ')}
        </div>
      )}
      {sourceSummary && <div>来源：{sourceSummary}</div>}
      {stage.wait_reason && <div>等待原因：{stage.wait_reason}</div>}
    </div>
  )
}

export function IntelPipelineMonitor({
  pipeline,
  kind,
  run,
  stale,
}: {
  pipeline?: PipelineProgress
  kind: IntelKind
  run: CollectionRun | SubdomainRun
  stale: boolean
}) {
  const terminal = isTerminalIcwStatus(run.status)
  const completenessDetails = pipeline?.completeness.details
    ?.flatMap((detail) => {
      const unit = UNITS[detail.unit] ?? detail.unit
      return [
        ...(detail.pending_items ? [`${detail.label} ${number(detail.pending_items)} ${unit}待处理`] : []),
        ...(detail.incomplete_items
          ? [`${detail.label} ${number(detail.incomplete_items)} ${unit}${detail.id === 'warnings' ? '' : '不完整'}`]
          : []),
      ]
    })
    .join(' · ')

  const fallback: Array<{ id: string; label: string }> =
    kind === 'collection'
      ? [
          { id: 'discovery', label: '企业发现' },
          { id: 'investment', label: '企业股权穿透' },
          { id: 'icp', label: 'ICP备案' },
          { id: 'persist', label: '结果落库' },
        ]
      : [
          { id: 'subdomain_sources', label: '根域来源收集' },
          { id: 'dns', label: 'DNS 验证' },
          { id: 'http', label: '站点探测' },
          { id: 'persist', label: '结果落库' },
        ]

  const startupFailed =
    run.status === 'failed' &&
    !!pipeline?.stages.some((stage) => stage.status === 'not_started') &&
    pipeline.stages.every((stage) => ['not_started', 'skipped'].includes(stage.status))

  const observedTime = pipeline
    ? new Date(pipeline.observed_at).toLocaleTimeString('zh-CN', { hour12: false })
    : '等待遥测'

  const completenessText = terminal
    ? pipeline?.completeness.complete
      ? '完整性核对通过'
      : pipeline
        ? completenessDetails || '部分环节未完整，详见下方列表'
        : '完整性快照尚未提供'
    : completenessDetails || '完整性核对中'

  const completenessTone = pipeline?.completeness.complete
    ? 'green'
    : terminal && pipeline
      ? 'amber'
      : 'muted'

  const startupNotice = startupFailed
    ? formatIntelNotice(run.error || '未记录到阶段执行，请检查代理可用性与参数配置').summary
    : ''

  return (
    <section className="run-monitor" aria-label="执行阶段进度">
      {startupFailed && (
        <div className="intel-notice-bar error" role="alert">
          <div className="intel-notice-main">
            <ExclamationCircleOutlined className="intel-notice-icon" />
            <span className="intel-notice-text">任务启动失败：{startupNotice}</span>
          </div>
        </div>
      )}

      <div className="intel-pipeline-bar">
        <div className="intel-pipeline-stages">
          {pipeline?.stages.length
            ? pipeline.stages.map((stage, index) => {
                const [stateText, rawTone] = STAGE_LABELS[stage.status] ?? ['待核验', 'amber']
                const complete = rawTone === 'green'
                const label =
                  complete && stage.total_known && stage.total === 0
                    ? '已完成 · 无待处理项'
                    : complete && stage.zero > 0 && stage.zero === stage.completed
                      ? '已完成 · 零结果'
                      : stateText
                const idle = IDLE_STAGE_STATES.has(stage.status)
                const percent =
                  stage.total_known && stage.total
                    ? Math.min(100, Math.round((stage.completed / stage.total) * 100))
                    : complete
                      ? 100
                      : 0
                const perSecond = ['host', 'hosts', 'candidate', 'candidates'].includes(stage.unit)
                const terminalStage = terminal || TERMINAL_STAGE_STATES.has(stage.status)
                const rate =
                  stage.rate_per_sec == null || stale || idle || terminalStage
                    ? null
                    : stage.rate_per_sec * (perSecond ? 1 : 60)
                const unitLabel = UNITS[stage.unit] ?? stage.unit
                const incompleteStage =
                  rawTone === 'amber' ||
                  stage.failed > 0 ||
                  ['incomplete', 'partial'].includes(stage.status)
                const barTone =
                  stage.status === 'failed'
                    ? 'red'
                    : incompleteStage
                      ? 'amber'
                      : complete
                        ? 'green'
                        : idle
                          ? 'muted'
                          : 'blue'

                const countText = idle
                  ? '—'
                  : stage.total_known
                    ? `${number(stage.completed)}/${number(stage.total ?? undefined)}`
                    : number(stage.completed)

                const durationOrRate = idle
                  ? stage.status === 'skipped'
                    ? '跳过'
                    : '未开始'
                  : rate != null
                    ? `${rate.toFixed(rate < 10 ? 1 : 0)}/${perSecond ? 's' : 'm'}`
                    : terminalStage
                      ? formatCompactDurationMs(stage.elapsed_ms)
                      : '进行中'

                return (
                  <Tooltip
                    key={stage.id}
                    title={buildStageTooltip(stage, index, label, unitLabel, rate, perSecond)}
                  >
                    <div className={`pipeline-stage-item tone-${barTone}`}>
                      <div className="pipeline-stage-row">
                        <span className={`pipeline-stage-num tone-${barTone}`}>
                          {String(index + 1).padStart(2, '0')}
                        </span>
                        <span className="pipeline-stage-label">{stage.label}</span>
                        <span className="pipeline-stage-count mono">{countText}</span>
                        <span className="pipeline-stage-time mono">{durationOrRate}</span>
                        {stage.failed > 0 && (
                          <span className="pipeline-stage-badge red">
                            失败 {number(stage.failed)}
                          </span>
                        )}
                        {stage.failed === 0 && stage.queued > 0 && (
                          <span className="pipeline-stage-badge amber">
                            待处理 {number(stage.queued)}
                          </span>
                        )}
                        {stage.failed === 0 &&
                          stage.queued === 0 &&
                          ['incomplete', 'partial'].includes(stage.status) && (
                            <span className="pipeline-stage-badge amber">部分</span>
                          )}
                        {stage.retry_at && <CooldownCountdown until={stage.retry_at} />}
                      </div>
                      <div className="pipeline-stage-track">
                        <div
                          className={`pipeline-stage-fill tone-${barTone}`}
                          style={{ width: `${idle ? 0 : percent}%` }}
                        />
                      </div>
                    </div>
                  </Tooltip>
                )
              })
            : fallback.map((stage, index) => (
                <div className="pipeline-stage-item tone-muted" key={stage.id}>
                  <div className="pipeline-stage-row">
                    <span className="pipeline-stage-num tone-muted">0{index + 1}</span>
                    <span className="pipeline-stage-label">{stage.label}</span>
                    <span className="pipeline-stage-count mono">—</span>
                    <span className="pipeline-stage-time mono">
                      {run.status === 'running' ? '等待' : '—'}
                    </span>
                  </div>
                  <div className="pipeline-stage-track">
                    <div className="pipeline-stage-fill tone-muted" style={{ width: '0%' }} />
                  </div>
                </div>
              ))}
        </div>

        <div className="intel-pipeline-summary">
          {pipeline?.pool && (
            <Tooltip
              title={`就绪代理 ${number(pipeline.pool.healthy)} · 可路由 ${number(pipeline.pool.routable)} · 冷却 ${number(pipeline.pool.cooling)} · 活跃出口 ${number(pipeline.pool.active_lanes)}`}
            >
              <span className="pipeline-summary-proxy mono">
                代理 <b>{number(pipeline.pool.healthy)}</b>
              </span>
            </Tooltip>
          )}
          <Tooltip title={`${completenessText}${pipeline ? ` · 观测于 ${observedTime}` : ''}`}>
            <span className="pipeline-summary-observed mono">
              <i className={`pipeline-summary-dot ${completenessTone}`} />
              {observedTime}
            </span>
          </Tooltip>
        </div>
      </div>
    </section>
  )
}
