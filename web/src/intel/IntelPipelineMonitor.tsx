import { useEffect, useState } from 'react'
import { Alert, Progress } from 'antd'
import { ClockCircleOutlined } from '@ant-design/icons'
import { number, Status } from '../ui'
import { formatDurationMs, isTerminalIcwStatus } from './icwFormatters'
import type { CollectionRun, IntelKind, PipelineProgress, SubdomainRun } from './icwTypes'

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
    <span className="amber">
      <ClockCircleOutlined /> 共享冷却中 · 约 {secondsLeft} 秒后恢复
    </span>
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
  const details = pipeline?.completeness.details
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

  const fallback =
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

  return (
    <section className="run-monitor">
      <div className="section-heading">
        <h2>分阶段流水线</h2>
        <span className="muted">
          {pipeline
            ? `观测于 ${new Date(pipeline.observed_at).toLocaleTimeString('zh-CN', { hour12: false })}`
            : '正在获取阶段进度'}
        </span>
      </div>

      {startupFailed && (
        <Alert
          className="inline-alert"
          type="error"
          showIcon
          title="任务启动失败，阶段尚未开始"
          description={run.error || '未记录到阶段执行，请检查代理可用性与参数配置。'}
        />
      )}

      <div className="stage-grid">
        {pipeline?.stages.length
          ? pipeline.stages.map((stage, index) => {
              const [stateText, tone] = STAGE_LABELS[stage.status] ?? ['待核验', 'amber']
              const complete = tone === 'green'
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
              const terminalStage =
                terminal ||
                [
                  'complete',
                  'succeeded',
                  'incomplete',
                  'partial',
                  'failed',
                  'cancelled',
                  'unknown',
                  'not_started',
                  'skipped',
                ].includes(stage.status)
              const rate =
                stage.rate_per_sec == null || stale || idle || terminalStage
                  ? null
                  : stage.rate_per_sec * (perSecond ? 1 : 60)
              const unitLabel = UNITS[stage.unit] ?? stage.unit
              const incompleteStage =
                tone === 'amber' || stage.failed > 0 || ['incomplete', 'partial'].includes(stage.status)

              return (
                <article className="stage-card" key={stage.id}>
                  <div className="stage-card-heading">
                    <span className="stage-number">{String(index + 1).padStart(2, '0')}</span>
                    <h3>{stage.label}</h3>
                    <span className="bar-spacer" />
                    <Status value={stage.status} label={label} />
                  </div>
                  <div className="stage-count">
                    <b>{idle ? '—' : number(stage.completed)}</b>
                    <span>
                      {idle
                        ? stage.status === 'skipped'
                          ? ' · 已跳过'
                          : ' · 未开始'
                        : ` / ${stage.total_known ? number(stage.total ?? undefined) : terminal ? '总量未确认' : '发现中'} ${unitLabel}`}
                    </span>
                  </div>
                  <Progress
                    percent={idle ? 0 : percent}
                    showInfo={false}
                    size="small"
                    strokeColor={
                      stage.status === 'failed'
                        ? 'var(--danger)'
                        : incompleteStage
                          ? 'var(--warning)'
                          : 'var(--accent)'
                    }
                  />
                  <div className="stage-caption">
                    {!idle && (
                      <>
                        {rate != null ? (
                          <span>
                            {rate.toFixed(rate < 10 ? 1 : 0)} {unitLabel}/{perSecond ? '秒' : '分'}
                          </span>
                        ) : terminalStage ? (
                          <span>用时 {formatDurationMs(stage.elapsed_ms)}</span>
                        ) : (
                          <span>速率统计中</span>
                        )}
                        {stage.queued > 0 && <span>排队 {number(stage.queued)}</span>}
                        {stage.inflight > 0 && <span>进行 {number(stage.inflight)}</span>}
                        {stage.failed > 0 && <span className="red">失败 {number(stage.failed)}</span>}
                      </>
                    )}
                  </div>
                  {stage.source_counts && Object.keys(stage.source_counts).length > 0 && (
                    <div className="stage-caption">
                      <span>
                        来源：
                        {Object.entries(SOURCE_STATES)
                          .filter(([state]) => stage.source_counts?.[state])
                          .map(([state, text]) => `${text} ${number(stage.source_counts?.[state])}`)
                          .join(' · ')}
                      </span>
                    </div>
                  )}
                  {stage.retry_at ? (
                    <div className="stage-caption">
                      <CooldownCountdown until={stage.retry_at} />
                    </div>
                  ) : stage.wait_reason ? (
                    <div className="stage-caption">
                      <span className="amber">
                        <ClockCircleOutlined /> {stage.wait_reason}
                      </span>
                    </div>
                  ) : null}
                </article>
              )
            })
          : fallback.map((stage, index) => (
              <article className="stage-card" key={stage.id}>
                <div className="stage-card-heading">
                  <span className="stage-number">0{index + 1}</span>
                  <h3>{stage.label}</h3>
                </div>
                <div className="stage-count">
                  <b>—</b>
                  <span> / 等待统计</span>
                </div>
                <Progress percent={0} showInfo={false} size="small" />
                <div className="stage-caption">
                  <span>{run.status === 'running' ? '等待采集遥测' : '以任务状态为准'}</span>
                </div>
              </article>
            ))}
      </div>

      <div className="intel-pipeline-footnote">
        <span>
          {terminal
            ? pipeline?.completeness.complete
              ? '完整性核对通过'
              : pipeline
                ? `已结束 · ${details || '部分环节未完整，详见下方核验列表'}`
                : '已结束 · 完整性快照尚未提供'
            : `完整性核对中 · ${details || '结果将随任务推进自动收敛'}`}
        </span>
        {pipeline?.pool && (
          <span className="muted">
            代理就绪 <b className="strong">{number(pipeline.pool.healthy)}</b> · 活跃出口{' '}
            <b className="strong">{number(pipeline.pool.active_lanes)}</b>
          </span>
        )}
      </div>
    </section>
  )
}
