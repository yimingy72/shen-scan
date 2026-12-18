import { memo, useMemo } from 'react'
import { Alert, Progress, Table, Tooltip } from 'antd'
import { ApiClient, type Run, type RunOverview, type Worker, formatTime } from './api'
import { LoadError, NoData, Refresh, Status, number, shortTime, useLoad } from './ui'
import { errorNames, stageNames } from './resultHelpers'

const seconds = (value?: number | null) => value == null ? '—' : `${value.toFixed(1)} 秒`

export function RunMetrics({ run }: { run: Run }) {
  return <div className="metric-grid">
    {[
      { label: '扫描目标', value: run.target_count, note: `${number(run.target_done)} 个已结束` },
      { label: '开放端口', value: run.open_port_count, note: '保留全部端口发现记录' },
      { label: 'HTTP 端点', value: run.http_count, note: '有 HTTP 响应的端点' },
      run.poc_enabled
        ? { label: run.poc_dispatch_mode === 'direct' ? '定向漏洞检测 (PoC)' : '漏洞发现 (PoC)', value: run.finding_count ?? 0, note: `${run.poc_dispatch_mode === 'direct' ? '指定模板直检' : '按指纹匹配'} · 冻结 ${number(run.poc_rules_count)} 条 · 检查 ${number(run.poc_checked_count)}`, tone: (run.finding_count ?? 0) > 0 ? 'amber' : '' }
        : { label: '资产观测', value: run.asset_count, note: `${number(run.task_failed)} 个步骤失败`, tone: run.task_failed ? 'amber' : '' },
    ].map(m => <div className={`metric-card ${m.tone || ''}`} key={m.label}><span>{m.label}</span><b>{number(m.value)}</b><small>{m.note}</small></div>)}
  </div>
}

export const RunMonitor = memo(function RunMonitor({ api, run, logsOnly = false }: { api: ApiClient; run: Run; logsOnly?: boolean }) {
  const polling = ['running', 'pending', 'paused'].includes(run.status) ? 6000 : 0
  const data = useLoad<RunOverview>(api, `/runs/${encodeURIComponent(run.id)}/overview`, polling)
  const workers = useLoad<{ items: Worker[] }>(api, logsOnly || !polling ? null : '/workers', polling ? 8000 : 0)
  const activeNodes = useMemo(() => workers.data?.items.filter(w => w.active_tasks?.some(t => t.run_id === run.id)) || [], [workers.data, run.id])
  const overview = data.data
  const alerts = overview?.target_alerts
  const alertParts = alerts ? [
    alerts.targets_with_errors > 0 && `${number(alerts.targets_with_errors)} 个目标存在连接异常或步骤失败`,
    alerts.http_no_response > 0 && `${number(alerts.http_no_response)} 个 HTTP 入口无响应（${number(alerts.targets_with_no_response)} 个目标）`,
    alerts.http_redirect_blocked > 0 && `${number(alerts.http_redirect_blocked)} 个入口触发跨站/降级跳转未跟随`,
    alerts.http_waf_blocked > 0 && `${number(alerts.http_waf_blocked)} 个入口被 WAF / 防护拦截`,
    alerts.limited_targets > 0 && `${number(alerts.limited_targets)} 个高开放率（open_flood）目标触发指纹采样上限`,
    alerts.http_non_html > 0 && `${number(alerts.http_non_html)} 个非 HTML 入口已跳过渲染`,
    alerts.http_partial > 0 && `${number(alerts.http_partial)} 条 HTTP 观测仅完成部分规则`,
  ].filter((item): item is string => Boolean(item)) : []
  return <div className="run-monitor"><LoadError error={data.error} retry={() => void data.reload()} />
    {!logsOnly && <>
      {alertParts.length > 0 && <Alert type={run.task_failed > 0 || (alerts?.targets_with_failed_tasks ?? 0) > 0 ? 'warning' : 'info'} showIcon title={run.status === 'completed' ? '全部计划任务已完成 · 目标级提示' : '目标级提示'} description={alertParts.join(' · ')} />}
      <div className="section-heading"><h2>执行进度</h2><span className="muted">完成数 / 当前已生成的任务数 · 后续阶段随发现结果增长</span></div>
      <div className="stage-grid">{['port', 'service', 'http', 'browser', ...(run.poc_enabled || overview?.stages.some(s => s.stage === 'poc') ? ['poc'] : [])].map((name, index) => {
        const stage = overview?.stages.find(s => s.stage === name)
        const selected = name === 'port' || name === 'service' ? run.modes.includes('port') : name === 'http' ? run.modes.includes('http') : name === 'poc' ? !!run.poc_enabled : run.modes.includes('http') && (run.web_scan_options?.screenshot !== false || !!run.web_scan_options?.js_dom)
        const total = stage?.total || 0
        const completed = stage?.completed || 0
        return <article className="stage-card" key={name}><div className="stage-card-heading"><span className="stage-number">0{index + 1}</span><h3>{stageNames[name]}</h3></div>
          <div className="stage-count"><b>{stage ? number(completed) : overview ? '0' : '—'}</b><span> / {number(total)}</span></div>
          <Progress percent={total ? Math.round(completed / total * 100) : 0} showInfo={false} size="small" strokeColor={stage?.failed ? 'var(--warning)' : 'var(--accent)'} />
          <div className="stage-caption">{!selected && !total ? '未开启' : !total ? ['completed', 'failed', 'cancelled', 'partial'].includes(run.status) ? (name === 'poc' ? '未命中产品 PoC' : '未生成任务') : '等待上游结果' : <><span>运行 {number(stage?.running)} · 排队 {number(stage?.queued)}</span>{name === 'poc' && overview?.poc_summary && <span>命中 {number(overview.poc_summary.findings_matched)}</span>}{!!stage?.failed && <span className="red">失败 {number(stage.failed)}</span>}{!!stage?.cancelled && <span>取消 {number(stage.cancelled)}</span>}{!!stage?.partial && <span className="amber">部分覆盖 {number(stage.partial)}</span>}</>}</div>
        <div className="stage-caption">阶段耗时 {seconds(stage?.wall_seconds)} · 累计排队 {seconds(stage?.queue_seconds)}</div></article>
      })}</div><div className="compact-note">阶段耗时为首次开工至最近结束的跨度，可相互重叠；排队为首次领取前的任务累计等待（含当前排队）。</div>
      <div className="monitor-panel"><div className="section-heading"><h3>HTTP 请求观测</h3><span className="muted">按已上报检查点统计，包含失败尝试；运行中会延迟更新</span></div><div className="stage-caption"><span>实际发送 {overview?.http_fetch?.actual_wire_requests == null ? '—' : number(overview.http_fetch.actual_wire_requests)}</span><span>已上报复用 {overview?.http_fetch?.reused_requests == null ? '—' : number(overview.http_fetch.reused_requests)}</span><span>检查点 {number(overview?.http_fetch?.checkpointed_executions)}</span></div><small className="muted">复用计数包含 fetch 重放和主动指纹缓存命中；未观测的数据以 — 表示。</small></div>
      <div className="monitor-columns"><section className="monitor-panel"><div className="section-heading"><h3>失败分类</h3><span className="muted">按失败步骤聚合</span></div>{overview ? overview.failures.length ? <div className="failure-categories">{overview.failures.map(f => <div key={f.category}><span className="status-dot amber">{errorNames[f.category] || f.category}</span><b>{number(f.count)}</b></div>)}</div> : <div className="quiet-state">尚无失败步骤</div> : <div className="quiet-state">正在读取执行状态…</div>}</section>
        <section className="monitor-panel"><div className="section-heading"><h3>活跃节点 <span className="count-badge">{activeNodes.length}</span></h3><a className="text-link" href="#workers">管理节点池 →</a></div><LoadError error={workers.error} retry={() => void workers.reload()} />{activeNodes.length ? <div className="active-nodes">{activeNodes.slice(0, 6).map(w => <div key={w.id}><span className="mono ellipsis">{w.hostname || w.id}</span><Status value={w.status} /><Tooltip title={formatTime(w.last_heartbeat)}><span className="muted">心跳 {shortTime(w.last_heartbeat)}</span></Tooltip>{w.maintenance && <span className="amber">维护中</span>}</div>)}</div> : <div className="quiet-state">当前没有节点执行此任务</div>}{activeNodes.length > 6 && <a href="#workers" className="text-link">查看全部 {activeNodes.length} 台节点</a>}</section></div>
    </>}
    {run.error && <Alert type="warning" showIcon title="任务状态说明" description={run.error} />}
    <section className="table-panel failure-log"><div className="section-heading"><h3>最近失败记录</h3><span className="muted">最近 20 个失败步骤 · 详情保留原始原因</span><Refresh onClick={() => { void data.reload(); void workers.reload() }} loading={data.loading} /></div>
      <Table size="small" rowKey="id" pagination={false} dataSource={overview?.recent_failures || []} loading={data.loading} scroll={{ x: 740 }} locale={{ emptyText: <NoData text="没有失败记录" /> }} columns={[
        { title: '阶段', dataIndex: 'stage', width: 130, render: (v: string) => stageNames[v] || v },
        { title: '目标', dataIndex: 'target', width: 180, render: (v: string) => <span className="mono">{v}</span> },
        { title: '失败原因', dataIndex: 'error', render: (v: string, row: RunOverview['recent_failures'][number]) => <details className="failure-reason"><summary>{v || '未记录原因'}</summary><pre>{v}</pre><span className="cell-secondary mono">任务 {row.id}</span></details> },
        { title: '时间', dataIndex: 'updated_at', width: 125, render: (v: string) => <Tooltip title={formatTime(v)}>{shortTime(v)}</Tooltip> },
      ]} />
    </section>
  </div>
})
