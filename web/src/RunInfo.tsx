import { Alert, Descriptions, Modal, Typography } from 'antd'
import { ApiClient, type Run, formatTime } from './api'
import { LoadError, useLoad } from './ui'

export function RunInfo({ api, run, close }: { api: ApiClient; run: Run; close: () => void }) {
  const data = useLoad<Run>(api, `/runs/${encodeURIComponent(run.id)}`)
  const options = data.data?.web_scan_options || run.web_scan_options
  return (
    <Modal title="任务信息" width={600} centered open footer={null} onCancel={close} destroyOnHidden>
      <div className="wb-modal-body-scroll">
        <h2 className="modal-run-name">{run.name}</h2>
        <Descriptions
          size="small"
          column={1}
          items={[
            { key: 'id', label: '任务 ID', children: <Typography.Text copyable className="mono">{run.id}</Typography.Text> },
            { key: 'modes', label: '扫描模式', children: run.modes.map(m => m === 'port' ? 'TCP 全端口 + 服务识别' : m === 'service' ? '端口服务探测' : 'HTTP + 指纹').join(' · ') },
            { key: 'options', label: 'HTTP 方式', children: options ? (['passive', 'active', 'js_dom', 'screenshot'] as const).filter(key => options[key]).map(key => ({ passive: '被动指纹', active: '主动指纹', js_dom: 'JS / DOM', screenshot: '首页截图' })[key]).join(' · ') || '仅基础采集' : '历史任务策略' },
            { key: 'speed', label: '扫描速度', children: run.scan_speed ? `${run.scan_speed.port_rate_pps} PPS · HTTP ${run.scan_speed.http_rate_profile === 'fast-nomiss' ? '自适应最高 25 RPS / 2 并发' : '10 RPS / 1 并发'} · 接收等待 ${run.scan_speed.port_wait_seconds} 秒` : '历史任务策略' },
            { key: 'steps', label: '执行步骤', children: `${run.task_done} 完成 / ${run.task_total} 总计 · ${run.task_failed} 失败` },
            { key: 'poc', label: '漏洞验证 (PoC)', children: run.poc_enabled ? `${run.poc_dispatch_mode === 'direct' ? '定向直接检测' : '按指纹匹配'} · 冻结 ${run.poc_rules_count ?? 0} 条规则 · 命中 ${run.finding_count ?? 0}` : '未开启（默认关闭）' },
            { key: 'created', label: '创建时间', children: formatTime(run.created_at) },
            { key: 'updated', label: '更新时间', children: formatTime(run.updated_at) },
          ]}
        />
        {run.error && <Alert type="error" title={run.error} />}
        <h3 className="section-caption">原始输入（{run.input_count ?? run.targets.length} 条）</h3>
        <LoadError error={data.error} retry={() => void data.reload()} />
        <pre className="target-input-list">{data.data?.targets.join('\n') || (data.loading ? '加载中…' : '')}</pre>
      </div>
    </Modal>
  )
}
