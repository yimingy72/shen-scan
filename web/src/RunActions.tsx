import { useState } from 'react'
import { App as AntApp, Button, Space } from 'antd'
import { ApiClient, type Run } from './api'

export function RunActions({ api, run, changed }: { api: ApiClient; run: Run; changed: () => void }) {
  const { message, modal } = AntApp.useApp()
  const [busy, setBusy] = useState(false)
  const act = async (action: string) => {
    setBusy(true)
    try { await api.request(`/runs/${run.id}/${action}`, { method: 'POST' }); changed(); message.success(action === 'cancel' ? '任务已取消' : action === 'pause' ? '任务已暂停' : '任务已恢复') } catch (e) { message.error(e instanceof Error ? e.message : '操作失败') } finally { setBusy(false) }
  }
  return <Space size={6}>{busy && <span className="muted" role="status">正在更新…</span>}{['running', 'pending'].includes(run.status) && <Button size="small" disabled={busy} onClick={() => void act('pause')}>暂停</Button>}{run.status === 'paused' && <Button type="primary" size="small" disabled={busy} onClick={() => void act('resume')}>恢复</Button>}{['running', 'pending', 'paused'].includes(run.status) && <Button size="small" danger disabled={busy} onClick={() => modal.confirm({ title: '取消这个扫描任务？', content: '停止后续扫描，已收到的结果会保留。', okText: '取消任务', cancelText: '返回', okButtonProps: { danger: true }, onOk: () => act('cancel') })}>取消任务</Button>}</Space>
}
