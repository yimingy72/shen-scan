import { useCallback, useEffect, useState } from 'react'
import { Button, Empty } from 'antd'
import { CloudServerOutlined, ReloadOutlined } from '@ant-design/icons'
import { IcwApiClient, IcwApiError, icwErrorText } from './icwApi'
import type { IcwHealth } from './icwTypes'

export type IcwServiceStatus =
  | { state: 'checking' }
  | { state: 'ready'; health: IcwHealth }
  | { state: 'disabled'; reason: string }
  | { state: 'offline'; reason: string }

export function evaluateIcwHealth(health: IcwHealth): IcwServiceStatus {
  if (health.enabled === false || health.status === 'disabled') {
    return { state: 'disabled', reason: '控制面未启用信息收集服务（ICW）' }
  }
  return { state: 'ready', health }
}

export function useIcwHealth(icw: IcwApiClient, active: boolean) {
  const [status, setStatus] = useState<IcwServiceStatus>({ state: 'checking' })
  const [nonce, setNonce] = useState(0)

  const reload = useCallback(() => {
    setStatus({ state: 'checking' })
    setNonce((n) => n + 1)
  }, [])

  useEffect(() => {
    if (!active) return
    const controller = new AbortController()
    let mounted = true

    void icw
      .getHealth(controller.signal)
      .then((health) => {
        if (!mounted || controller.signal.aborted) return
        setStatus(evaluateIcwHealth(health))
      })
      .catch((err) => {
        if (!mounted || controller.signal.aborted) return
        if (err instanceof IcwApiError && err.status === 401) return
        setStatus({
          state: 'offline',
          reason: err instanceof IcwApiError && err.status === 503
            ? '信息收集服务当前不可用或正在重启'
            : icwErrorText(err),
        })
      })

    return () => {
      mounted = false
      controller.abort()
    }
  }, [icw, active, nonce])

  return { status, reload }
}

export function IcwUnavailable({
  title,
  status,
  onRetry,
}: {
  title: string
  status: Extract<IcwServiceStatus, { state: 'disabled' | 'offline' }>
  onRetry: () => void
}) {
  return (
    <>
      <div className="page-bar">
        <h1>{title}</h1>
        <span className="bar-spacer" />
        <Button icon={<ReloadOutlined />} onClick={onRetry}>
          重新检测
        </Button>
      </div>
      <section className="table-panel icw-unavailable-panel">
        <Empty
          image={<CloudServerOutlined className="icw-unavailable-icon" />}
          description={
            <div className="icw-unavailable-copy">
              <strong>信息收集服务未启用或离线</strong>
              <p className="muted">{status.reason}。资产测绘功能仍可正常使用。</p>
            </div>
          }
        >
          <Button type="primary" icon={<ReloadOutlined />} onClick={onRetry}>
            检查服务状态
          </Button>
        </Empty>
      </section>
    </>
  )
}
