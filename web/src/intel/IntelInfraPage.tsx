import { useEffect, useState } from 'react'
import { Empty, Tag } from 'antd'
import { ApiOutlined, CloudServerOutlined } from '@ant-design/icons'
import { number } from '../ui'
import { IcwApiClient, IcwApiError } from './icwApi'
import type { IntelInfraTab } from './route'
import type { SettingsOverviewResponse, SourceCatalog } from './icwTypes'

export function IntelInfraPage({
  icw,
  tab,
  active,
  onChangeTab,
}: {
  icw: IcwApiClient
  tab: IntelInfraTab
  active: boolean
  onChangeTab: (next: IntelInfraTab) => void
}) {
  const [settings, setSettings] = useState<SettingsOverviewResponse>()
  const [catalog, setCatalog] = useState<SourceCatalog>()

  useEffect(() => {
    if (!active) return
    const controller = new AbortController()
    void Promise.all([
      icw.getSettingsOverview(controller.signal).catch((err) => {
        if (err instanceof IcwApiError && err.status === 401) throw err
        return undefined
      }),
      icw.getSourceCatalog(controller.signal).catch((err) => {
        if (err instanceof IcwApiError && err.status === 401) throw err
        return undefined
      }),
    ])
      .then(([s, c]) => {
        if (controller.signal.aborted) return
        if (s) setSettings(s)
        if (c) setCatalog(c)
      })
      .catch(() => undefined)
    return () => controller.abort()
  }, [icw, active])

  const supportedSources = catalog?.items.filter((s) => s.availability !== 'retired') ?? []
  const enabledSources = supportedSources.filter((s) => s.enabled && s.eligible)

  return (
    <>
      <div className="page-bar worker-page-bar">
        <h1>源与代理池</h1>
        <div className="page-tabs" role="tablist" aria-label="源与代理池分组">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'proxies'}
            onClick={() => onChangeTab('proxies')}
          >
            代理池
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'sources'}
            onClick={() => onChangeTab('sources')}
          >
            子域名源与密钥
          </button>
        </div>
        <span className="bar-spacer" />
        <Tag color="blue">Phase 3 完整配置中心开发中</Tag>
      </div>

      {tab === 'proxies' ? (
        <section className="table-panel icw-unavailable-panel">
          <Empty
            image={<CloudServerOutlined className="icw-unavailable-icon" />}
            description={
              <div className="icw-unavailable-copy">
                <strong>出口代理池配置中心（Phase 3 接入）</strong>
                <p className="muted">
                  当前可用路由出口：{number(settings?.proxy_summary?.total_routable ?? 0)} 个
                  （国内 {number(settings?.proxy_summary?.cn_routable ?? 0)} · 全局{' '}
                  {number(settings?.proxy_summary?.global_routable ?? 0)} · 手动代理{' '}
                  {number(settings?.manual_proxies.length ?? 0)} 条）。
                </p>
              </div>
            }
          />
        </section>
      ) : (
        <section className="table-panel icw-unavailable-panel">
          <Empty
            image={<ApiOutlined className="icw-unavailable-icon" />}
            description={
              <div className="icw-unavailable-copy">
                <strong>37 源子域名与密钥配置中心（Phase 3 接入）</strong>
                <p className="muted">
                  当前可用数据源：{number(enabledSources.length)} / {number(supportedSources.length)} 个
                  （免密源开箱即用，Fernet 加密密钥管理将在 Phase 3 完整迁移）。
                </p>
              </div>
            }
          />
        </section>
      )}
    </>
  )
}
