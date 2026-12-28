import { lazy, memo, Suspense, startTransition, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Alert, App as AntApp, Button, Form, Input, Modal, Tooltip } from 'antd'
import {
  ApiOutlined,
  BookOutlined,
  CloudServerOutlined,
  FileSearchOutlined,
  GlobalOutlined,
  KeyOutlined,
  LogoutOutlined,
  SearchOutlined,
} from '@ant-design/icons'
import { ApiClient, type Asset, type AuthUser, type LibraryRule, type Run } from './api'
import { Brand, LoadError, PageActivity, Status, clearLoadCache, useLoad, usePageVisible, PageSkeleton } from './ui'
import { IcwApiClient } from './intel/icwApi'
import { buildAppHash, isIntelPage, parseAppHash, type AppPage, type AppRoute, type IntelInfraTab } from './intel/route'
import { classifyRouteTransition, transitionClassName, type RouteTransitionKind } from './intel/routeTransition'
import { IcwUnavailable, useIcwHealth } from './intel/IcwUnavailable'
import { ProgressFallback, TopProgressBar } from './TopProgressBar'
import { prefetchPage } from './prefetch'
import type { IntelTaskSeed } from './intel/icwTypes'

const CreateRun = lazy(() => import('./CreateRun').then(m => ({ default: m.CreateRun })))
const RunsPage = memo(lazy(() => import('./RunsPage').then(m => ({ default: m.RunsPage }))))
const IcpWorkbenchPage = memo(lazy(() => import('./intel/IcpWorkbenchPage').then(m => ({ default: m.IcpWorkbenchPage }))))
const SubdomainWorkbenchPage = memo(lazy(() => import('./intel/SubdomainWorkbenchPage').then(m => ({ default: m.SubdomainWorkbenchPage }))))
const IntelInfraPage = memo(lazy(() => import('./intel/IntelInfraPage').then(m => ({ default: m.IntelInfraPage }))))

const ResultsPage = memo(lazy(() => import('./Results').then(module => ({ default: module.ResultsPage }))), (previous, next) => {
  if (previous.active || next.active) {
    return (
      previous.api === next.api &&
      previous.runs === next.runs &&
      previous.runId === next.runId &&
      previous.active === next.active &&
      previous.selectRun === next.selectRun &&
      previous.onBack === next.onBack &&
      previous.reloadRuns === next.reloadRuns &&
      previous.copyRun === next.copyRun &&
      previous.deletedRun === next.deletedRun
    )
  }
  return (
    previous.api === next.api &&
    previous.runId === next.runId &&
    previous.active === next.active &&
    previous.copyRun === next.copyRun &&
    previous.deletedRun === next.deletedRun
  )
})

const WorkersPage = memo(lazy(() => import('./Workers').then(module => ({ default: module.WorkersPage }))))
const LibraryPage = memo(lazy(() => import('./Library').then(module => ({ default: module.LibraryPage }))))

const LAST_RUN_KEY = 'scan-platform-last-run'
const pageScroll = new Map<AppPage, number>()

function readRoute(): AppRoute {
  return parseAppHash(location.hash)
}

function goHash(nextHash: string) {
  pageScroll.set(readRoute().page, window.scrollY)
  if (location.hash !== nextHash) {
    location.hash = nextHash
  }
}

function go(
  page: AppPage,
  options: {
    runId?: string
    intelId?: string
    infraTab?: IntelInfraTab
    query?: string
  } = {},
) {
  goHash(buildAppHash(page, options))
}

function PageSlot({
  active,
  motionKind,
  children,
}: {
  active: boolean
  motionKind?: RouteTransitionKind
  children: ReactNode
}) {
  const animClass = active && motionKind === 'module' ? ' motion-enter-module' : ''
  return (
    <div
      className={`page-slot${animClass}`}
      data-motion={active && motionKind === 'module' ? 'module' : undefined}
      hidden={!active}
    >
      {children}
    </div>
  )
}

export function Workspace({
  api,
  user,
  logout,
  onSessionExpired,
}: {
  api: ApiClient
  user: AuthUser
  logout: () => void
  onSessionExpired?: () => void
}) {
  const { message } = AntApp.useApp()
  const [passwordOpen, setPasswordOpen] = useState(false)
  const [passwordBusy, setPasswordBusy] = useState(false)
  const [passwordError, setPasswordError] = useState('')
  const [passwordForm] = Form.useForm()

  const [route, setRoute] = useState<AppRoute>(readRoute)
  const [motionKind, setMotionKind] = useState<RouteTransitionKind>('none')
  const prevRouteRef = useRef<AppRoute>(route)
  const [mounted, setMounted] = useState<Set<AppPage>>(() => new Set([route.page]))
  const currentPage = useRef(route.page)
  const lastRunId = useRef(route.runId || sessionStorage.getItem(LAST_RUN_KEY) || '')
  const pageVisible = usePageVisible()

  const [createOpen, setCreateOpen] = useState(false)
  const [createSource, setCreateSource] = useState<Run>()
  const [createPreset, setCreatePreset] = useState<{ name?: string; targets?: string[]; scanPurpose?: 'discovery' | 'direct'; pocRuleIDs?: string[]; pocRules?: LibraryRule[]; modes?: ('port' | 'service' | 'http')[] }>()
  const [createKey, setCreateKey] = useState(0)
  const [icpSeed, setIcpSeed] = useState<IntelTaskSeed>()
  const [subdomainSeed, setSubdomainSeed] = useState<IntelTaskSeed>()
  const [deletedIDs, setDeletedIDs] = useState<Set<string>>(() => new Set())
  const [runPoll, setRunPoll] = useState(0)

  const icw = useMemo(
    () => new IcwApiClient('/api/icw', () => (onSessionExpired ?? logout)(), api.signal),
    [api, onSessionExpired, logout],
  )

  const runsData = useLoad<{ items: Run[] }>(
    api,
    route.page === 'scans' ? '/runs?summary=true' : null,
    runPoll,
  )
  const loadedRuns = useMemo(() => (runsData.data?.items || []).filter(run => !deletedIDs.has(run.id)), [runsData.data, deletedIDs])
  const lastRuns = useRef<Run[]>([])
  if (runsData.data) lastRuns.current = loadedRuns
  const runs = runsData.data ? loadedRuns : lastRuns.current

  const intelActive = isIntelPage(route.page)
  const icwHealth = useIcwHealth(icw, intelActive)

  useEffect(() => {
    const hasActive = !!runsData.data?.items.some(r => ['pending', 'running', 'paused'].includes(r.status))
    setRunPoll(pageVisible && route.page === 'scans' && !route.runId && hasActive ? 6000 : 0)
  }, [pageVisible, runsData.data, route.page, route.runId])

  useEffect(() => {
    setMounted(previous => previous.has(route.page) ? previous : new Set(previous).add(route.page))
  }, [route.page])

  useEffect(() => { currentPage.current = route.page }, [route.page])

  useEffect(() => {
    if (route.page === 'scans' && route.runId) {
      lastRunId.current = route.runId
      sessionStorage.setItem(LAST_RUN_KEY, route.runId)
    }
  }, [route.page, route.runId])

  // Canonicalize legacy hashes silently
  useEffect(() => {
    if (route.legacyRedirectHash && location.hash !== route.legacyRedirectHash) {
      history.replaceState(null, '', route.legacyRedirectHash)
    }
  }, [route.legacyRedirectHash])

  const applyNextRoute = useCallback((next: AppRoute) => {
    const prev = prevRouteRef.current
    if (
      prev.page === next.page &&
      prev.runId === next.runId &&
      prev.intelId === next.intelId &&
      prev.infraTab === next.infraTab &&
      prev.query === next.query &&
      prev.legacyResolveId === next.legacyResolveId
    ) {
      return
    }
    const kind = classifyRouteTransition(prev, next)
    prevRouteRef.current = next
    startTransition(() => {
      setMotionKind(kind)
      setRoute(next)
    })
  }, [])

  // Resolve #intel-detail/<runId> without explicit kind
  useEffect(() => {
    const id = route.legacyResolveId
    if (!id) return
    const controller = new AbortController()
    void icw.getQuery(id, controller.signal)
      .then(() => {
        if (controller.signal.aborted) return
        const nextHash = buildAppHash('icp', { intelId: id })
        history.replaceState(null, '', nextHash)
        applyNextRoute(parseAppHash(nextHash))
      })
      .catch(() => {
        if (controller.signal.aborted) return
        void icw.getSubdomainRun(id, controller.signal)
          .then(() => {
            if (controller.signal.aborted) return
            const nextHash = buildAppHash('subdomain', { intelId: id })
            history.replaceState(null, '', nextHash)
            applyNextRoute(parseAppHash(nextHash))
          })
          .catch(() => undefined)
      })
    return () => controller.abort()
  }, [icw, route.legacyResolveId, applyNextRoute])

  useEffect(() => {
    const listener = () => {
      const next = readRoute()
      if (next.page !== currentPage.current) pageScroll.set(currentPage.current, window.scrollY)
      applyNextRoute(next)
    }
    window.addEventListener('hashchange', listener)
    window.addEventListener('popstate', listener)
    return () => {
      window.removeEventListener('hashchange', listener)
      window.removeEventListener('popstate', listener)
    }
  }, [applyNextRoute])

  useLayoutEffect(() => { window.scrollTo(0, pageScroll.get(route.page) ?? 0) }, [route.page])

  const reloadRuns = useCallback(() => void runsData.reload(), [runsData.reload])
  const selectRun = useCallback((id: string) => go('scans', { runId: id }), [])
  const backToScans = useCallback(() => go('scans'), [])
  const openCreate = useCallback(() => { setCreateSource(undefined); setCreatePreset(undefined); setCreateKey(n => n + 1); setCreateOpen(true) }, [])
  const openQuickVulnScan = useCallback((
    ruleId: string,
    rule?: { execution_profile?: string; compatible_profile?: string; tcp_basic_compatible?: boolean; ssl_basic_compatible?: boolean; dns_basic_compatible?: boolean; nuclei?: { execution_profile?: string; compatible_profile?: string; protocols?: string[] } },
  ) => {
    const profile = rule?.compatible_profile || rule?.execution_profile || rule?.nuclei?.compatible_profile || rule?.nuclei?.execution_profile
    const isTCP = profile === 'tcp-basic-v1' || !!rule?.tcp_basic_compatible || (!!rule?.nuclei?.protocols?.includes('tcp') && !rule?.nuclei?.protocols?.includes('http'))
    const isSSL = profile === 'ssl-basic-v1' || !!rule?.ssl_basic_compatible || (!!rule?.nuclei?.protocols?.includes('ssl') && !rule?.nuclei?.protocols?.includes('http'))
    setCreateSource(undefined)
    setCreatePreset({
      scanPurpose: 'direct',
      pocRuleIDs: [ruleId],
      pocRules: rule ? [rule as LibraryRule] : undefined,
      modes: isTCP || isSSL ? ['service'] : ['http'],
    })
    setCreateKey(n => n + 1)
    go('scans')
    setCreateOpen(true)
  }, [])
  const retestFinding = useCallback((a: Asset) => {
    if (!a.rule_id) return
    const proto = (a.protocol || '').toLowerCase()
    const urlLower = (a.url || '').toLowerCase()
    const prof =
      a.execution_profile ||
      (proto === 'ssl' || urlLower.startsWith('ssl://')
        ? 'ssl-basic-v1'
        : proto === 'dns' || urlLower.startsWith('dns://')
          ? 'dns-basic-v1'
          : proto === 'tcp' || urlLower.startsWith('tcp://')
            ? 'tcp-basic-v1'
            : a.engine === 'nuclei'
              ? 'http-basic-v1'
              : '')
    let targetValue = ''
    let modes: ('port' | 'service' | 'http')[] = ['http']
    if (prof === 'dns-basic-v1') {
      targetValue = (a.host || (a.url || '').replace(/^dns:\/\//i, '').split('/')[0] || a.source_target || a.target || '').replace(/\.$/, '')
      modes = ['http']
    } else if (prof === 'ssl-basic-v1' || prof === 'tcp-basic-v1') {
      const host = a.host || a.ip || (a.url || '').replace(/^(ssl|tcp|https?):\/\//i, '').split('/')[0].split(':')[0] || a.target
      if (a.port > 0 && host) {
        targetValue = host.includes(':') ? `[${host}]:${a.port}` : `${host}:${a.port}`
        modes = ['service']
      } else {
        targetValue = a.matched_at || a.url || a.source_target || a.target
        modes = prof === 'ssl-basic-v1' ? ['http'] : ['port']
      }
    } else {
      targetValue = a.url || a.matched_at || a.source_target || a.target
      modes = ['http']
    }
    const pocMeta = {
      id: a.rule_id,
      name: a.rule_name || a.template_id || a.rule_id,
      kind: 'poc',
      engine: (a.engine === 'native' ? 'native' : 'nuclei') as LibraryRule['engine'],
      severity: a.severity || 'medium',
      enabled: true,
      builtin: false,
      revision: a.rule_revision || 1,
      template_id: a.template_id,
      execution_profile: prof || undefined,
      compatible_profile: prof || undefined,
      compatible: true,
      http_basic_compatible: prof === 'http-basic-v1',
      tcp_basic_compatible: prof === 'tcp-basic-v1',
      ssl_basic_compatible: prof === 'ssl-basic-v1',
      dns_basic_compatible: prof === 'dns-basic-v1',
    } as LibraryRule
    setCreateSource(undefined)
    setCreatePreset({
      scanPurpose: 'direct',
      name: `复测 · ${a.rule_name || a.template_id || a.rule_id}`.slice(0, 120),
      targets: targetValue ? [targetValue] : [],
      modes,
      pocRuleIDs: [a.rule_id],
      pocRules: [pocMeta],
    })
    setCreateKey(n => n + 1)
    go('scans')
    setCreateOpen(true)
  }, [])
  const copyRun = useCallback(async (id: string) => {
    try {
      const source = await api.request<Run>(`/runs/${encodeURIComponent(id)}`)
      setCreatePreset(undefined)
      setCreateSource(source); setCreateKey(n => n + 1); setCreateOpen(true)
    } catch (e) { message.error(e instanceof Error ? e.message : '无法读取原任务') }
  }, [api, message])

  const deletedRun = useCallback((id: string) => {
    clearLoadCache()
    setDeletedIDs(ids => new Set(ids).add(id))
    lastRuns.current = lastRuns.current.filter(run => run.id !== id)
    if (lastRunId.current === id) { lastRunId.current = ''; sessionStorage.removeItem(LAST_RUN_KEY) }
    if (readRoute().runId === id) go('scans')
    reloadRuns()
  }, [reloadRuns])

  const openIcpDetail = useCallback((id: string) => go('icp', { intelId: id }), [])
  const openSubdomainDetail = useCallback((id: string) => go('subdomain', { intelId: id }), [])
  const openIntelInfra = useCallback((infraTab: IntelInfraTab) => go('intel-config', { infraTab }), [])

  const pageActive = (page: AppPage) => route.page === page
  const intelReady = icwHealth.status.state === 'ready'
  const intelChecking = icwHealth.status.state === 'checking'
  const intelUnavailable =
    icwHealth.status.state === 'disabled' || icwHealth.status.state === 'offline'
      ? icwHealth.status
      : null

  const submitPassword = async (values: { current_password: string; new_password: string }) => {
    setPasswordBusy(true)
    setPasswordError('')
    try {
      await api.changePassword(values.current_password, values.new_password)
      setPasswordOpen(false)
      passwordForm.resetFields()
      message.success('密码已更新，其他设备会话已退出')
    } catch (e) {
      setPasswordError(e instanceof Error ? e.message : '修改密码失败')
    } finally {
      setPasswordBusy(false)
    }
  }

  const avatarText = (user.username || 'AD').slice(0, 2).toUpperCase()

  const navGroups: Array<{
    group: string
    items: Array<{ key: AppPage; label: string; icon: ReactNode }>
  }> = [
    {
      group: '信息收集',
      items: [
        { key: 'icp', label: 'ICP 查询', icon: <SearchOutlined /> },
        { key: 'subdomain', label: '子域名收集', icon: <GlobalOutlined /> },
        { key: 'intel-config', label: '基础配置', icon: <ApiOutlined /> },
      ],
    },
    {
      group: '资产测绘',
      items: [
        { key: 'scans', label: '扫描任务', icon: <FileSearchOutlined /> },
        { key: 'library', label: '指纹库', icon: <BookOutlined /> },
        { key: 'workers', label: '节点配置', icon: <CloudServerOutlined /> },
      ],
    },
  ]

  const navigateNavItem = (key: AppPage) => {
    if (key === 'intel-config') {
      go('intel-config', { infraTab: route.infraTab })
      return
    }
    go(key)
  }

  const intelPageTitle =
    route.page === 'icp'
      ? 'ICP 查询'
      : route.page === 'subdomain'
        ? '子域名收集'
        : '基础配置'

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <Brand />
        <nav aria-label="主导航">
          {navGroups.map((group) => (
            <div className="nav-group" key={group.group}>
              <div className="nav-group-label">{group.group}</div>
              {group.items.map((item) => (
                <button
                  key={item.key}
                  type="button"
                  className={`nav-item ${route.page === item.key ? 'active' : ''}`}
                  onClick={() => navigateNavItem(item.key)}
                  onMouseEnter={() => prefetchPage(item.key, { hasLastRun: !!lastRunId.current })}
                  onFocus={() => prefetchPage(item.key, { hasLastRun: !!lastRunId.current })}
                  aria-current={route.page === item.key ? 'page' : undefined}
                  aria-label={item.label}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-footer">
          <Status value={runsData.error ? 'offline' : 'ready'} label={runsData.error ? '连接异常' : '控制面在线'} />
          <a className="scanner-source" href="/downloads/masscan-source-1.3.2-scan-platform.tar.gz">扫描器源码 · AGPLv3</a>
          <div className="sidebar-account">
            <div className="sidebar-user">
              <span className="avatar" aria-hidden="true">{avatarText}</span>
              <div className="sidebar-user-meta">
                <span className="sidebar-username">{user.username}</span>
                <span className="sidebar-auth-mode">安全会话</span>
              </div>
            </div>
            <div className="sidebar-account-actions">
              <Tooltip title="修改密码">
                <button
                  type="button"
                  className="sidebar-action-btn"
                  aria-label="修改密码"
                  onClick={() => { setPasswordError(''); passwordForm.resetFields(); setPasswordOpen(true) }}
                >
                  <KeyOutlined />
                  <span>修改密码</span>
                </button>
              </Tooltip>
              <Tooltip title="退出登录">
                <button
                  type="button"
                  className="sidebar-action-btn danger"
                  aria-label="退出登录"
                  onClick={logout}
                >
                  <LogoutOutlined />
                  <span>退出登录</span>
                </button>
              </Tooltip>
            </div>
          </div>
        </div>
      </aside>

      <main className="workspace">
        <TopProgressBar />
        {!intelActive && <LoadError error={runsData.error} retry={reloadRuns} />}

        {intelActive && intelChecking && <PageSkeleton />}
        {intelActive && intelUnavailable && (
          <IcwUnavailable
            title={intelPageTitle}
            status={intelUnavailable}
            onRetry={icwHealth.reload}
          />
        )}

        {mounted.has('icp') && intelReady && (
          <PageSlot active={pageActive('icp')} motionKind={pageActive('icp') ? motionKind : 'none'}>
            <PageActivity active={pageActive('icp')}>
              <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
                <IcpWorkbenchPage
                  icw={icw}
                  detailId={route.page === 'icp' ? route.intelId : ''}
                  queryString={pageActive('icp') && !route.intelId ? route.query : ''}
                  active={pageActive('icp')}
                  motionKind={pageActive('icp') ? motionKind : 'none'}
                  seed={icpSeed}
                  onConsumeSeed={() => setIcpSeed(undefined)}
                  onNavigateQuery={(nextQuery) => go('icp', { query: nextQuery })}
                  onOpenDetail={openIcpDetail}
                  onBack={() => go('icp')}
                  onLaunchSubdomain={(seed) => {
                    setSubdomainSeed(seed)
                    go('subdomain')
                  }}
                  onOpenInfra={openIntelInfra}
                />
              </Suspense>
            </PageActivity>
          </PageSlot>
        )}

        {mounted.has('subdomain') && intelReady && (
          <PageSlot active={pageActive('subdomain')} motionKind={pageActive('subdomain') ? motionKind : 'none'}>
            <PageActivity active={pageActive('subdomain')}>
              <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
                <SubdomainWorkbenchPage
                  icw={icw}
                  detailId={route.page === 'subdomain' ? route.intelId : ''}
                  queryString={pageActive('subdomain') && !route.intelId ? route.query : ''}
                  active={pageActive('subdomain')}
                  motionKind={pageActive('subdomain') ? motionKind : 'none'}
                  seed={subdomainSeed}
                  onConsumeSeed={() => setSubdomainSeed(undefined)}
                  onNavigateQuery={(nextQuery) => go('subdomain', { query: nextQuery })}
                  onOpenDetail={openSubdomainDetail}
                  onBack={() => go('subdomain')}
                  onOpenInfra={openIntelInfra}
                />
              </Suspense>
            </PageActivity>
          </PageSlot>
        )}

        {mounted.has('intel-config') && intelReady && (
          <PageSlot active={pageActive('intel-config')} motionKind={pageActive('intel-config') ? motionKind : 'none'}>
            <PageActivity active={pageActive('intel-config')}>
              <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
                <IntelInfraPage
                  icw={icw}
                  tab={route.infraTab}
                  active={pageActive('intel-config')}
                  onChangeTab={openIntelInfra}
                />
              </Suspense>
            </PageActivity>
          </PageSlot>
        )}

        {mounted.has('scans') && (
          <PageSlot active={pageActive('scans')} motionKind={pageActive('scans') ? motionKind : 'none'}>
            <PageActivity active={pageActive('scans')}>
              {route.runId ? (
                <div
                  key={`scan-detail:${route.runId}`}
                  className={pageActive('scans') && motionKind === 'forward' ? transitionClassName('forward') : undefined}
                  data-motion={pageActive('scans') && motionKind === 'forward' ? 'forward' : undefined}
                >
                  <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
                    <ResultsPage
                      api={api}
                      runs={runs}
                      runId={route.runId}
                      selectRun={selectRun}
                      onBack={backToScans}
                      reloadRuns={reloadRuns}
                      copyRun={copyRun}
                      deletedRun={deletedRun}
                      onRetestFinding={retestFinding}
                      active={pageActive('scans')}
                    />
                  </Suspense>
                </div>
              ) : (
                <div
                  key="scan-list"
                  className={pageActive('scans') && motionKind === 'back' ? transitionClassName('back') : undefined}
                  data-motion={pageActive('scans') && motionKind === 'back' ? 'back' : undefined}
                >
                  <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
                    <RunsPage
                      api={api}
                      runs={runs}
                      loading={runsData.loading}
                      reload={reloadRuns}
                      openCreate={openCreate}
                      copyRun={copyRun}
                      deletedRun={deletedRun}
                      openRun={selectRun}
                    />
                  </Suspense>
                </div>
              )}
            </PageActivity>
          </PageSlot>
        )}

        {mounted.has('workers') && (
          <PageSlot active={pageActive('workers')} motionKind={pageActive('workers') ? motionKind : 'none'}>
            <PageActivity active={pageActive('workers')}>
              <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
                <WorkersPage api={api} openRun={selectRun} active={pageActive('workers')} />
              </Suspense>
            </PageActivity>
          </PageSlot>
        )}

        {mounted.has('library') && (
          <PageSlot active={pageActive('library')} motionKind={pageActive('library') ? motionKind : 'none'}>
            <PageActivity active={pageActive('library')}>
              <Suspense fallback={<ProgressFallback><PageSkeleton /></ProgressFallback>}>
                <LibraryPage api={api} active={pageActive('library')} onQuickVulnScan={openQuickVulnScan} />
              </Suspense>
            </PageActivity>
          </PageSlot>
        )}
      </main>

      <Suspense fallback={null}>
        {createOpen && (
          <CreateRun
            key={createKey}
            api={api}
            source={createSource}
            initialName={createPreset?.name}
            initialTargets={createPreset?.targets}
            initialModes={createPreset?.modes}
            initialScanPurpose={createPreset?.scanPurpose}
            initialPocRuleIDs={createPreset?.pocRuleIDs}
            initialPocRules={createPreset?.pocRules}
            open={createOpen}
            close={() => setCreateOpen(false)}
            created={run => {
              setCreateOpen(false)
              void runsData.reload()
              go('scans', { runId: run.id })
            }}
          />
        )}
      </Suspense>

      <Modal
        open={passwordOpen}
        centered
        title="修改管理员密码"
        onCancel={() => { if (!passwordBusy) setPasswordOpen(false) }}
        footer={null}
        destroyOnHidden
      >
        {passwordError && <Alert className="inline-alert" type="error" showIcon title={passwordError} />}
        <Form
          form={passwordForm}
          layout="vertical"
          requiredMark={false}
          disabled={passwordBusy}
          onFinish={submitPassword}
          onValuesChange={() => { if (passwordError) setPasswordError('') }}
        >
          <Form.Item label="当前密码" name="current_password" rules={[{ required: true, message: '请输入当前密码' }]}>
            <Input.Password autoComplete="current-password" placeholder="输入当前密码" />
          </Form.Item>
          <Form.Item
            label="新密码"
            name="new_password"
            rules={[
              { required: true, message: '请输入新密码' },
              { min: 8, message: '新密码长度至少为 8 位' },
            ]}
          >
            <Input.Password autoComplete="new-password" placeholder="至少 8 位字符" />
          </Form.Item>
          <Form.Item
            label="确认新密码"
            name="confirm_password"
            dependencies={['new_password']}
            rules={[
              { required: true, message: '请再次输入新密码' },
              ({ getFieldValue }) => ({
                validator(_, value) {
                  if (!value || getFieldValue('new_password') === value) return Promise.resolve()
                  return Promise.reject(new Error('两次输入的新密码不一致'))
                },
              }),
            ]}
          >
            <Input.Password autoComplete="new-password" placeholder="再次输入新密码" />
          </Form.Item>
          <div className="modal-actions">
            <Button onClick={() => setPasswordOpen(false)} disabled={passwordBusy}>取消</Button>
            <Button type="primary" htmlType="submit" loading={passwordBusy}>确认修改</Button>
          </div>
        </Form>
      </Modal>
    </div>
  )
}
