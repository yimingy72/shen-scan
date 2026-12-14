import { lazy, memo, Suspense, startTransition, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Alert, App as AntApp, Button, Form, Input, Modal, Tooltip } from 'antd'
import {
  ApiOutlined,
  BookOutlined,
  CloudServerOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  FileSearchOutlined,
  KeyOutlined,
  LogoutOutlined,
  NodeIndexOutlined,
  RadarChartOutlined,
} from '@ant-design/icons'
import { ApiClient, type AuthUser, type Run } from './api'
import { Brand, LoadError, PageActivity, Status, clearLoadCache, useLoad, PageSkeleton } from './ui'
import { RunsPage } from './RunsPage'
import { IcwApiClient } from './intel/icwApi'
import { buildAppHash, isIntelPage, parseAppHash, type AppPage, type AppRoute, type IntelInfraTab } from './intel/route'
import { IcwUnavailable, useIcwHealth } from './intel/IcwUnavailable'
import type { IntelKind, IntelTaskSeed } from './intel/icwTypes'

const CreateRun = lazy(() => import('./CreateRun').then(m => ({ default: m.CreateRun })))
const NewIntelTaskDrawer = lazy(() => import('./intel/NewIntelTaskDrawer').then(m => ({ default: m.NewIntelTaskDrawer })))
const IntelOverviewPage = memo(lazy(() => import('./intel/IntelOverviewPage').then(m => ({ default: m.IntelOverviewPage }))))
const IntelTasksPage = memo(lazy(() => import('./intel/IntelTasksPage').then(m => ({ default: m.IntelTasksPage }))))
const IntelTaskDetailPage = memo(lazy(() => import('./intel/IntelTaskDetailPage').then(m => ({ default: m.IntelTaskDetailPage }))))
const IntelInfraPage = memo(lazy(() => import('./intel/IntelInfraPage').then(m => ({ default: m.IntelInfraPage }))))

const ResultsPage = memo(lazy(() => import('./Results').then(module => ({ default: module.ResultsPage }))), (previous, next) => {
  if (previous.active || next.active) return previous.api === next.api && previous.runs === next.runs && previous.runId === next.runId && previous.active === next.active && previous.selectRun === next.selectRun && previous.reloadRuns === next.reloadRuns && previous.copyRun === next.copyRun && previous.deletedRun === next.deletedRun
  return previous.api === next.api && previous.runId === next.runId && previous.active === next.active && previous.copyRun === next.copyRun && previous.deletedRun === next.deletedRun
})

function prefetchPage(page: AppPage) {
  if (page === 'results') void import('./Results')
  else if (page === 'workers') void import('./Workers')
  else if (page === 'library') void import('./Library')
  else if (page === 'intel-overview') void import('./intel/IntelOverviewPage')
  else if (page === 'intel-tasks') void import('./intel/IntelTasksPage')
  else if (page === 'intel-detail') void import('./intel/IntelTaskDetailPage')
  else if (page === 'intel-infra') void import('./intel/IntelInfraPage')
}

const WorkersPage = memo(lazy(() => import('./Workers').then(module => ({ default: module.WorkersPage }))))
const LibraryPage = memo(lazy(() => import('./Library').then(module => ({ default: module.LibraryPage }))))

const LAST_RUN_KEY = 'scan-platform-last-run'
const LAST_INTEL_TASK_KEY = 'scan-platform-last-intel-task'

function readLastIntelTask(): { kind: IntelKind; id: string } | null {
  try {
    const raw = sessionStorage.getItem(LAST_INTEL_TASK_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as { kind?: string; id?: string }
    if (!parsed.id) return null
    return { kind: parsed.kind === 'subdomain' ? 'subdomain' : 'collection', id: parsed.id }
  } catch {
    return null
  }
}

function writeLastIntelTask(kind: IntelKind, id: string) {
  try {
    sessionStorage.setItem(LAST_INTEL_TASK_KEY, JSON.stringify({ kind, id }))
  } catch {
    /* storage may be unavailable */
  }
}

function clearLastIntelTask() {
  try {
    sessionStorage.removeItem(LAST_INTEL_TASK_KEY)
  } catch {
    /* storage may be unavailable */
  }
}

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
    intelKind?: IntelKind
    intelId?: string
    infraTab?: IntelInfraTab
    query?: string
  } = {},
) {
  goHash(buildAppHash(page, options))
}

function PageSlot({ active, children }: { active: boolean; children: ReactNode }) {
  return <div className="page-slot" hidden={!active}>{children}</div>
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
  const [mounted, setMounted] = useState<Set<AppPage>>(() => new Set([route.page]))
  const currentPage = useRef(route.page)
  const lastRunId = useRef(route.runId || sessionStorage.getItem(LAST_RUN_KEY) || '')
  const lastIntelTask = useRef<{ kind: IntelKind; id: string } | null>(
    route.intelId ? { kind: route.intelKind, id: route.intelId } : readLastIntelTask(),
  )

  const [createOpen, setCreateOpen] = useState(false)
  const [createSource, setCreateSource] = useState<Run>()
  const [createKey, setCreateKey] = useState(0)
  const [intelTaskSeed, setIntelTaskSeed] = useState<IntelTaskSeed>()
  const [deletedIDs, setDeletedIDs] = useState<Set<string>>(() => new Set())
  const [runPoll, setRunPoll] = useState(0)

  const icw = useMemo(
    () => new IcwApiClient('/api/icw', () => (onSessionExpired ?? logout)(), api.signal),
    [api, onSessionExpired, logout],
  )

  const runsData = useLoad<{ items: Run[] }>(
    api,
    ['workers', 'library'].includes(route.page) || isIntelPage(route.page) ? null : '/runs?summary=true',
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
    setRunPoll(route.page === 'runs' && hasActive ? 6000 : 0)
  }, [runsData.data, route.page])

  useEffect(() => {
    setMounted(previous => previous.has(route.page) ? previous : new Set(previous).add(route.page))
  }, [route.page])

  useEffect(() => { currentPage.current = route.page }, [route.page])

  useEffect(() => {
    if (route.page === 'results' && route.runId) {
      lastRunId.current = route.runId
      sessionStorage.setItem(LAST_RUN_KEY, route.runId)
    }
  }, [route.page, route.runId])

  useEffect(() => {
    if (route.page === 'intel-detail' && route.intelId) {
      const ref = { kind: route.intelKind, id: route.intelId }
      lastIntelTask.current = ref
      writeLastIntelTask(ref.kind, ref.id)
    }
  }, [route.page, route.intelKind, route.intelId])

  useEffect(() => {
    const listener = () => {
      const next = readRoute()
      if (next.page !== currentPage.current) pageScroll.set(currentPage.current, window.scrollY)
      startTransition(() => setRoute(next))
    }
    window.addEventListener('hashchange', listener)
    window.addEventListener('popstate', listener)
    return () => {
      window.removeEventListener('hashchange', listener)
      window.removeEventListener('popstate', listener)
    }
  }, [])

  useLayoutEffect(() => { window.scrollTo(0, pageScroll.get(route.page) ?? 0) }, [route.page])

  const reloadRuns = useCallback(() => void runsData.reload(), [runsData.reload])
  const selectRun = useCallback((id: string) => go('results', { runId: id }), [])
  const openCreate = useCallback(() => { setCreateSource(undefined); setCreateKey(n => n + 1); setCreateOpen(true) }, [])
  const copyRun = useCallback(async (id: string) => {
    try {
      const source = await api.request<Run>(`/runs/${encodeURIComponent(id)}`)
      setCreateSource(source); setCreateKey(n => n + 1); setCreateOpen(true)
    } catch (e) { message.error(e instanceof Error ? e.message : '无法读取原任务') }
  }, [api, message])
  const deletedRun = useCallback((id: string) => {
    clearLoadCache()
    setDeletedIDs(ids => new Set(ids).add(id))
    lastRuns.current = lastRuns.current.filter(run => run.id !== id)
    if (lastRunId.current === id) { lastRunId.current = ''; sessionStorage.removeItem(LAST_RUN_KEY) }
    if (readRoute().runId === id) go('runs')
    reloadRuns()
  }, [reloadRuns])

  const openIntelDetail = useCallback((kind: IntelKind, id: string) => {
    go('intel-detail', { intelKind: kind, intelId: id })
  }, [])

  const openIntelTasks = useCallback((query = '') => {
    go('intel-tasks', { query })
  }, [])

  const openIntelInfra = useCallback((infraTab: IntelInfraTab) => {
    go('intel-infra', { infraTab })
  }, [])

  const handleDeletedIntelTask = useCallback((kind: IntelKind, id: string) => {
    if (lastIntelTask.current?.kind === kind && lastIntelTask.current.id === id) {
      lastIntelTask.current = null
      clearLastIntelTask()
    }
  }, [])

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
        { key: 'intel-overview', label: '情报总览', icon: <DashboardOutlined /> },
        { key: 'intel-tasks', label: '情报任务', icon: <RadarChartOutlined /> },
        { key: 'intel-detail', label: '情报工作区', icon: <NodeIndexOutlined /> },
        { key: 'intel-infra', label: '源与代理池', icon: <ApiOutlined /> },
      ],
    },
    {
      group: '资产测绘',
      items: [
        { key: 'runs', label: '扫描任务', icon: <FileSearchOutlined /> },
        { key: 'results', label: '任务工作区', icon: <DatabaseOutlined /> },
        { key: 'workers', label: '节点与设置', icon: <CloudServerOutlined /> },
        { key: 'library', label: '指纹库', icon: <BookOutlined /> },
      ],
    },
  ]

  const navigateNavItem = (key: AppPage) => {
    if (key === 'results') {
      go('results', { runId: route.runId || lastRunId.current })
      return
    }
    if (key === 'intel-detail') {
      const targetId = route.intelId || lastIntelTask.current?.id || ''
      const targetKind = route.intelId ? route.intelKind : lastIntelTask.current?.kind || 'collection'
      go('intel-detail', { intelKind: targetKind, intelId: targetId })
      return
    }
    if (key === 'intel-infra') {
      go('intel-infra', { infraTab: route.infraTab })
      return
    }
    go(key)
  }

  const intelPageTitle =
    route.page === 'intel-overview'
      ? '情报总览'
      : route.page === 'intel-tasks'
        ? '情报任务'
        : route.page === 'intel-detail'
          ? '情报工作区'
          : '源与代理池'

  return <div className="app-shell">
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
                onMouseEnter={() => prefetchPage(item.key)}
                onFocus={() => prefetchPage(item.key)}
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
              <span className="sidebar-auth-mode">{user.auth_mode === 'token' ? '令牌会话' : '安全会话'}</span>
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
      {!intelActive && <LoadError error={runsData.error} retry={reloadRuns} />}

      {intelActive && intelChecking && <PageSkeleton />}
      {intelActive && intelUnavailable && (
        <IcwUnavailable
          title={intelPageTitle}
          status={intelUnavailable}
          onRetry={icwHealth.reload}
        />
      )}

      {mounted.has('intel-overview') && intelReady && (
        <PageSlot active={pageActive('intel-overview')}>
          <PageActivity active={pageActive('intel-overview')}>
            <Suspense fallback={<PageSkeleton />}>
              <IntelOverviewPage
                icw={icw}
                active={pageActive('intel-overview')}
                onNewTask={(seed) => setIntelTaskSeed(seed)}
                onOpenDetail={openIntelDetail}
                onOpenTasks={openIntelTasks}
                onOpenInfra={openIntelInfra}
              />
            </Suspense>
          </PageActivity>
        </PageSlot>
      )}

      {mounted.has('intel-tasks') && intelReady && (
        <PageSlot active={pageActive('intel-tasks')}>
          <PageActivity active={pageActive('intel-tasks')}>
            <Suspense fallback={<PageSkeleton />}>
              <IntelTasksPage
                icw={icw}
                queryString={pageActive('intel-tasks') ? route.query : ''}
                active={pageActive('intel-tasks')}
                onNavigateQuery={(nextQuery) => openIntelTasks(nextQuery)}
                onNewTask={(seed) => setIntelTaskSeed(seed)}
                onOpenDetail={openIntelDetail}
                onDeletedTask={handleDeletedIntelTask}
              />
            </Suspense>
          </PageActivity>
        </PageSlot>
      )}

      {mounted.has('intel-detail') && intelReady && (() => {
        const detailKind = route.intelId ? route.intelKind : lastIntelTask.current?.kind || 'collection'
        const detailId = route.intelId || lastIntelTask.current?.id || ''
        return (
          <PageSlot active={pageActive('intel-detail')}>
            <PageActivity active={pageActive('intel-detail')}>
              <Suspense fallback={<PageSkeleton />}>
                <IntelTaskDetailPage
                  key={`${detailKind}:${detailId}`}
                  icw={icw}
                  kind={detailKind}
                  id={detailId}
                  active={pageActive('intel-detail')}
                  onBack={() => openIntelTasks()}
                  onOpenDetail={openIntelDetail}
                  onNewTask={(seed) => setIntelTaskSeed(seed)}
                  onOpenTasks={() => openIntelTasks()}
                />
              </Suspense>
            </PageActivity>
          </PageSlot>
        )
      })()}

      {mounted.has('intel-infra') && intelReady && (
        <PageSlot active={pageActive('intel-infra')}>
          <PageActivity active={pageActive('intel-infra')}>
            <Suspense fallback={<PageSkeleton />}>
              <IntelInfraPage
                icw={icw}
                tab={route.infraTab}
                active={pageActive('intel-infra')}
                onChangeTab={openIntelInfra}
              />
            </Suspense>
          </PageActivity>
        </PageSlot>
      )}

      {mounted.has('runs') && <PageSlot active={pageActive('runs')}>
        <PageActivity active={pageActive('runs')}>
          <RunsPage api={api} runs={runs} loading={runsData.loading} reload={reloadRuns} openCreate={openCreate} copyRun={copyRun} deletedRun={deletedRun} openRun={selectRun} />
        </PageActivity>
      </PageSlot>}
      {mounted.has('results') && <PageSlot active={pageActive('results')}>
        <PageActivity active={pageActive('results')}>
          <Suspense fallback={<PageSkeleton />}>
            <ResultsPage api={api} runs={runs} runId={route.runId || lastRunId.current} selectRun={selectRun} reloadRuns={reloadRuns} copyRun={copyRun} deletedRun={deletedRun} active={pageActive('results')} />
          </Suspense>
        </PageActivity>
      </PageSlot>}
      {mounted.has('workers') && <PageSlot active={pageActive('workers')}>
        <PageActivity active={pageActive('workers')}>
          <Suspense fallback={<PageSkeleton />}>
            <WorkersPage api={api} openRun={selectRun} active={pageActive('workers')} />
          </Suspense>
        </PageActivity>
      </PageSlot>}
      {mounted.has('library') && <PageSlot active={pageActive('library')}>
        <PageActivity active={pageActive('library')}>
          <Suspense fallback={<PageSkeleton />}>
            <LibraryPage api={api} active={pageActive('library')} />
          </Suspense>
        </PageActivity>
      </PageSlot>}
    </main>

    <Suspense fallback={<PageSkeleton />}>
      {createOpen && <CreateRun key={createKey} api={api} source={createSource} open={createOpen} close={() => setCreateOpen(false)} created={run => { setCreateOpen(false); void runsData.reload(); go('results', { runId: run.id }) }} />}
    </Suspense>

    <Suspense fallback={null}>
      {intelTaskSeed && (
        <NewIntelTaskDrawer
          icw={icw}
          seed={intelTaskSeed}
          onClose={() => setIntelTaskSeed(undefined)}
          onCreated={(kind, id) => {
            setIntelTaskSeed(undefined)
            openIntelDetail(kind, id)
          }}
          onOpenInfra={openIntelInfra}
        />
      )}
    </Suspense>

    <Modal
      open={passwordOpen}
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
        <div className="drawer-actions">
          <Button onClick={() => setPasswordOpen(false)} disabled={passwordBusy}>取消</Button>
          <Button type="primary" htmlType="submit" loading={passwordBusy}>确认修改</Button>
        </div>
      </Form>
    </Modal>
  </div>
}
