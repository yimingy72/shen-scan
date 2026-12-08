import { lazy, memo, Suspense, startTransition, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { App as AntApp } from 'antd'
import { CloudServerOutlined, DatabaseOutlined, FileSearchOutlined, LogoutOutlined, BookOutlined } from '@ant-design/icons'
import { ApiClient, type Run } from './api'
import { Brand, LoadError, PageActivity, Status, clearLoadCache, useLoad, PageSkeleton } from './ui'
import { RunsPage } from './RunsPage'

const CreateRun = lazy(() => import('./CreateRun').then(m => ({ default: m.CreateRun })))

const ResultsPage = memo(lazy(() => import('./Results').then(module => ({ default: module.ResultsPage }))), (previous, next) => {
  if (previous.active || next.active) return previous.api === next.api && previous.runs === next.runs && previous.runId === next.runId && previous.active === next.active && previous.selectRun === next.selectRun && previous.reloadRuns === next.reloadRuns && previous.copyRun === next.copyRun && previous.deletedRun === next.deletedRun
  return previous.api === next.api && previous.runId === next.runId && previous.active === next.active && previous.copyRun === next.copyRun && previous.deletedRun === next.deletedRun
})
function prefetchPage(page: Route['page']) {
  if (page === 'results') void import('./Results')
  else if (page === 'workers') void import('./Workers')
  else if (page === 'library') void import('./Library')
}
const WorkersPage = memo(lazy(() => import('./Workers').then(module => ({ default: module.WorkersPage }))))
const LibraryPage = memo(lazy(() => import('./Library').then(module => ({ default: module.LibraryPage }))))

const LAST_RUN_KEY = 'scan-platform-last-run'
type Route = { page: 'runs' | 'results' | 'workers' | 'library'; runId: string }
function readRoute(): Route {
  const [path, query] = location.hash.slice(1).split('?')
  return { page: path === 'results' || path === 'workers' || path === 'library' ? path : 'runs', runId: new URLSearchParams(query).get('run') || '' }
}
const pageScroll = new Map<Route['page'], number>()
function go(page: Route['page'], runId = '') {
  pageScroll.set(readRoute().page, window.scrollY)
  location.hash = page + (runId ? `?run=${encodeURIComponent(runId)}` : '')
}
function PageSlot({ active, children }: { active: boolean; children: ReactNode }) {
  return <div className="page-slot" hidden={!active}>{children}</div>
}

export function Workspace({ api, logout }: { api: ApiClient; logout: () => void }) {
  const { message } = AntApp.useApp()
  const [route, setRoute] = useState<Route>(readRoute)
  const [mounted, setMounted] = useState<Set<Route['page']>>(() => new Set([route.page]))
  const currentPage = useRef(route.page)
  const lastRunId = useRef(route.runId || sessionStorage.getItem(LAST_RUN_KEY) || '')
  const [createOpen, setCreateOpen] = useState(false)
  const [createSource, setCreateSource] = useState<Run>()
  const [createKey, setCreateKey] = useState(0)
  const [deletedIDs, setDeletedIDs] = useState<Set<string>>(() => new Set())
  const [runPoll, setRunPoll] = useState(0)
  const runsData = useLoad<{ items: Run[] }>(api, ['workers', 'library'].includes(route.page) ? null : '/runs?summary=true', runPoll)
  const loadedRuns = useMemo(() => (runsData.data?.items || []).filter(run => !deletedIDs.has(run.id)), [runsData.data, deletedIDs])
  const lastRuns = useRef<Run[]>([])
  if (runsData.data) lastRuns.current = loadedRuns
  const runs = runsData.data ? loadedRuns : lastRuns.current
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
    const listener = () => {
      const next = readRoute()
      if (next.page !== currentPage.current) pageScroll.set(currentPage.current, window.scrollY)
      startTransition(() => setRoute(next))
    }
    window.addEventListener('hashchange', listener)
    return () => window.removeEventListener('hashchange', listener)
  }, [])
  useLayoutEffect(() => { window.scrollTo(0, pageScroll.get(route.page) ?? 0) }, [route.page])
  const reloadRuns = useCallback(() => void runsData.reload(), [runsData.reload])
  const selectRun = useCallback((id: string) => go('results', id), [])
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
  const pageActive = (page: Route['page']) => route.page === page

  return <div className="app-shell">
    <aside className="sidebar">
      <Brand />
      <nav aria-label="主导航">
        {[{ key: 'runs', label: '扫描任务', icon: <FileSearchOutlined /> }, { key: 'results', label: '任务工作区', icon: <DatabaseOutlined /> }, { key: 'workers', label: '节点与设置', icon: <CloudServerOutlined /> }, { key: 'library', label: '指纹库', icon: <BookOutlined /> }].map(item =>
          <button key={item.key} className={`nav-item ${route.page === item.key ? 'active' : ''}`} onClick={() => go(item.key as Route['page'], item.key === 'results' ? (route.runId || lastRunId.current) : '')} onMouseEnter={() => prefetchPage(item.key as Route['page'])} onFocus={() => prefetchPage(item.key as Route['page'])} aria-current={route.page === item.key ? 'page' : undefined} aria-label={item.label}>{item.icon}<span>{item.label}</span></button>
        )}
      </nav>
      <div className="sidebar-footer">
        <Status value={runsData.error ? 'offline' : 'ready'} label={runsData.error ? '连接异常' : '控制面在线'} />
        <a className="scanner-source" href="/downloads/masscan-source-1.3.2-scan-platform.tar.gz">扫描器源码 · AGPLv3</a>
        <button className="user-button" onClick={logout}><span className="avatar">AD</span><span>管理员</span><LogoutOutlined /></button>
      </div>
    </aside>
    <main className="workspace">
      <LoadError error={runsData.error} retry={reloadRuns} />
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
    <Suspense fallback={<PageSkeleton />}>{createOpen && <CreateRun key={createKey} api={api} source={createSource} open={createOpen} close={() => setCreateOpen(false)} created={run => { setCreateOpen(false); void runsData.reload(); go('results', run.id) }} />}</Suspense>
  </div>
}
