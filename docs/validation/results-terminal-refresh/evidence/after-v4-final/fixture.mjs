// A loopback HTTP API fixture for the real built frontend. It replaces Control
// responses only; no Agent, browser scan, database, or external target is used.
import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { resolve, extname, sep } from 'node:path'
import { createHash } from 'node:crypto'

export const credential = 'results-terminal-local-fixture'
const options = { passive: true, active: false, js_dom: true, screenshot: true }
const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=', 'base64')
const digest = createHash('sha256').update(png).digest('hex')
export async function startFixture(dist) {
  const events = [], held = []
  const state = { status: 'running', result: 'parent', authorized: true, hold: null, serial: 0, sessionLabel: '', failNextHTTP: false, ports: false, multiEOF: false, initialEmpty: false }
  function observation(runId = 'fixture-a', variant = state.result, query = '', offset = 0) {
    const pending = variant === 'parent', eof = variant === 'eof', normal = runId === 'fixture-b' || variant === 'normal'
    const id = `${runId}-${variant}${query ? '-' + query : ''}-${offset}${state.sessionLabel}`
    return {
      id, run_id: runId, observed_at: '2026-12-03T21:59:00Z', kind: 'http',
      source_target: 'fixture.invalid', target: eof ? 'https://fixture.invalid/failure/drop' : 'https://fixture.invalid/page', url: eof ? 'https://fixture.invalid/failure/drop' : 'https://fixture.invalid/page',
      ip: '192.0.2.10', port: 443, protocol: 'https', status_code: eof ? 0 : 200,
      title: query ? `QUERY ${query}` : offset ? `PAGE ${offset / 50 + 1}` : runId === 'fixture-b' ? 'RUN B FINAL' : 'Captured HTTP page' + state.sessionLabel,
      coverage: pending || eof || variant === 'partial' ? 'partial' : 'complete',
      outcome: pending || eof || variant === 'partial' ? 'incomplete' : 'identified',
      error: eof ? 'web helper: fixture connection closed: EOF' : variant === 'partial' ? 'fixture response body truncated' : '',
      web_scan_options: normal || eof ? { ...options, js_dom: false, screenshot: false } : options,
      ...(!normal && !eof ? {
        browser: { profile: 'wapp-browser-v1', state: pending ? 'pending' : variant === 'partial' ? 'partial' : 'complete',
          js_dom: { state: pending ? 'pending' : variant === 'partial' ? 'partial' : 'complete' } },
        screenshot: pending ? { state: 'pending' } : { id: 'fixture-png', state: variant === 'partial' ? 'partial' : 'complete', sha256: digest, width: 1, height: 1, bytes: png.length },
      } : {}),
      response_raw: eof ? '' : 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>fixture</p>', body_excerpt: eof ? '' : '<p>fixture</p>',
      evidence: JSON.stringify({ probe: { execution_profile: 'web-full-v2', input_url: 'https://fixture.invalid/page', requests: 1,
        capability_gaps: normal || eof ? [] : ['wappalyzer-browser-js-dom'] },
        fingerprint: { active: { complete: true, stop_reason: 'active-disabled' } },
        ...(!pending && !normal && !eof ? { browser: { complete: variant !== 'partial', js_dom: { state: variant === 'partial' ? 'partial' : 'complete' }, total_rules: 7195, evaluated_rules: 7192, unsupported_rules: 3, incomplete_rules: 0, requests: 1 } } : {}),
      }),
    }
  }
  const observations = new Map()
  function run(id = 'fixture-a') {
    const status = id === 'fixture-b' ? 'completed' : state.status
    return { id, name: id === 'fixture-a' ? 'Fixture A' : 'Fixture B', targets: ['https://fixture.invalid/page'], modes: ['http'],
      status, web_scan_options: options, created_at: '2026-12-03T21:47:00Z', updated_at: '2026-12-03T21:59:00Z',
      task_total: 2, task_done: status === 'running' ? 1 : 2, task_failed: status === 'failed' ? 1 : 0,
      asset_count: 1, target_count: 1, target_done: status === 'running' ? 0 : 1, input_count: 1,
      open_port_count: 0, http_count: 1, error: status === 'failed' ? 'fixture task execution failed' : '', poc_enabled: false }
  }
  function target(id) {
    const r = run(id)
    return { target: 'fixture.invalid', state: r.status === 'running' ? 'running' : r.status === 'failed' ? 'failed' : 'completed',
      task_total: 2, task_done: r.task_done, task_failed: r.task_failed, port_state: state.ports ? (r.status === 'running' ? 'running' : 'completed') : 'not_scanned', open_port_count: state.ports ? 1 : 0,
      http_count: 1, error_count: state.result === 'eof' ? 1 : 0, ips: ['192.0.2.10'], services: ['https'], products: [],
      ports: state.ports ? [443] : [], titles: ['Captured HTTP page'], technologies: [], updated_at: r.updated_at }
  }
  const root = resolve(dist)
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost')
    try {
      if (!url.pathname.startsWith('/api/')) {
        const file = resolve(root, '.' + (url.pathname === '/' ? '/index.html' : url.pathname))
        if (file !== root && !file.startsWith(root + sep)) { res.writeHead(403).end(); return }
        const body = await readFile(file)
        res.writeHead(200, { 'Content-Type': ({ '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' })[extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' }).end(body)
        return
      }
      const entry = { serial: ++state.serial, utc: new Date().toISOString(), method: req.method, path: req.url, fixture_status: state.status, fixture_result: state.result }
      events.push(entry)
      res.on('close', () => { entry.closed = true; entry.aborted = !res.writableEnded })
      if (!state.authorized || req.headers.authorization !== `Bearer ${credential}`) {
        entry.code = 401; res.writeHead(401, { 'Content-Type': 'application/json' }).end(JSON.stringify({ error: 'fixture unauthorized' })); return
      }
      let value
      const parts = url.pathname.split('/'), id = parts[3]
      if (url.pathname === '/api/worker-pool') value = { enabled: false, desired_workers: 0, status: 'ready' }
      else if (url.pathname === '/api/runs') value = { items: [run(), run('fixture-b')] }
      else if (parts[2] === 'runs' && parts[4] === 'http') {
        if (state.failNextHTTP) {
          state.failNextHTTP = false; entry.code = 503
          res.writeHead(503, { 'Content-Type': 'application/json' }).end(JSON.stringify({ error: 'fixture temporary result read failure' })); return
        }
        const variant = id === 'fixture-b' ? 'normal' : state.result
        const item = observation(id, variant, url.searchParams.get('q') || '', Number(url.searchParams.get('offset') || 0))
        observations.set(item.id, structuredClone(item))
        const empty = (state.result === 'empty' || state.initialEmpty && state.status === 'running') && id !== 'fixture-b'
        const items = empty ? [] : [item]
        if (state.multiEOF && state.status !== 'running' && id === 'fixture-a' && url.searchParams.get('status') !== 'responded') {
          const failed = observation(id, 'eof')
          observations.set(failed.id, structuredClone(failed)); items.push(failed)
        }
        value = { items, total: empty ? 0 : state.multiEOF ? items.length : 120 }
      } else if (parts[2] === 'runs' && parts[4] === 'ports') value = { items: [{ port: 443, is_open: true, service: state.status === 'running' ? '' : 'https', product: state.status === 'running' ? '' : 'FINAL SERVICE', service_state: state.status === 'running' ? 'queued' : 'completed', http: [] }], total: 1 }
      else if (parts[2] === 'runs' && parts[4] === 'results') value = { items: [target(id)], total: 1, summary: { targets: 1, open_ports: state.ports ? 1 : 0, http_endpoints: 1, targets_with_errors: run(id).task_failed, limited_targets: 0 } }
      else if (parts[2] === 'runs' && !parts[4]) value = run(id)
      else if (parts[2] === 'observations' && parts[4] === 'screenshot') {
        entry.code = 200; entry.screenshot_observation_id = id; res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'private, no-store' }).end(png); return
      } else if (parts[2] === 'observations') value = observations.get(decodeURIComponent(id))
      if (value === undefined) { entry.code = 404; res.writeHead(404).end(); return }
      const body = JSON.stringify(value)
      entry.returned_ids = value.items?.map(item => item.id || item.target)
      entry.returned_statuses = value.items?.map(item => item.status).filter(Boolean)
      if (state.hold?.(url, entry)) {
        state.hold = null
        await new Promise(resolveHeld => held.push({ entry, release: resolveHeld }))
      }
      entry.code = 200; entry.sent_utc = new Date().toISOString()
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }).end(body)
    } catch (error) {
      events.push({ error: error.message, path: req.url })
      if (!res.headersSent) res.writeHead(500).end()
    }
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  return { state, events, held, base: `http://127.0.0.1:${server.address().port}`, release: () => held.splice(0).forEach(item => item.release()),
    close: async () => { held.splice(0).forEach(item => item.release()); server.closeAllConnections(); await new Promise(done => server.close(done)) } }
}
