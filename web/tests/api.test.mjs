import assert from 'node:assert/strict'
import { afterEach, test } from 'node:test'
// Exercise the real client without adding a test framework or browser dependency.
import { ApiClient, ApiError } from '../../.cache/platform-auth-api/api.js'
const originalFetch = globalThis.fetch
afterEach(() => { globalThis.fetch = originalFetch })
const json = (body, status = 200) => new Response(JSON.stringify(body), { status })
const deferred = () => { let resolve; const promise = new Promise(done => { resolve = done }); return { promise, resolve } }

test('verification requires the protected API response, not an HTML 200 or empty body', async () => {
  for (const response of [new Response('<html>SPA fallback</html>'), json({}), new Response(null, { status: 204 })]) {
    globalThis.fetch = async () => response
    await assert.rejects(new ApiClient('/api').verify(), /API 地址/)
  }
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/worker-pool')
    assert.equal(options.credentials, 'same-origin')
    assert.equal(options.headers['X-Requested-With'], 'XMLHttpRequest')
    assert.equal(options.headers.Authorization, undefined)
    return json({ enabled: false, desired_workers: 0 })
  }
  await new ApiClient('/api').verify()
})

test('concurrent JSON/image 401 invalidates once and aborts all requests', async () => {
  const pending = [], signals = []
  let invalidations = 0
  const client = new ApiClient('/api', () => invalidations++)
  globalThis.fetch = async (_url, options) => {
    const response = deferred(); pending.push(response); signals.push(options.signal)
    return response.promise // Deliberately ignores abort to test the response fence.
  }
  const one = client.request('/runs'), two = client.blob('/observations/x/screenshot')
  const outcomes = Promise.allSettled([one, two])
  pending[0].resolve(json({ error: 'denied' }, 401))
  pending[1].resolve(json({ error: 'denied' }, 401))
  const [first, second] = await outcomes
  assert.equal(first.reason.status, 401)
  assert.equal(second.reason.name, 'AbortError')
  assert.equal(invalidations, 1)
  assert.ok(signals.every(signal => signal.aborted))
  await assert.rejects(client.request('/runs'), { name: 'AbortError' })
  assert.equal(pending.length, 2, 'disposed clients must not send more credentials')
})

for (const method of ['request', 'blob']) {
  test(`${method}: old session response cannot affect a new login with the same token`, async () => {
    for (const status of [200, 401]) {
      const late = deferred()
      let invalidations = 0
      const old = new ApiClient('/api', () => invalidations++)
      globalThis.fetch = () => late.promise
      const pending = old[method]('/resource')
      const rejected = assert.rejects(pending, { name: 'AbortError' })
      old.dispose()
      const fresh = new ApiClient('/api', () => invalidations++)
      globalThis.fetch = async () => json({ enabled: false, desired_workers: 0 })
      await fresh.verify()
      late.resolve(json({ stale: true }, status))
      await rejected
      assert.equal(invalidations, 0)
      assert.equal(fresh.signal.aborted, false)
    }
  })

  test(`${method}: caller cancellation and delayed body completion cannot return stale data`, async () => {
    const cancelled = new AbortController(), body = deferred(), received = deferred()
    const client = new ApiClient('/api')
    globalThis.fetch = async () => ({ status: 200, ok: true, text: () => { received.resolve(); return body.promise }, blob: () => { received.resolve(); return body.promise } })
    const pending = method === 'request' ? client.request('/resource', { signal: cancelled.signal }) : client.blob('/resource', cancelled.signal)
    const rejected = assert.rejects(pending, { name: 'AbortError' })
    await received.promise
    cancelled.abort()
    body.resolve(method === 'request' ? '{"stale":true}' : new Blob(['stale']))
    await rejected
    assert.equal(client.signal.aborted, false, 'request cancellation is not session invalidation')
  })

  test(`${method}: 403, cloud 422, 5xx and network failures retain the session and are not retried`, async () => {
    let calls = 0, invalidations = 0
    const client = new ApiClient('/api', () => invalidations++)
    for (const status of [403, 422, 500, 503]) {
      globalThis.fetch = async () => { calls++; return json({ error: `safe error ${status}` }, status) }
      await assert.rejects(client[method]('/resource'), error => error instanceof ApiError && error.status === status && error.message === `safe error ${status}`)
    }
    globalThis.fetch = async () => { calls++; throw new TypeError('Failed to fetch') }
    await assert.rejects(client[method]('/resource'), /Failed to fetch/)
    assert.equal(calls, 5)
    assert.equal(invalidations, 0)
    assert.equal(client.signal.aborted, false)
  })
}

test('image-only 401 also invalidates the current session', async () => {
  let invalidations = 0
  globalThis.fetch = async () => new Response('not JSON', { status: 401 })
  const client = new ApiClient('/api', () => invalidations++)
  await assert.rejects(client.blob('/observations/x/screenshot'), error => error.status === 401)
  assert.equal(invalidations, 1)
  assert.equal(client.signal.aborted, true)
})
