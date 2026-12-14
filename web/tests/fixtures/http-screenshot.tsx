import { createRoot } from 'react-dom/client'
import { flushSync } from 'react-dom'
import { ApiClient, type Asset } from '../../src/api'
import { HTTPScreenshot } from '../../src/HTTPScreenshot'
import '../../src/styles.css'

const assert = (condition: unknown, message: string) => { if (!condition) throw new Error(message) }
async function waitFor(check: () => boolean, message: string) {
  const deadline = performance.now() + 3000
  while (!check()) {
    assert(performance.now() < deadline, message)
    await new Promise(resolve => setTimeout(resolve, 10))
  }
}
const canvas = document.createElement('canvas')
canvas.width = canvas.height = 2
canvas.getContext('2d')!.fillRect(0, 0, 2, 2)
const encode = (type: string) => new Promise<Blob>((resolve, reject) => canvas.toBlob(blob => blob ? resolve(blob) : reject(new Error('image fixture encoding failed')), type))
const png = await encode('image/png'), webp = await encode('image/webp')
assert(webp.type === 'image/webp', 'browser must encode real WebP fixture bytes')
const results: { name: string; passed: boolean; error?: string }[] = []

for (const fixture of [
  { name: 'WebP full-size modal', type: 'image/webp', allowed: true },
  { name: 'legacy PNG full-size modal', type: 'image/png', allowed: true },
  { name: 'PNG thumbnail', type: 'image/png', allowed: true, thumbnail: true },
  { name: 'WebP MIME parameters', type: 'image/webp; fixture=1', allowed: true },
  ...['image/svg+xml', 'text/html', 'application/octet-stream', '', 'image/jpeg', 'image/webp-extra'].map(type => ({ name: `reject ${type || 'empty MIME'}`, type, allowed: false })),
]) {
  const holder = document.createElement('div')
  document.body.append(holder)
  const root = createRoot(holder)
  const api = new ApiClient('/api')
  const originalFetch = window.fetch, originalCreate = URL.createObjectURL, originalRevoke = URL.revokeObjectURL
  const created: { blob: Blob; url: string }[] = [], revoked: string[] = [], requests: string[] = []
  const fullPath = '/api/observations/fixture%2Fshot%3F/screenshot'
  const selected = new Blob([fixture.type.startsWith('image/webp') ? webp : png], { type: fixture.type })
  window.fetch = async (url, options) => {
    const path = String(url)
    if (path !== fullPath && path !== `${fullPath}?thumbnail=true`) return originalFetch(url, options)
    assert(options?.credentials === 'same-origin', 'screenshot lost same-origin credentials')
    assert(new Headers(options?.headers).get('X-Requested-With') === 'XMLHttpRequest', 'screenshot lost X-Requested-With header')
    assert(!new Headers(options?.headers).get('Authorization'), 'screenshot unexpectedly sent Authorization header')
    assert(!!options?.signal, 'screenshot request lost cancellation signal')
    requests.push(path)
    return new Response(path.endsWith('?thumbnail=true') ? png : selected)
  }
  URL.createObjectURL = blob => {
    if (!(blob instanceof Blob)) throw new Error('screenshot did not preserve the fetched Blob')
    const url = originalCreate.call(URL, blob)
    created.push({ blob, url })
    return url
  }
  URL.revokeObjectURL = url => { revoked.push(url); originalRevoke.call(URL, url) }
  try {
    const asset: Asset = { id: 'fixture/shot?', run_id: 'fixture', observed_at: '', kind: 'http', target: 'screenshot.invalid', url: 'http://screenshot.invalid/start', ip: '', port: 443, protocol: 'https', title: 'Fixture', screenshot: { state: 'complete', id: 'accepted-artifact', sha256: 'fixture-digest', bytes: png.size, url: fixture.type === 'image/png' ? undefined : 'https://screenshot.invalid/captured#actual-fragment' } }
    flushSync(() => root.render(<HTTPScreenshot api={api} asset={asset} />))
    await waitFor(() => {
      const image = holder.querySelector<HTMLImageElement>('.http-screenshot-thumb img')
      return !!image?.complete && image.naturalWidth === 2 && image.naturalHeight === 2
    }, 'PNG thumbnail did not decode through the real component')
    assert(requests.length === 1 && requests[0] === `${fullPath}?thumbnail=true`, 'thumbnail route changed')
    assert(created.length === 1 && created[0].blob.type === 'image/png', 'PNG thumbnail did not use an object URL')
    if (!('thumbnail' in fixture && fixture.thumbnail)) {
      holder.querySelector<HTMLElement>('.screenshot-trigger')!.click()
      await waitFor(() => requests.includes(fullPath), 'opening the modal did not request the original image')
      const addresses = [...document.querySelectorAll('.screenshot-address')].map(node => node.textContent).join(' ')
      assert(addresses.includes('入口：http://screenshot.invalid/start'), 'modal lost the entry label')
      assert(addresses.includes(asset.screenshot?.url ? '截图页：https://screenshot.invalid/captured#actual-fragment' : '截图页：未记录'), 'modal invented or lost the actual screenshot page')
      if (fixture.allowed) {
        await waitFor(() => {
          const image = document.querySelector<HTMLImageElement>('.http-screenshot-full img')
          return !!image?.complete && image.naturalWidth === 2 && image.naturalHeight === 2
        }, 'full-size modal did not decode the protected raster image')
        const image = document.querySelector<HTMLImageElement>('.http-screenshot-full img')!
        assert(created.length === 2 && created[1].blob.type === fixture.type && image.src === created[1].url, 'modal changed MIME or bypassed URL.createObjectURL')
      } else {
        await waitFor(() => !!document.querySelector('.http-screenshot-full [aria-label="重新加载截图"]'), 'unsupported screenshot MIME did not show an error')
        const retry = document.querySelector<HTMLElement>('.http-screenshot-full [aria-label="重新加载截图"]')!
        retry.dispatchEvent(new MouseEvent('mouseover', { bubbles: true }))
        await waitFor(() => [...document.querySelectorAll('[role="tooltip"]')].some(node => node.textContent === '截图格式异常'), 'unsupported MIME lost its exact error diagnostic')
        assert(created.length === 1 && !document.querySelector('.http-screenshot-full img'), 'unsupported MIME reached object URL rendering')
      }
      assert(requests.length === 2, 'modal retried or bypassed the expected protected routes')
    }
    results.push({ name: fixture.name, passed: true })
  } catch (error) {
    results.push({ name: fixture.name, passed: false, error: error instanceof Error ? error.message : String(error) })
  } finally {
    flushSync(() => root.unmount())
    api.dispose()
    if (created.some(({ url }) => !revoked.includes(url))) results.push({ name: `${fixture.name} URL cleanup`, passed: false, error: 'unmount did not revoke every object URL' })
    window.fetch = originalFetch
    URL.createObjectURL = originalCreate
    URL.revokeObjectURL = originalRevoke
    holder.remove()
  }
}

for (const shot of [
  { state: 'complete', sha256: 'reported-only' },
  { state: 'partial', stop_reason: 'invalid-screenshot', error: 'invalid image' },
  { state: 'partial', stop_reason: 'screenshot-reference-missing' },
  { state: 'partial', stop_reason: 'screenshot-missing' },
]) {
  const holder = document.createElement('div'); document.body.append(holder)
  const root = createRoot(holder), api = new ApiClient('/api')
  try {
    const asset = { id: 'missing', kind: 'http', target: 'fixture.invalid', screenshot: shot } as Asset
    flushSync(() => root.render(<HTTPScreenshot api={api} asset={asset} />))
    assert(holder.textContent?.includes('未保存截图'), 'unaccepted metadata claimed saved image')
    assert(!holder.querySelector('.screenshot-trigger') && !holder.querySelector('img'), 'missing artifact offered image access')
    results.push({ name: `unavailable ${shot.stop_reason || 'digest-only'}`, passed: true })
  } catch (error) {
    results.push({ name: `unavailable ${shot.stop_reason || 'digest-only'}`, passed: false, error: String(error) })
  } finally { flushSync(() => root.unmount()); api.dispose(); holder.remove() }
}
document.body.dataset.screenshotResults = encodeURIComponent(JSON.stringify(results))
