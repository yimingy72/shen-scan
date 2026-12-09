import { useEffect, useRef, useState } from 'react'
import { Button, Modal, Tooltip } from 'antd'
import { PictureOutlined, ReloadOutlined } from '@ant-design/icons'
import { ApiClient, type Asset } from './api'
import { usePageActive } from './ui'
import { screenshotQuality } from './resultHelpers'
import { hasStoredScreenshot, webStopReason } from './webCollectionReasons'

// Keep visible thumbnails from saturating the HTTP/1.1 connection pool (max 6/origin)
// and cache thumbnail Blobs per ApiClient across tab switches and pagination.
let imageRequests = 0
const imageQueue: (() => void)[] = []
function imageSlot(signal: AbortSignal): Promise<() => void> {
  return new Promise((resolve, reject) => {
    const cancel = () => { const i = imageQueue.indexOf(start); if (i >= 0) imageQueue.splice(i, 1); reject(signal.reason) }
    const start = () => {
      signal.removeEventListener('abort', cancel)
      imageRequests++
      resolve(() => { imageRequests--; imageQueue.shift()?.() })
    }
    if (signal.aborted) { reject(signal.reason); return }
    if (imageRequests < 3) start()
    else { imageQueue.push(start); signal.addEventListener('abort', cancel, { once: true }) }
  })
}

const THUMB_CACHE_LIMIT = 150
const thumbCaches = new WeakMap<ApiClient, Map<string, Blob>>()
function getThumbCache(api: ApiClient) {
  let cache = thumbCaches.get(api)
  if (!cache) {
    cache = new Map<string, Blob>()
    thumbCaches.set(api, cache)
    api.signal.addEventListener('abort', () => cache?.clear(), { once: true })
  }
  return cache
}
function readThumbCache(api: ApiClient, key: string) {
  const cache = getThumbCache(api)
  const hit = cache.get(key)
  if (hit) {
    cache.delete(key)
    cache.set(key, hit)
  }
  return hit
}
function writeThumbCache(api: ApiClient, key: string, blob: Blob) {
  const cache = getThumbCache(api)
  cache.delete(key)
  cache.set(key, blob)
  while (cache.size > THUMB_CACHE_LIMIT) {
    const oldest = cache.keys().next().value
    if (oldest === undefined) break
    cache.delete(oldest)
  }
}

function ProtectedImage({ api, id, digest, thumbnail, alt }: { api: ApiClient; id: string; digest: string; thumbnail: boolean; alt: string }) {
  const holder = useRef<HTMLDivElement>(null)
  const [visible, setVisible] = useState(!thumbnail)
  const [image, setImage] = useState('')
  const [error, setError] = useState('')
  const [retry, setRetry] = useState(0)
  const active = usePageActive()
  useEffect(() => {
    if (visible || !holder.current) return
    const observer = new IntersectionObserver(entries => {
      if (entries.some(entry => entry.isIntersecting)) { setVisible(true); observer.disconnect() }
    }, { rootMargin: '120px' })
    observer.observe(holder.current)
    return () => observer.disconnect()
  }, [visible])
  useEffect(() => {
    if (!visible || !active) return
    const abort = new AbortController()
    const timer = window.setTimeout(() => { setError('截图加载超时'); abort.abort() }, 20000)
    let objectURL = ''
    setImage(''); setError('')
    const cacheKey = `${id}:${digest}`
    const cached = thumbnail && retry === 0 ? readThumbCache(api, cacheKey) : undefined
    const loadBlob = cached
      ? Promise.resolve(cached)
      : (async () => {
          const release = await imageSlot(abort.signal)
          try { return await api.blob(`/observations/${encodeURIComponent(id)}/screenshot${thumbnail ? '?thumbnail=true' : ''}`, abort.signal) }
          finally { release() }
        })()
    void loadBlob.then(blob => {
      if (abort.signal.aborted) return
      const mediaType = blob.type.split(';', 1)[0].trim().toLowerCase()
      if (mediaType !== 'image/png' && mediaType !== 'image/webp') throw new Error('截图格式异常')
      if (thumbnail && !cached) writeThumbCache(api, cacheKey, blob)
      objectURL = URL.createObjectURL(blob)
      setImage(objectURL)
    }).catch(reason => {
      if (!abort.signal.aborted) setError(reason instanceof Error ? reason.message : '截图加载失败')
    }).finally(() => window.clearTimeout(timer))
    return () => { abort.abort(); window.clearTimeout(timer); if (objectURL) URL.revokeObjectURL(objectURL) }
  }, [api, id, digest, thumbnail, visible, active, retry])
  return <div ref={holder} className={thumbnail ? 'http-screenshot-thumb' : 'http-screenshot-full'}>{image ? <img src={image} alt={alt} loading={thumbnail ? 'lazy' : 'eager'} decoding="async" onError={() => { setImage(''); setError('截图无法显示') }} /> : error ? <Tooltip title={error}><Button type="text" size="small" icon={<ReloadOutlined />} aria-label="重新加载截图" onClick={event => { event.stopPropagation(); setRetry(v => v + 1) }}>重试</Button></Tooltip> : <span className="muted"><PictureOutlined />{thumbnail ? '' : ' 正在加载截图…'}</span>}</div>
}

export function HTTPScreenshot({ api, asset, detail = false, card = false, terminal = false, onPreview }: { api: ApiClient; asset: Asset; detail?: boolean; card?: boolean; terminal?: boolean; onPreview?: () => void }) {
  const [open, setOpen] = useState(false)
  const active = usePageActive()
  useEffect(() => { if (!active) setOpen(false) }, [active])
  const shot = asset.screenshot
  const available = hasStoredScreenshot(shot)
  const quality = screenshotQuality(asset, terminal)
  const rawStopReason = (shot?.stop_reason === 'cross-origin-redirect' || shot?.stop_reason === 'tls-downgrade-blocked') && shot.url ? `${shot.stop_reason}: ${shot.url}` : shot?.stop_reason
  const reason = webStopReason(rawStopReason, shot?.error)
  const fallbackNote = reason || (asset.web_scan_options?.screenshot === false ? '本任务未开启截图' : '保留 HTTP 结果与识别证据')
  if (!available) {
    if (!card && !detail) {
      return <Tooltip title={fallbackNote}><div className="screenshot-status"><PictureOutlined /><span className={quality.tone}>{quality.label}</span></div></Tooltip>
    }
    return <Tooltip title={fallbackNote}><div className="screenshot-placeholder"><PictureOutlined /><span className={quality.tone}>{quality.label}</span>{fallbackNote !== quality.label && <span className="cell-secondary">{fallbackNote}</span>}</div></Tooltip>
  }
  const preview = () => onPreview ? onPreview() : setOpen(true)
  return <><div className={card ? 'screenshot-card-image' : detail ? 'screenshot-detail' : 'screenshot-cell'}>
    {detail ? <ProtectedImage api={api} id={asset.id} digest={shot!.sha256!} thumbnail={false} alt={`${asset.title || asset.target} 首页截图`} /> : <div className="screenshot-trigger" role="button" tabIndex={0} aria-label={`查看首页截图：${asset.title || asset.url || asset.target}`} onClick={preview} onKeyDown={event => { if (event.target === event.currentTarget && (event.key === 'Enter' || event.key === ' ')) { event.preventDefault(); preview() } }}>
      <ProtectedImage api={api} id={asset.id} digest={shot!.sha256!} thumbnail alt={`${asset.title || asset.url || asset.target} 首页截图`} />
    </div>}
    {detail && <><span className="cell-secondary">{shot!.width} × {shot!.height} · {Math.ceil((shot!.bytes || 0) / 1024)} KB</span><div className="screenshot-address mono">入口：{asset.url || asset.target}</div><div className="screenshot-address mono">截图页：{shot!.url || '未记录（历史结果或旧版采集器）'}</div></>}
    {!card && <Tooltip title={reason}><span className={`screenshot-status ${quality.tone}`}>{quality.label}</span></Tooltip>}
    {shot!.state === 'partial' && reason && <span className="cell-secondary amber">{reason}</span>}
  </div>{!onPreview && !detail && <Modal open={open && active} onCancel={() => setOpen(false)} title={asset.title || '首页截图'} footer={null} width={1120} destroyOnHidden>
    <div className="screenshot-address mono">入口：{asset.url || asset.target}</div>
    <div className="screenshot-address mono">截图页：{shot!.url || '未记录（历史结果或旧版采集器）'}</div>
    {shot!.state === 'partial' && <div className="compact-note amber">{reason || '截图未完整完成，保留已渲染内容。'}</div>}
    {open && <ProtectedImage api={api} id={asset.id} digest={shot!.sha256!} thumbnail={false} alt={`${asset.title || asset.target} 首页截图`} />}
  </Modal>}</>
}
