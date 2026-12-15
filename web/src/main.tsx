import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { ConfigProvider } from 'antd'
import zhCN from 'antd/locale/zh_CN'
import App from './App'
import './styles.css'
import './design.css'

const PRELOAD_RELOAD_KEY = 'shen-scan:vite-preload-reloaded-at'
const PRELOAD_RELOAD_WINDOW_MS = 30_000

// Force a single reload per 30s window if a rolling deploy replaced hashed chunks
// while an older SPA tab was still open.
window.addEventListener('vite:preloadError', (event) => {
  try {
    const now = Date.now()
    const raw = window.sessionStorage.getItem(PRELOAD_RELOAD_KEY)
    const last = raw ? Number(raw) : 0
    if (Number.isFinite(last) && last > 0 && now - last < PRELOAD_RELOAD_WINDOW_MS) {
      return
    }
    window.sessionStorage.setItem(PRELOAD_RELOAD_KEY, String(now))
  } catch {
    return
  }
  event.preventDefault()
  window.location.reload()
})

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ConfigProvider
      locale={zhCN}
      theme={{
        token: {
          colorPrimary: '#405de6',
          colorInfo: '#405de6',
          colorSuccess: '#167552',
          colorWarning: '#a16207',
          colorError: '#be3c4b',
          colorText: '#202d43',
          colorTextSecondary: '#64748b',
          colorBorder: '#e2e8f0',
          colorBgLayout: '#f5f7fb',
          borderRadius: 7,
          controlHeight: 32,
          fontSize: 13,
          fontFamily:
            '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif',
        },
        components: {
          Layout: { bodyBg: '#f4f6fa', siderBg: '#ffffff', headerBg: '#ffffff' },
          Table: { headerBg: '#f8fafc', cellPaddingBlockSM: 7, cellPaddingInlineSM: 12, rowHoverBg: '#f6f8ff' },
          Modal: { titleFontSize: 15, paddingContentHorizontalLG: 20 },
          Form: { itemMarginBottom: 14, verticalLabelPadding: '0 0 5px' },
          Tabs: { horizontalMargin: '0 0 12px 0', horizontalItemPaddingSM: '8px 0' },
        },
      }}
    >
      <App />
    </ConfigProvider>
  </StrictMode>,
)
