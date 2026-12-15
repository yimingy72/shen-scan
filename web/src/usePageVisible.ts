import { useEffect, useRef, useState } from 'react'

export function isPageVisible(): boolean {
  if (typeof document === 'undefined') return true
  return document.visibilityState !== 'hidden'
}

/**
 * Subscribes to Page Visibility API changes so polling timers can pause
 * automatically when the browser tab is hidden and resume immediately when visible.
 */
export function usePageVisible(): boolean {
  const [visible, setVisible] = useState<boolean>(() => isPageVisible())

  useEffect(() => {
    if (typeof document === 'undefined') return
    const onVisibilityChange = () => {
      setVisible(document.visibilityState !== 'hidden')
    }
    onVisibilityChange()
    document.addEventListener('visibilitychange', onVisibilityChange)
    return () => document.removeEventListener('visibilitychange', onVisibilityChange)
  }, [])

  return visible
}

/**
 * Invokes `onVisible` once each time the page transitions from hidden back to
 * visible while `active` is true.
 */
export function useVisibilityTrigger(active: boolean, onVisible: () => void): void {
  const visible = usePageVisible()
  const wasVisibleRef = useRef(visible)
  const onVisibleRef = useRef(onVisible)
  onVisibleRef.current = onVisible

  useEffect(() => {
    const prev = wasVisibleRef.current
    wasVisibleRef.current = visible
    if (active && visible && !prev) {
      onVisibleRef.current()
    }
  }, [active, visible])
}
