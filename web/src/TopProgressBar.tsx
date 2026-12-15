import { useEffect, useState, type ReactNode } from 'react'

type ProgressPhase = 'idle' | 'active' | 'completing'

let activeCount = 0
const listeners = new Set<() => void>()

function notify() {
  for (const listener of listeners) {
    listener()
  }
}

export function beginRouteLoad(): () => void {
  activeCount += 1
  notify()
  let ended = false
  return () => {
    if (ended) return
    ended = true
    activeCount = Math.max(0, activeCount - 1)
    notify()
  }
}

export function TopProgressBar() {
  const [phase, setPhase] = useState<ProgressPhase>('idle')

  useEffect(() => {
    let showTimer: ReturnType<typeof setTimeout> | undefined
    let hideTimer: ReturnType<typeof setTimeout> | undefined
    let currentPhase: ProgressPhase = 'idle'

    const sync = () => {
      if (activeCount > 0) {
        if (hideTimer) {
          clearTimeout(hideTimer)
          hideTimer = undefined
        }
        if (currentPhase === 'active') return
        if (currentPhase === 'completing') {
          currentPhase = 'active'
          setPhase('active')
          return
        }
        if (!showTimer) {
          showTimer = setTimeout(() => {
            showTimer = undefined
            if (activeCount > 0) {
              currentPhase = 'active'
              setPhase('active')
            }
          }, 80)
        }
      } else {
        if (showTimer) {
          clearTimeout(showTimer)
          showTimer = undefined
        }
        if (currentPhase === 'active') {
          currentPhase = 'completing'
          setPhase('completing')
          hideTimer = setTimeout(() => {
            hideTimer = undefined
            currentPhase = 'idle'
            setPhase('idle')
          }, 260)
        }
      }
    }

    listeners.add(sync)
    sync()
    return () => {
      listeners.delete(sync)
      if (showTimer) clearTimeout(showTimer)
      if (hideTimer) clearTimeout(hideTimer)
    }
  }, [])

  if (phase === 'idle') return null

  return (
    <div className={`top-progress-bar ${phase}`} aria-hidden="true">
      <div className="top-progress-fill" />
    </div>
  )
}

export function ProgressFallback({ children }: { children: ReactNode }) {
  useEffect(() => beginRouteLoad(), [])
  return <>{children}</>
}
