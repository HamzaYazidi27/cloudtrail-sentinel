import { useEffect, useState } from 'react'
import { api, ApiError } from '../services/api'
import type { Health } from '../types/api'
import { Activity } from 'lucide-react'

/** Small live indicator showing backend reachability and data origin. */
export function HealthPill() {
  const [health, setHealth] = useState<Health | null>(null)
  const [error, setError] = useState(false)

  useEffect(() => {
    let active = true
    const load = () => {
      api
        .health()
        .then((data) => {
          if (active) {
            setHealth(data)
            setError(false)
          }
        })
        .catch(() => active && setError(true))
    }
    load()
    const timer = window.setInterval(load, 30000)
    window.addEventListener('refetch',load)
    return () => {
      window.removeEventListener('refetch',load)
      active = false
      window.clearInterval(timer)
    }
  }, [])

  if (error) {
    return (
      <span className="flex items-center gap-2 rounded-full border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-[11px] font-medium text-rose-300">
        <span className="h-1.5 w-1.5 rounded-full bg-rose-400" /> Backend hors ligne
      </span>
    )
  }
  if (!health) {
    return (
      <span className="flex items-center gap-2 rounded-full border border-sentinel-border px-3 py-1.5 text-[11px] text-slate-500">
        <Activity size={12} className="animate-pulse" /> Connexion…
      </span>
    )
  }
  return (
    <span className="flex items-center gap-2 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-3 py-1.5 text-[11px] font-medium text-emerald-300">
      <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.9)]" />
      API {health.version} · {health.events} événements
    </span>
  )
}

export { ApiError }
