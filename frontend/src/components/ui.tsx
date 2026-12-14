import type { ReactNode } from 'react'
import { AlertTriangle, ChevronLeft, ChevronRight, Inbox, Loader2, Search, X } from 'lucide-react'
import { SEVERITY_LABEL, STATUS_LABEL } from '../services/api'
import type { Severity } from '../types/api'

export const SEVERITY_STYLE: Record<string, string> = {
  critical: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  high: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
  medium: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  low: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  informational: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
}

export const SEVERITY_DOT: Record<string, string> = {
  critical: 'bg-rose-400',
  high: 'bg-orange-400',
  medium: 'bg-amber-400',
  low: 'bg-sky-400',
  informational: 'bg-slate-400',
}

export function Card({
  title,
  subtitle,
  action,
  children,
  className = '',
}: {
  title?: ReactNode
  subtitle?: ReactNode
  action?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <section className={`panel p-4 ${className}`}>
      {(title || action) && (
        <header className="mb-3 flex items-start justify-between gap-3">
          <div>
            {title && <h2 className="text-[13.5px] font-semibold text-slate-100">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-[11.5px] text-slate-500">{subtitle}</p>}
          </div>
          {action}
        </header>
      )}
      {children}
    </section>
  )
}

export function Stat({
  label,
  value,
  icon,
  tone = 'default',
  hint,
}: {
  label: string
  value: ReactNode
  icon?: ReactNode
  tone?: 'default' | 'accent' | 'critical' | 'high' | 'medium'
  hint?: string
}) {
  const tones: Record<string, string> = {
    default: 'text-slate-100',
    accent: 'text-sentinel-accent',
    critical: 'text-rose-400',
    high: 'text-orange-400',
    medium: 'text-amber-400',
  }
  return (
    <div className="panel panel-hover p-4">
      <div className="flex items-start justify-between gap-2">
        <p className="label">{label}</p>
        {icon && <span className="text-slate-500">{icon}</span>}
      </div>
      <div className={`mt-2 text-[28px] font-semibold leading-none tracking-tight ${tones[tone]}`}>
        {value}
      </div>
      {hint && <p className="mt-2 text-[11px] text-slate-500">{hint}</p>}
    </div>
  )
}

export function SeverityBadge({ severity, size = 'sm' }: { severity: Severity | string; size?: 'sm' | 'xs' }) {
  const key = String(severity || 'informational').toLowerCase()
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-medium ${
        SEVERITY_STYLE[key] ?? SEVERITY_STYLE.informational
      } ${size === 'xs' ? 'px-1.5 py-0.5 text-[9.5px]' : 'px-2 py-0.5 text-[10.5px]'}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_DOT[key] ?? SEVERITY_DOT.informational}`} />
      {SEVERITY_LABEL[key] ?? key}
    </span>
  )
}

const STATUS_STYLE: Record<string, string> = {
  new: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  investigating: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  resolved: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  false_positive: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
}

export function StatusBadge({ status }: { status: string }) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10.5px] font-medium ${
        STATUS_STYLE[status] ?? STATUS_STYLE.new
      }`}
    >
      {STATUS_LABEL[status] ?? status}
    </span>
  )
}

export function RiskMeter({ score, showValue = true }: { score: number; showValue?: boolean }) {
  const tone =
    score >= 85
      ? 'from-rose-500 to-rose-400'
      : score >= 70
        ? 'from-orange-500 to-orange-400'
        : score >= 50
          ? 'from-amber-500 to-amber-400'
          : score >= 25
            ? 'from-sky-500 to-sky-400'
            : 'from-slate-500 to-slate-400'
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-20 overflow-hidden rounded-full bg-slate-800">
        <div className={`h-full rounded-full bg-gradient-to-r ${tone}`} style={{ width: `${Math.max(3, score)}%` }} />
      </div>
      {showValue && <span className="w-7 text-right font-mono text-[11px] text-slate-300">{score}</span>}
    </div>
  )
}

export function Spinner({ label = 'Chargement' }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-3 py-12 text-slate-500">
      <Loader2 size={18} className="animate-spin text-sentinel-accent" />
      <span className="text-[12.5px]">{label}…</span>
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="panel flex flex-col items-center gap-3 border-rose-500/20 p-8 text-center">
      <AlertTriangle size={22} className="text-rose-400" />
      <p className="max-w-md text-[13px] text-rose-200/80">{message}</p>
      {onRetry && (
        <button className="btn" onClick={onRetry}>
          Réessayer
        </button>
      )}
    </div>
  )
}

export function EmptyState({
  title = 'Aucune donnée',
  description,
  action,
}: {
  title?: string
  description?: string
  action?: ReactNode
}) {
  return (
    <div className="flex flex-col items-center gap-3 py-14 text-center">
      <div className="rounded-full border border-sentinel-border bg-sentinel-panel2 p-3 text-slate-500">
        <Inbox size={20} />
      </div>
      <p className="text-[13px] font-medium text-slate-300">{title}</p>
      {description && <p className="max-w-md text-[12px] text-slate-500">{description}</p>}
      {action}
    </div>
  )
}

export function Pagination({
  page,
  pages,
  total,
  onPage,
}: {
  page: number
  pages: number
  total: number
  onPage: (page: number) => void
}) {
  return (
    <div className="flex flex-col items-center justify-between gap-2 border-t border-sentinel-border px-4 py-3 sm:flex-row">
      <span className="text-[11.5px] text-slate-500">
        {total} résultat{total > 1 ? 's' : ''} · page {page} / {Math.max(1, pages)}
      </span>
      <div className="flex items-center gap-1">
        <button className="btn px-2 py-1.5" onClick={() => onPage(page - 1)} disabled={page <= 1}>
          <ChevronLeft size={14} />
        </button>
        <button className="btn px-2 py-1.5" onClick={() => onPage(page + 1)} disabled={page >= pages}>
          <ChevronRight size={14} />
        </button>
      </div>
    </div>
  )
}

export function SearchInput({
  value,
  onChange,
  placeholder,
}: {
  value: string
  onChange: (value: string) => void
  placeholder?: string
}) {
  return (
    <div className="relative w-full sm:w-64">
      <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
      <input
        className="input pl-9 pr-8"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder ?? 'Rechercher…'}
      />
      {value && (
        <button
          className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300"
          onClick={() => onChange('')}
          aria-label="Effacer"
        >
          <X size={13} />
        </button>
      )}
    </div>
  )
}

export function Select({
  value,
  onChange,
  children,
  className = '',
}: {
  value: string
  onChange: (value: string) => void
  children: ReactNode
  className?: string
}) {
  return (
    <select className={`input ${className}`} value={value} onChange={(event) => onChange(event.target.value)}>
      {children}
    </select>
  )
}

export function JsonBlock({ value, maxHeight = 320 }: { value: unknown; maxHeight?: number }) {
  const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2)
  if (!text || text === '{}' || text === 'null') {
    return <p className="text-[12px] text-slate-600">Non disponible dans l'événement.</p>
  }
  return (
    <pre
      className="overflow-auto rounded-lg border border-sentinel-border bg-[#060a12] p-3 font-mono text-[11px] leading-relaxed text-slate-300"
      style={{ maxHeight }}
    >
      {text}
    </pre>
  )
}

export function Modal({
  open,
  onClose,
  title,
  children,
  footer,
}: {
  open: boolean
  onClose: () => void
  title: string
  children: ReactNode
  footer?: ReactNode
}) {
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <button className="absolute inset-0 bg-black/70 backdrop-blur-sm" onClick={onClose} aria-label="Fermer" />
      <div className="panel relative z-10 w-full max-w-3xl max-h-[85vh] overflow-y-auto animate-rise">
        <header className="flex items-center justify-between border-b border-sentinel-border px-5 py-3">
          <h3 className="text-[14px] font-semibold text-white">{title}</h3>
          <button className="text-slate-500 hover:text-white" onClick={onClose} aria-label="Fermer">
            <X size={16} />
          </button>
        </header>
        <div className="p-5">{children}</div>
        {footer && <footer className="flex justify-end gap-2 border-t border-sentinel-border px-5 py-3">{footer}</footer>}
      </div>
    </div>
  )
}

export function Toggle({ checked, onChange, label }: { checked: boolean; onChange: (value: boolean) => void; label?: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={`relative h-5 w-9 shrink-0 rounded-full border transition ${
        checked ? 'border-sentinel-accent/50 bg-sentinel-accent/30' : 'border-sentinel-border bg-slate-800'
      }`}
    >
      <span
        className={`absolute top-0.5 h-3.5 w-3.5 rounded-full transition-all ${
          checked ? 'left-[18px] bg-sentinel-accent' : 'left-0.5 bg-slate-500'
        }`}
      />
    </button>
  )
}

export function ScoreFactorList({ factors }: { factors: { key: string; label: string; points: number }[] }) {
  if (!factors || factors.length === 0) {
    return <p className="text-[12px] text-slate-500">Aucun facteur contextuel appliqué.</p>
  }
  return (
    <div className="space-y-1.5">
      {factors.map((item) => (
        <div
          key={`${item.key}-${item.label}`}
          className="flex items-center justify-between gap-4 rounded-lg border border-sentinel-border bg-sentinel-panel2 px-3 py-2"
        >
          <span className="text-[12px] text-slate-300">{item.label}</span>
          <span
            className={`shrink-0 font-mono text-[12px] font-medium ${
              item.points > 0 ? 'text-rose-300' : item.points < 0 ? 'text-emerald-300' : 'text-slate-500'
            }`}
          >
            {item.points > 0 ? `+${item.points}` : item.points}
          </span>
        </div>
      ))}
    </div>
  )
}
