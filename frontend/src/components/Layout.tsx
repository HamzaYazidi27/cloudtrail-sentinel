import {user,logout} from '../Session'
import {BrainCircuit} from 'lucide-react'
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom'
import { useEffect, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  BookOpen,
  Database,
  FileText,
  KeyRound,
  LayoutDashboard,
  Menu,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Users,
  X,
} from 'lucide-react'
import { api, SEVERITY_LABEL } from '../services/api'
import { Logo } from './Logo'
import { HealthPill } from './HealthPill'

const NAVIGATION = [
  { to: '/', label: 'Vue d’ensemble', icon: LayoutDashboard, end: true },
  { to: '/events', label: 'Événements CloudTrail', icon: FileText },
  { to: '/alerts', label: 'Alertes de sécurité', icon: ShieldAlert },
  { to: '/iam', label: 'Vue IAM', icon: Users },
  { to: '/rules', label: 'Règles de détection', icon: BookOpen },
  { to: '/sources', label: 'Sources de données', icon: Database },
  { to: '/models', label:'Modèles et évaluations',icon:BrainCircuit },
  { to: '/settings', label: 'Paramètres', icon: Settings },
]

export function Layout() {
  const [open, setOpen] = useState(false)
  const location = useLocation()
  const title =
    NAVIGATION.find((item) =>
      item.end ? location.pathname === item.to : location.pathname.startsWith(item.to),
    )?.label ?? 'Alerte'

  useEffect(() => {
    setOpen(false)
  }, [location.pathname])

  return (
    <div className="flex min-h-screen">
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-[250px] flex-col border-r border-sentinel-border bg-[#080d18] transition-transform lg:sticky lg:top-0 h-screen lg:translate-x-0 ${
          open ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-[64px] items-center gap-3 border-b border-sentinel-border px-5">
          <Logo className="h-8 w-8" />
          <div className="leading-tight">
            <div className="text-[14px] font-semibold tracking-wide text-white">CloudTrail Sentinel</div>
            <div className="text-[10px] uppercase tracking-[0.18em] text-sentinel-accent/80">Sécurité IAM</div>
          </div>
          <button
            className="ml-auto text-slate-500 hover:text-white lg:hidden"
            onClick={() => setOpen(false)}
            aria-label="Fermer le menu"
          >
            <X size={18} />
          </button>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
          {NAVIGATION.filter(item=>item.to!=="/settings"||user.role==="admin").map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-lg px-3 py-2.5 text-[13px] font-medium transition ${
                  isActive
                    ? 'bg-sentinel-accent/10 text-sentinel-accent'
                    : 'text-slate-400 hover:bg-white/5 hover:text-slate-200'
                }`
              }
            >
              <item.icon size={16} className="shrink-0" />
              {item.label}
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-sentinel-border p-4">
          <div className="text-sm font-medium text-slate-200 truncate">{user.name}</div>
          <div className="text-xs text-slate-400 mt-1">{user.role} · {user.workspace==='lab'?'Laboratoire':'AWS'}</div>
          <button className="btn text-xs w-full mt-3 justify-center" onClick={logout}>Se déconnecter</button>
          <div className="mt-3 flex items-center justify-between text-[10px] text-slate-600">
            <span>Sentinel 2</span>
            <span className="flex items-center gap-1">
              <ShieldCheck size={12} /> Lecture seule
            </span>
          </div>
        </div>
      </aside>

      {open && (
        <button
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setOpen(false)}
          aria-label="Fermer"
        />
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-[64px] items-center gap-4 border-b border-sentinel-border bg-sentinel-bg/85 px-4 backdrop-blur lg:px-8">
          <button
            className="btn-ghost px-2 lg:hidden"
            onClick={() => setOpen(true)}
            aria-label="Ouvrir le menu"
          >
            <Menu size={18} />
          </button>
          <div className="min-w-0">
            <div className="truncate text-[15px] font-semibold text-white">{title}</div>
            <div className="hidden text-[11px] text-slate-500 sm:block">
              Surveillance comportementale IAM · AWS CloudTrail
            </div>
          </div>
          <div className="ml-auto flex items-center gap-3">
            <HealthPill key={location.pathname} />
            <div className="hidden items-center gap-2 rounded-full border border-sentinel-border bg-sentinel-panel px-3 py-1.5 text-[11px] text-slate-400 md:flex">
              <KeyRound size={12} className="text-sentinel-accent" />
              {Object.values(SEVERITY_LABEL).length} niveaux de sévérité
            </div>
          </div>
        </header>

        <main className="flex-1 px-4 py-6 lg:px-8">
          <div className="mx-auto w-full max-w-[1500px]">
            <Outlet />
          </div>
        </main>

        <footer className="border-t border-sentinel-border px-4 py-3 text-[11px] text-slate-600 lg:px-8">
          CloudTrail Sentinel · Analyse locale,
          aucune action de remédiation n'est exécutée sur AWS.
        </footer>
      </div>
    </div>
  )
}

export function Breadcrumb({ items }: { items: { label: string; to?: string }[] }) {
  return (
    <nav className="mb-4 flex items-center gap-2 text-[12px] text-slate-500">
      <Link to="/" className="hover:text-slate-300">
        Dashboard
      </Link>
      {items.map((item, index) => (
        <span key={index} className="flex items-center gap-2">
          <span className="text-slate-700">/</span>
          {item.to ? (
            <Link to={item.to} className="hover:text-slate-300">
              {item.label}
            </Link>
          ) : (
            <span className="text-slate-300">{item.label}</span>
          )}
        </span>
      ))}
    </nav>
  )
}

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string
  description?: string
  actions?: React.ReactNode
}) {
  return (
    <div className="mb-6 flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
      <div>
        <h1 className="text-[22px] font-semibold tracking-tight text-white">{title}</h1>
        {description && <p className="mt-1 max-w-3xl text-[13px] leading-relaxed text-slate-400">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

export { Activity }
