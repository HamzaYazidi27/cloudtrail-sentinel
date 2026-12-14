import {OverviewLine} from './Models'
import {user} from '../Session'
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Activity,
  AlertTriangle,
  Download,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Users,
  Zap,
} from 'lucide-react'
import { api, ApiError } from '../services/api'
import type { DashboardSummary, TrendPoint } from '../types/api'
import { Card, ErrorState, RiskMeter, SeverityBadge, Spinner, Stat } from '../components/ui'
import { CategoryBars, RuleBars, SeverityDonut, TrendChart } from '../components/charts'
import { PageHeader } from '../components/Layout'
import { fmtDateTime, fmtNumber, relTime, truncate } from '../utils/format'

export default function Dashboard() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null)
  const [trends, setTrends] = useState<TrendPoint[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [analysing, setAnalysing] = useState(false)
  const [message, setMessage] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [summaryData, trendData] = await Promise.all([api.dashboardSummary(), api.trends(30)])
      setSummary(summaryData)
      setTrends(trendData)
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : 'Impossible de charger le tableau de bord.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const analyse = async () => {
    setAnalysing(true)
    setMessage(null)
    try {
      const result = await api.analyze()
      setMessage(
        `${result.events_analysed} événements analysés · ${result.alerts_created} alertes créées · ${result.correlation_groups} séquences corrélées (${result.duration_ms} ms)`,
      )
      await load()
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Échec de l'analyse.")
    } finally {
      setAnalysing(false)
    }
  }

  if (loading && !summary) return <Spinner label="Chargement du tableau de bord" />
  if (error && !summary) return <ErrorState message={error} onRetry={load} />

  if (!summary) return null

  return (
    <div className="space-y-5">
      <PageHeader
        title="Activité de sécurité"
        description="Événements CloudTrail, identités et alertes de cet espace."
        actions={
          <>
            <button className="btn" onClick={() => void load()} disabled={loading}>
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} /> Actualiser
            </button>
            <Link to="/sources" className="btn">
              <Download size={14} /> Importer
            </Link>
            <button className="btn-primary" onClick={() => void analyse()} disabled={analysing||user.role==='reader'}>
              <Zap size={14} className={analysing ? 'animate-pulse' : ''} />
              {analysing ? 'Analyse…' : 'Lancer l’analyse'}
            </button>
          </>
        }
      />

      <OverviewLine/>
      {!summary.total_events && <Card title="Aucun événement dans cet espace" subtitle="Le premier import crée les prédictions et alimente les graphiques."><Link className="btn-primary" to="/sources">Choisir une source</Link></Card>}
      {error&&<p role="alert">{error}</p>}
      {message && (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-4 py-2.5 text-[12px] text-emerald-200">
          <ShieldCheck size={14} /> {message}
        </div>
      )}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Link className="rounded-xl hover:ring-1 hover:ring-cyan-400" to="/events"><Stat label="Événements uniques" value={fmtNumber(summary.total_events)} icon={<Activity size={15} />} tone="accent" hint={`${fmtNumber(summary.aws_events)} via AWS direct`} /></Link>
        <Link className="rounded-xl hover:ring-1 hover:ring-cyan-400" to="/alerts"><Stat label="Alertes totales" value={fmtNumber(summary.total_alerts)} icon={<AlertTriangle size={15} />} hint={`${summary.correlation_groups} séquences corrélées`} /></Link>
        <Link className="rounded-xl hover:ring-1 hover:ring-cyan-400" to="/alerts?severity=critical"><Stat label="Alertes critiques" value={fmtNumber(summary.critical_alerts)} icon={<ShieldAlert size={15} />} tone="critical" hint={`${fmtNumber(summary.high_alerts)} de niveau élevé`} /></Link>
        <Link className="rounded-xl hover:ring-1 hover:ring-cyan-400" to="/iam"><Stat label="Identités concernées" value={fmtNumber(summary.identities_count)} icon={<Users size={15} />} hint="utilisateurs, rôles et root" /></Link>
        <Link className="rounded-xl hover:ring-1 hover:ring-cyan-400" to="/events?sensitive=true"><Stat label="Activités IAM sensibles" value={fmtNumber(summary.sensitive_events)} icon={<KeyRound size={15} />} tone="medium" hint="écritures IAM / CloudTrail" /></Link>
        <Link className="rounded-xl hover:ring-1 hover:ring-cyan-400" to="/sources"><Stat
          label="Dernier import"
          value={<span className="text-[15px] font-medium text-slate-200">{relTime(summary.last_import_at)}</span>}
          icon={<RefreshCw size={15} />}
          hint={fmtDateTime(summary.last_import_at)}
        /></Link>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2" title="Activité par jour" subtitle="30 jours jusqu’au dernier événement inclus · UTC">
          <TrendChart data={trends} />
        </Card>
        <Card title="Répartition des risques" subtitle={`${fmtNumber(summary.total_alerts)} alertes par niveau de sévérité`}>
          <SeverityDonut breakdown={summary.severity_breakdown} />
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card
          className="xl:col-span-2"
          title="Dernières détections"
          subtitle="Alertes les plus récentes, toutes règles confondues"
          action={
            <Link to="/alerts" className="text-[11.5px] font-medium text-sentinel-accent hover:underline">
              Voir toutes les alertes →
            </Link>
          }
        >
          {summary.recent_alerts.length === 0 ? (
            <p className="py-8 text-center text-[12px] text-slate-500">
              Aucune alerte. Importez un jeu de données puis lancez l'analyse.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-sentinel-border">
                    <th className="th">Sévérité</th>
                    <th className="th">Détection</th>
                    <th className="th">Identité</th>
                    <th className="th">Score</th>
                    <th className="th">Horodatage</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.recent_alerts.map((alert) => (
                    <tr key={alert.id} className="border-b border-sentinel-border/50 last:border-0 hover:bg-white/[0.02]">
                      <td className="td"><SeverityBadge severity={alert.severity} /></td>
                      <td className="td">
                        <Link to={`/alerts/${alert.id}`} className="font-medium text-slate-200 hover:text-sentinel-accent">
                          {truncate(alert.title, 62)}
                        </Link>
                        <div className="text-[10.5px] text-slate-500">{alert.rule_id} · {alert.category}</div>
                      </td>
                      <td className="td font-mono text-[11.5px] text-slate-400">{alert.identity_name ?? '—'}</td>
                      <td className="td"><RiskMeter score={alert.risk_score} /></td>
                      <td className="td text-[11px] text-slate-500">{fmtDateTime(alert.detected_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title="Catégories de détection" subtitle="Répartition des alertes par famille de règle">
          <CategoryBars data={summary.category_breakdown} />
        </Card>
      </div>

      <Card title="Règles les plus sollicitées" subtitle="Nombre d'alertes par règle, coloré selon le score maximal">
        <RuleBars data={summary.rule_breakdown} />
      </Card>

    </div>
  )
}
