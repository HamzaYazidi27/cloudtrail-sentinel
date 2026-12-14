import {ScoreDetail} from './Models'
import {user} from '../Session'
import {request} from '../services/api'
import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  ArrowLeft,
  CalendarClock,
  CheckCircle2,
  ExternalLink,
  Fingerprint,
  Globe,
  KeyRound,
  Network,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  User,
} from 'lucide-react'
import { api, ApiError, STATUS_LABEL } from '../services/api'
import type { AlertDetail as AlertDetailType, AlertStatus } from '../types/api'
import { Card, ErrorState, JsonBlock, RiskMeter, ScoreFactorList, SeverityBadge, Spinner, StatusBadge } from '../components/ui'
import { Breadcrumb, PageHeader } from '../components/Layout'
import { categoryLabel, fmtDateTime, fmtNumber } from '../utils/format'

export default function AlertDetail() {
  const { alertId } = useParams<{ alertId: string }>()
  const [note,setNote]=useState('')
  const [history,setHistory]=useState<{status:string,note:string,at:string,actor:string}[]>([])

  const navigate = useNavigate()
  const [alert, setAlert] = useState<AlertDetailType | null>(null)
  useEffect(()=>{if(alert)request<typeof history>('/verdicts/'+alert.alert_ref).then(setHistory).catch(()=>setHistory([]))},[alert])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    setLoading(true)
    api
      .alert(alertId ?? '')
      .then((data) => active && setAlert(data))
      .catch((err) => active && setError(err instanceof ApiError ? err.detail : 'Alerte introuvable.'))
      .finally(() => active && setLoading(false))
    return () => {
      active = false
    }
  }, [alertId])

  const updateStatus = async (status: AlertStatus) => {
    if (!alert) return
    try {
      const updated = await api.updateAlertStatus(alert.id, status,note)
      setAlert(updated)
      setNote('')
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : 'Mise à jour impossible.')
    }
  }

  if (loading) return <Spinner label="Chargement de l'alerte" />
  if (error) return <ErrorState message={error} onRetry={() => navigate('/alerts')} />
  if (!alert) return null

  return (
    <div className="space-y-5">
      <Breadcrumb items={[{ label: 'Alertes', to: '/alerts' }, { label: alert.alert_ref }]} />

      <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={alert.severity} />
            <StatusBadge status={alert.status} />
            <span className="rounded border border-sentinel-border bg-sentinel-panel px-2 py-0.5 font-mono text-[10.5px] text-slate-400">
              {alert.alert_ref}
            </span>
            {alert.is_synthetic && (
              <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide text-amber-300">
                Données synthétiques
              </span>
            )}
          </div>
          <h1 className="mt-3 text-[22px] font-semibold leading-tight tracking-tight text-white">
            {alert.title}
          </h1>
          <p className="mt-1 text-[12.5px] text-slate-400">
            {alert.rule_name} · <span className="font-mono">{alert.rule_id}</span> · {categoryLabel(alert.category)}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {user.role!=="reader"&&<> <button className="btn" onClick={()=>void updateStatus("new")}>Rouvrir</button>
          <button className="btn" onClick={() => void updateStatus('investigating')}>
            <ShieldAlert size={14} /> En investigation
          </button>
          <button className="btn" onClick={() => void updateStatus('resolved')}>
            <CheckCircle2 size={14} /> Résolue
          </button>
          <button className="btn" onClick={() => void updateStatus('false_positive')}>
            Faux positif
          </button>
          </>}<Link to="/alerts" className="btn-primary">
            <ArrowLeft size={14} /> Retour
          </Link>
        </div>
      </div>

      <Card title="Journal d’investigation">
        {user.role!=="reader"&&<input className="input mb-3" aria-label="Note" maxLength={400} placeholder="Justification à enregistrer avec le prochain changement de statut" value={note} onChange={e=>setNote(e.target.value)}/>}
        {history.map((v,i)=><p key={i} className="text-sm mb-2 break-words">{fmtDateTime(v.at)} · {v.actor} · {v.status} · {v.note}</p>)}
        {!history.length&&<p className="text-xs text-slate-400">Aucune décision humaine enregistrée.</p>}
      </Card>
      {alert.event_id&&<ScoreDetail event={alert.event_id}/>}
      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <Card title="Justification technique" subtitle="Explication de la règle et du score attribué">
            <p className="whitespace-pre-wrap text-[13px] leading-relaxed text-slate-300">{alert.justification}</p>
            <div className="mt-4 rounded-lg border border-sentinel-border bg-sentinel-panel2 p-3">
              <div className="label">Description de la détection</div>
              <p className="mt-1 text-[12.5px] leading-relaxed text-slate-400">{alert.description}</p>
            </div>
          </Card>

          <Card title="Décomposition du score" subtitle="Chaque majoration ou minoration est explicitement documentée">
            <ScoreFactorList factors={alert.score_breakdown} />
          </Card>

          <Card title="Chronologie des événements corrélés" subtitle={`${alert.evidence.length} événement(s) contribuant à la détection`}>
            {alert.evidence.length === 0 ? (
              <p className="text-[12px] text-slate-500">Aucun événement corrélé.</p>
            ) : (
              <ol className="relative space-y-3 border-l border-sentinel-border pl-5">
                {alert.evidence.map((item, index) => (
                  <li key={`${item.event_id}-${index}`} className="relative">
                    <span className="absolute -left-[26px] top-1 h-2.5 w-2.5 rounded-full border-2 border-sentinel-bg bg-sentinel-accent" />
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-sky-500/10 px-1.5 py-0.5 font-mono text-[11px] text-sky-300">
                        {item.event_name}
                      </span>
                      <span className="text-[10.5px] text-slate-500">{fmtDateTime(item.event_time)}</span>
                      {item.role && (
                        <span className="rounded border border-sentinel-border px-1.5 py-0.5 text-[9.5px] uppercase tracking-wide text-slate-400">
                          {item.role}
                        </span>
                      )}
                    </div>
                    <p className="mt-1 text-[11.5px] text-slate-400">{item.summary}</p>
                    <p className="font-mono text-[9.5px] text-slate-600">{item.event_id}</p>
                  </li>
                ))}
              </ol>
            )}
          </Card>

          <Card title="Recommandations de remédiation" subtitle="Actions manuelles proposées — aucune n'est exécutée automatiquement">
            <p className="whitespace-pre-wrap text-[13px] leading-relaxed text-slate-300">{alert.remediation}</p>
            <div className="mt-3 flex items-start gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3 text-[11px] leading-relaxed text-emerald-200/70">
              <ShieldCheck size={14} className="mt-0.5 shrink-0" />
              CloudTrail Sentinel est un outil d'analyse : il ne modifie jamais les politiques, utilisateurs, clés ou
              rôles du compte AWS.
            </div>
          </Card>
        </div>

        <div className="space-y-4">
          <Card title="Score de risque">
            <div className="flex items-end gap-2">
              <span className="text-[44px] font-semibold leading-none text-white">{alert.risk_score}</span>
              <span className="pb-1 text-[13px] text-slate-500">/ 100</span>
            </div>
            <div className="mt-3"><RiskMeter score={alert.risk_score} showValue={false} /></div>
            <div className="mt-3"><SeverityBadge severity={alert.severity} /></div>
            <p className="mt-3 text-[10.5px] leading-relaxed text-slate-500">
              Indicateur de priorité d'investigation, et non une probabilité mathématique de compromission.
            </p>
          </Card>

          <Card title="Identité affectée">
            <dl className="space-y-2.5 text-[12px]">
              {[
                ['Identité', alert.identity_name ?? '—'],
                ['Type', alert.identity_type ?? '—'],
                ['ARN', alert.identity_arn ?? '—'],
                ['Compte', alert.identity_arn?.split('::')[1]?.split(':')[0] ?? '—'],
              ].map(([label, value]) => (
                <div key={label}>
                  <dt className="label">{label}</dt>
                  <dd className="mt-0.5 break-all font-mono text-[11px] text-slate-300">{value}</dd>
                </div>
              ))}
            </dl>
          </Card>

          <Card title="Contexte de l'événement">
            <dl className="space-y-2.5 text-[12px]">
              {[
                ['Règle', alert.rule_id],
                ['Catégorie', categoryLabel(alert.category)],
                ['Adresse IP', alert.source_ip ?? '—'],
                ['Région AWS', alert.aws_region ?? '—'],
                ['Détectée le', fmtDateTime(alert.detected_at)],
                ['Statut', STATUS_LABEL[alert.status]],
              ].map(([label, value]) => (
                <div key={label} className="flex items-start justify-between gap-3">
                  <dt className="label shrink-0">{label}</dt>
                  <dd className="text-right font-mono text-[11px] text-slate-300">{value}</dd>
                </div>
              ))}
            </dl>
          </Card>

          <Card title="Métadonnées techniques">
            <JsonBlock value={alert.metadata} maxHeight={220} />
          </Card>

          {alert.event_id && (
            <Card title="Événement source">
              <div className="flex items-center gap-2 text-[11.5px] text-slate-400">
                <Terminal size={13} className="text-sentinel-accent" />
                <span className="break-all font-mono">{alert.event_id}</span>
              </div>
              <button
                className="btn mt-3 w-full justify-center"
                onClick={() => void navigate(`/events?event_id=${alert.event_id}`)}
              >
                <ExternalLink size={13} /> Rechercher dans les événements
              </button>
            </Card>
          )}
        </div>
      </div>
    </div>
  )
}
