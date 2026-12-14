import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Activity, KeyRound, Network, ShieldAlert, Users } from 'lucide-react'
import { api, ApiError } from '../services/api'
import type { CorrelationGroup, Identity } from '../types/api'
import { Card, EmptyState, ErrorState, RiskMeter, SeverityBadge, Spinner, Stat } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { fmtDateTime, fmtNumber, relTime } from '../utils/format'

export default function IamOverview() {
  const [identities, setIdentities] = useState<Identity[]>([])
  const [groups, setGroups] = useState<CorrelationGroup[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    Promise.all([api.identities(), api.correlationGroups()])
      .then(([identityData, groupData]) => {
        if (!active) return
        setIdentities(identityData)
        setGroups(groupData)
      })
      .catch((err) => active && setError(err instanceof ApiError ? err.detail : 'Chargement impossible.'))
      .finally(() => active && setLoading(false))
    return () => {
      active = false
    }
  }, [])

  if (loading) return <Spinner label="Analyse des identités IAM" />
  if (error) return <ErrorState message={error} />

  const maxScore = identities.reduce((max, identity) => Math.max(max, identity.max_risk_score), 0)
  const totalSensitive = identities.reduce((sum, identity) => sum + identity.sensitive_event_count, 0)

  return (
    <div className="space-y-5">
      <PageHeader
        title="Vue d'ensemble IAM"
        description="Identités observées dans les événements importés, activités sensibles et relations de confiance. Seules les identités réellement présentes dans les journaux sont affichées."
      />

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Identités observées" value={fmtNumber(identities.length)} icon={<Users size={15} />} tone="accent" />
        <Stat label="Activités IAM sensibles" value={fmtNumber(totalSensitive)} icon={<KeyRound size={15} />} tone="medium" />
        <Stat label="Score maximal" value={maxScore} icon={<ShieldAlert size={15} />} tone={maxScore >= 85 ? 'critical' : 'default'} />
        <Stat label="Séquences corrélées" value={fmtNumber(groups.length)} icon={<Network size={15} />} />
      </div>

      <Card title="Identités IAM observées" subtitle="Classement par score de risque maximal">
        {identities.length === 0 ? (
          <EmptyState title="Aucune identité" description="Importez des événements puis lancez l'analyse." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-sentinel-border">
                  <th className="th">Identité</th>
                  <th className="th">Type</th>
                  <th className="th">Compte</th>
                  <th className="th">Événements</th>
                  <th className="th">Sensibles</th>
                  <th className="th">Risque</th>
                  <th className="th">Dernière activité</th>
                </tr>
              </thead>
              <tbody>
                {identities.map((identity) => (
                  <tr key={identity.id} className="border-b border-sentinel-border/50 last:border-0 hover:bg-white/[0.02]">
                    <td className="td">
                      <div className="font-mono text-[12px] text-slate-200">{identity.name}</div>
                      <div className="max-w-[280px] truncate text-[10px] text-slate-600" title={identity.arn}>
                        {identity.arn}
                      </div>
                    </td>
                    <td className="td text-[11.5px] text-slate-400">{identity.type ?? '—'}</td>
                    <td className="td font-mono text-[11px] text-slate-500">{identity.account_id ?? '—'}</td>
                    <td className="td font-mono text-[11.5px] text-slate-300">{identity.event_count}</td>
                    <td className="td font-mono text-[11.5px] text-amber-300">{identity.sensitive_event_count}</td>
                    <td className="td">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={identity.risk_level} size="xs" />
                        <RiskMeter score={identity.max_risk_score} />
                      </div>
                    </td>
                    <td className="td text-[11px] text-slate-500">{relTime(identity.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card
        title="Séquences d'activité corrélées"
        subtitle="Enchaînements d'événements identifiés par le moteur de corrélation"
        action={
          <Link to="/alerts" className="text-[11.5px] font-medium text-sentinel-accent hover:underline">
            Alertes associées →
          </Link>
        }
      >
        {groups.length === 0 ? (
          <EmptyState title="Aucune séquence" description="Les séquences apparaissent après analyse d'au moins deux actions liées." />
        ) : (
          <div className="space-y-3">
            {groups.map((group) => (
              <div key={group.id} className="rounded-lg border border-sentinel-border bg-sentinel-panel2 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-sentinel-accent/10 px-2 py-0.5 font-mono text-[10.5px] text-sentinel-accent">
                    {group.sequence_id}
                  </span>
                  <span className="text-[12.5px] font-medium text-slate-200">{group.sequence_name}</span>
                  <SeverityBadge severity={group.severity} size="xs" />
                  <span className="ml-auto font-mono text-[11px] text-slate-400">{group.risk_score}/100</span>
                </div>
                <p className="mt-2 text-[11.5px] text-slate-400">{group.description}</p>
                <div className="mt-2 flex flex-wrap items-center gap-3 text-[10.5px] text-slate-500">
                  <span>Identité : <span className="font-mono text-slate-300">{group.identity_name}</span></span>
                  <span>{group.event_count} événements</span>
                  <span>{fmtDateTime(group.started_at)} → {fmtDateTime(group.ended_at)}</span>
                  <span className="flex items-center gap-1"><Activity size={11} /> {group.event_ids.length} identifiants</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  )
}
