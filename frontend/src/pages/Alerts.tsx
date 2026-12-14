import {user} from '../Session'
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Download, FileJson, RefreshCw } from 'lucide-react'
import { api, ApiError, exportUrl, STATUS_LABEL } from '../services/api'
import type { AlertItem, AlertStatus, Paged } from '../types/api'
import { Card, EmptyState, ErrorState, Pagination, RiskMeter, SearchInput, Select, SeverityBadge, Spinner, StatusBadge } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { fmtDateTime, fmtNumber, truncate } from '../utils/format'

export default function Alerts() {
  const [data, setData] = useState<Paged<AlertItem> | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState(new URLSearchParams(location.search).get('severity')||'')
  const [ruleId, setRuleId] = useState('')
  const [status, setStatus] = useState('')
  const [updating, setUpdating] = useState<number | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const result = await api.alerts({
        page,
        page_size: 25,
        search: search || undefined,
        severity: severity || undefined,
        rule_id: ruleId || undefined,
        status: status || undefined,
        sort: 'detected_at',
        order: 'desc',
      })
      setData(result)
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : 'Impossible de charger les alertes.')
    } finally {
      setLoading(false)
    }
  }, [page, search, severity, ruleId, status])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    setPage(1)
  }, [search, severity, ruleId, status])

  const changeStatus = async (alert: AlertItem, next: AlertStatus) => {
    setUpdating(alert.id)
    try {
      await api.updateAlertStatus(alert.id, next)
      await load()
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : 'Mise à jour impossible.')
    } finally {
      setUpdating(null)
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Alertes de sécurité"
        description="Alertes produites par les règles de détection. Le statut est modifiable manuellement ; aucune remédiation automatique n'est déclenchée."
        actions={
          <>
            <a className={user.role==="reader"?"hidden":"btn"} href={exportUrl('alerts', 'json', {search, severity, rule_id:ruleId, status})} download>
              <FileJson size={14} /> Export JSON
            </a>
            <a className={user.role==="reader"?"hidden":"btn"} href={exportUrl('alerts', 'csv', {search, severity, rule_id:ruleId, status})} download>
              <Download size={14} /> Export CSV
            </a>
            <button className="btn" onClick={() => void load()} disabled={loading}>
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} /> Actualiser
            </button>
          </>
        }
      />

      <Card>
        <div className="flex flex-col gap-2 lg:flex-row lg:items-center">
          <SearchInput value={search} onChange={setSearch} placeholder="Règle, identité, IP, référence…" />
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:flex">
            <Select value={severity} onChange={setSeverity} className="lg:w-40">
              <option value="">Toutes sévérités</option>
              <option value="critical">Critique</option>
              <option value="high">Élevée</option>
              <option value="medium">Moyenne</option>
              <option value="low">Faible</option>
              <option value="informational">Informationnelle</option>
            </Select>
            <Select value={ruleId} onChange={setRuleId} className="lg:w-44">
              <option value="">Toutes les règles</option>
              {Array.from({ length: 15 }, (_, index) => {
                const id = `IAM-${String(index + 1).padStart(3, '0')}`
                return (
                  <option key={id} value={id}>
                    {id}
                  </option>
                )
              })}
            </Select>
            <Select value={status} onChange={setStatus} className="lg:w-44">
              <option value="">Tous statuts</option>
              <option value="new">Nouvelle</option>
              <option value="investigating">En investigation</option>
              <option value="resolved">Résolue</option>
              <option value="false_positive">Faux positif</option>
            </Select>
          </div>
        </div>
      </Card>

      {error && <ErrorState message={error} onRetry={load} />}

      <Card className="p-0">
        {loading && !data ? (
          <Spinner />
        ) : !data || data.items.length === 0 ? (
          <EmptyState
            title="Aucune alerte"
            description="Lancez l'analyse après avoir importé des événements CloudTrail."
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead>
                  <tr className="border-b border-sentinel-border">
                    <th className="th">Sévérité</th>
                    <th className="th">Détection</th>
                    <th className="th">Identité</th>
                    <th className="th">Source IP</th>
                    <th className="th">Score</th>
                    <th className="th">Statut</th>
                    <th className="th">Détectée</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((alert) => (
                    <tr key={alert.id} className="border-b border-sentinel-border/50 last:border-0 hover:bg-white/[0.02]">
                      <td className="td"><SeverityBadge severity={alert.severity} /></td>
                      <td className="td min-w-[260px]">
                        <Link to={`/alerts/${alert.id}`} className="font-medium text-slate-200 hover:text-sentinel-accent">
                          {truncate(alert.title, 70)}
                        </Link>
                        <div className="mt-0.5 flex items-center gap-2 text-[10.5px] text-slate-500">
                          <span className="font-mono">{alert.rule_id}</span>
                          <span>·</span>
                          <span>{alert.alert_ref}</span>
                          {alert.correlation_group_id && (
                            <>
                              <span>·</span>
                              <span className="text-sentinel-accent/80">séquence</span>
                            </>
                          )}
                        </div>
                      </td>
                      <td className="td font-mono text-[11.5px] text-slate-400">{alert.identity_name ?? '—'}</td>
                      <td className="td font-mono text-[11px] text-slate-500">{alert.source_ip ?? '—'}</td>
                      <td className="td"><RiskMeter score={alert.risk_score} /></td>
                      <td className="td">
                        <div className="flex items-center gap-2">
                          <StatusBadge status={alert.status} />
                          <select
                            value={alert.status}
                            disabled={updating === alert.id||user.role==="reader"} aria-label="Modifier le statut"
                            onChange={(event) => void changeStatus(alert, event.target.value as AlertStatus)}
                            className="rounded border border-sentinel-border bg-sentinel-panel2 px-1.5 py-0.5 text-[10px] text-slate-300 outline-none focus:border-sentinel-accent/50"
                            onClick={(event) => event.stopPropagation()}
                          >
                            {Object.entries(STATUS_LABEL).map(([value, label]) => (
                              <option key={value} value={value}>
                                {label}
                              </option>
                            ))}
                          </select>
                        </div>
                      </td>
                      <td className="td whitespace-nowrap text-[11px] text-slate-500">{fmtDateTime(alert.detected_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination page={data.page} pages={data.pages} total={data.total} onPage={setPage} />
            <div className="border-t border-sentinel-border px-4 py-2 text-[11px] text-slate-600">
              {fmtNumber(data.total)} alertes au total · cliquez sur une détection pour ouvrir l'analyse complète.
            </div>
          </>
        )}
      </Card>
    </div>
  )
}
