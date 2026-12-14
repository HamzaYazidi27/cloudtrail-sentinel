import {user} from '../Session'
import { useCallback, useEffect, useState } from 'react'
import { AlertTriangle, BookOpen, ChevronDown, ChevronRight, RefreshCw } from 'lucide-react'
import { api, ApiError } from '../services/api'
import type { DetectionRule } from '../types/api'
import { Card, ErrorState, Modal, RiskMeter, SeverityBadge, Spinner } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { categoryLabel, fmtNumber } from '../utils/format'

export default function Rules() {
  const [rules, setRules] = useState<DetectionRule[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [expanded, setExpanded] = useState<string | null>(null)
  const [pendingDisable, setPendingDisable] = useState<DetectionRule | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      setRules(await api.rules())
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : 'Impossible de charger les règles.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const toggle = async (rule: DetectionRule, enabled: boolean) => {
    try {
      const updated = await api.toggleRule(rule.rule_id, enabled)
      setRules((current) => current.map((item) => (item.rule_id === updated.rule_id ? updated : item)))
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : 'Mise à jour impossible.')
    }
  }

  const onToggle = (rule: DetectionRule, enabled: boolean) => {
    if (!enabled) {
      setPendingDisable(rule)
      return
    }
    void toggle(rule, true)
  }

  if (loading) return <Spinner label="Chargement des règles" />
  if (error) return <ErrorState message={error} onRetry={load} />

  const enabled = rules.filter((rule) => rule.enabled).length

  return (
    <div className="space-y-5">
      <PageHeader
        title="Règles de détection"
        description="Règles déclaratives chargées depuis les fichiers YAML. L'activation et la désactivation sont persistées localement et prises en compte à la prochaine analyse."
        actions={
          <button className="btn" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} /> Recharger
          </button>
        }
      />

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <div className="panel p-4">
          <p className="label">Règles actives</p>
          <p className="mt-2 text-[24px] font-semibold text-sentinel-accent">{enabled} / {rules.length}</p>
        </div>
        <div className="panel p-4">
          <p className="label">Catégories</p>
          <p className="mt-2 text-[24px] font-semibold text-white">{new Set(rules.map((rule) => rule.category)).size}</p>
        </div>
        <div className="panel p-4">
          <p className="label">Score moyen</p>
          <p className="mt-2 text-[24px] font-semibold text-white">
            {Math.round(rules.reduce((sum, rule) => sum + rule.base_score, 0) / Math.max(1, rules.length))}
          </p>
        </div>
        <div className="panel p-4">
          <p className="label">Sévérités critiques</p>
          <p className="mt-2 text-[24px] font-semibold text-rose-400">
            {rules.filter((rule) => rule.severity === 'critical').length}
          </p>
        </div>
      </div>

      <Card className="p-0">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-sentinel-border">
                <th className="th w-8" />
                <th className="th">Rule ID</th>
                <th className="th">Nom</th>
                <th className="th">Catégorie</th>
                <th className="th">Sévérité</th>
                <th className="th">Score de base</th>
                <th className="th">Actif</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((rule) => {
                const isOpen = expanded === rule.rule_id
                return (
                  <>
                    <tr
                      key={rule.rule_id}
                      onClick={() => setExpanded(isOpen ? null : rule.rule_id)}
                      className="cursor-pointer border-b border-sentinel-border/50 last:border-0 hover:bg-white/[0.02]"
                    >
                      <td className="td text-slate-500">
                        {isOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                      </td>
                      <td className="td font-mono text-[11.5px] text-sentinel-accent">{rule.rule_id}</td>
                      <td className="td font-medium text-slate-200">{rule.name}</td>
                      <td className="td text-[11.5px] text-slate-400">{categoryLabel(rule.category)}</td>
                      <td className="td"><SeverityBadge severity={rule.severity} /></td>
                      <td className="td"><RiskMeter score={rule.base_score} /></td>
                      <td className="td">
                        <button
                          type="button"
                          role="switch"
                          disabled={user.role!=="admin"} aria-label={rule.rule_id} aria-checked={rule.enabled}
                          onClick={(event) => {
                            event.stopPropagation()
                            onToggle(rule, !rule.enabled)
                          }}
                          className={`relative h-5 w-9 rounded-full border transition ${
                            rule.enabled ? 'border-sentinel-accent/50 bg-sentinel-accent/30' : 'border-sentinel-border bg-slate-800'
                          }`}
                        >
                          <span
                            className={`absolute top-0.5 h-3.5 w-3.5 rounded-full transition-all ${
                              rule.enabled ? 'left-[18px] bg-sentinel-accent' : 'left-0.5 bg-slate-500'
                            }`}
                          />
                        </button>
                      </td>
                    </tr>
                    {isOpen && (
                      <tr key={`${rule.rule_id}-detail`} className="border-b border-sentinel-border/50 bg-sentinel-panel2/40">
                        <td colSpan={7} className="px-5 py-4">
                          <div className="grid gap-4 lg:grid-cols-2">
                            <div>
                              <p className="label">Description</p>
                              <p className="mt-1 text-[12.5px] leading-relaxed text-slate-300">{rule.description}</p>
                              <p className="label mt-3">Explication</p>
                              <p className="mt-1 text-[12.5px] leading-relaxed text-slate-400">{rule.explanation}</p>
                            </div>
                            <div>
                              <p className="label">Remédiation</p>
                              <p className="mt-1 text-[12.5px] leading-relaxed text-slate-400">{rule.remediation}</p>
                              <p className="label mt-3">MITRE ATT&CK</p>
                              <p className="mt-1 font-mono text-[10.5px] leading-relaxed text-sky-300/80">
                                {rule.mitre_attack ?? '—'}
                              </p>
                              <p className="label mt-3">Paramètres</p>
                              <pre className="mt-1 max-h-32 overflow-auto rounded border border-sentinel-border bg-[#060a12] p-2 font-mono text-[9.5px] text-slate-400">
                                {JSON.stringify(rule.parameters, null, 2)}
                              </pre>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </>
                )
              })}
            </tbody>
          </table>
        </div>
        <div className="border-t border-sentinel-border px-4 py-2 text-[11px] text-slate-600">
          {fmtNumber(rules.length)} règles chargées depuis <span className="font-mono">backend/rules/detection_rules.yaml</span>.
          Cliquez sur une ligne pour afficher le détail.
        </div>
      </Card>

      <Modal
        open={pendingDisable !== null}
        onClose={() => setPendingDisable(null)}
        title={`Désactiver ${pendingDisable?.rule_id} ?`}
        footer={
          <>
            <button className="btn" onClick={() => setPendingDisable(null)}>Annuler</button>
            <button
              className="btn border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20"
              onClick={() => {
                if (pendingDisable) void toggle(pendingDisable, false)
                setPendingDisable(null)
              }}
            >
              Désactiver la règle
            </button>
          </>
        }
      >
        <div className="flex items-start gap-3">
          <AlertTriangle size={18} className="mt-0.5 shrink-0 text-amber-400" />
          <p className="text-[12.5px] leading-relaxed text-slate-300">
            La règle <span className="font-medium text-white">{pendingDisable?.name}</span> ne sera plus exécutée lors
            de la prochaine analyse. Les alertes déjà produites sont conservées jusqu'à une nouvelle analyse complète.
            Cette désactivation est réversible à tout moment.
          </p>
        </div>
      </Modal>
    </div>
  )
}
