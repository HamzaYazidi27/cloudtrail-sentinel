import { useEffect, useState } from 'react'
import { CheckCircle2, Save, Settings as SettingsIcon, ShieldCheck } from 'lucide-react'
import { api, ApiError } from '../services/api'
import type { SettingsOut } from '../types/api'
import { Card, ErrorState, Spinner } from '../components/ui'
import { PageHeader } from '../components/Layout'

type SettingsData = SettingsOut['settings']

const DEFAULTS: SettingsData = {
  risk_thresholds: { informational: 25, low: 50, medium: 70, high: 85 },
  correlation_window_minutes: 60,
  alert_retention_days: 365,
  multiple_keys_window_minutes: 60,
  multiple_keys_threshold: 2,
  console_failure_threshold: 3,
  console_failure_window_minutes: 30,
  business_hours: { start: 8, end: 19, timezone: 'UTC' },
  known_source_ips: [],
}

export default function Settings() {
  const [meta, setMeta] = useState<SettingsOut | null>(null)
  const [form, setForm] = useState<SettingsData>(DEFAULTS)
  const [knownIps, setKnownIps] = useState('')
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  useEffect(() => {
    api
      .settings()
      .then((data) => {
        setMeta(data)
        setForm({ ...DEFAULTS, ...data.settings })
        setKnownIps(((data.settings.known_source_ips as string[]) ?? []).join(', '))
      })
      .catch((err) => setError(err instanceof ApiError ? err.detail : 'Chargement impossible.'))
      .finally(() => setLoading(false))
  }, [])

  const update = <K extends keyof SettingsData>(key: K, value: SettingsData[K]) =>
    setForm((current) => ({ ...current, [key]: value }))

  const updateThreshold = (name: string, value: string) =>
    update('risk_thresholds', { ...(form.risk_thresholds as Record<string, number>), [name]: Number(value) })

  const save = async () => {
    setSaving(true)
    setError(null)
    setSaved(false)
    try {
      const payload = {
        ...form,
        known_source_ips: knownIps
          .split(',')
          .map((ip) => ip.trim())
          .filter(Boolean),
      }
      const result = await api.updateSettings(payload)
      setMeta(result)
      setForm({ ...DEFAULTS, ...result.settings })
      setSaved(true)
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : 'Enregistrement impossible.')
    } finally {
      setSaving(false)
    }
  }

  if (loading) return <Spinner label="Chargement des paramètres" />
  if (error && !meta) return <ErrorState message={error} />

  const thresholds = form.risk_thresholds as Record<string, number>
  const hours = form.business_hours as { start: number; end: number; timezone: string }

  return (
    <div className="space-y-5">
      <PageHeader
        title="Paramètres"
        description="Seuils de risque, fenêtres de corrélation et règles d'import. Les modifications sont validées côté serveur et persistées dans la base locale."
        actions={
          <button className="btn-primary" onClick={() => void save()} disabled={saving}>
            <Save size={14} className={saving ? 'animate-spin' : ''} /> {saving ? 'Enregistrement…' : 'Enregistrer'}
          </button>
        }
      />

      {saved && (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-4 py-2.5 text-[12px] text-emerald-200">
          <CheckCircle2 size={14} /> Paramètres enregistrés et appliqués à la prochaine analyse.
        </div>
      )}
      {error && <ErrorState message={error} />}

      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Seuils de risque" subtitle="Bornes supérieures (exclusives) de chaque niveau de sévérité">
          <div className="grid grid-cols-2 gap-3">
            {[
              ['informational', 'Informationnel'],
              ['low', 'Faible'],
              ['medium', 'Moyen'],
              ['high', 'Élevé'],
            ].map(([name, label]) => (
              <label key={name} className="block">
                <span className="label">{label}</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  className="input mt-1"
                  value={thresholds[name] ?? 0}
                  onChange={(event) => updateThreshold(name, event.target.value)}
                />
              </label>
            ))}
          </div>
          <p className="mt-3 text-[10.5px] leading-relaxed text-slate-500">
            Au-delà de la borne « Élevé », une alerte est classée critique. Les seuils doivent être strictement
            croissants et inférieurs à 100.
          </p>
        </Card>

        <Card title="Fenêtres temporelles" subtitle="Durées d'observation utilisées par la corrélation et les règles agrégées">
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="label">Fenêtre de corrélation (min)</span>
              <input
                type="number"
                min={1}
                max={1440}
                className="input mt-1"
                value={Number(form.correlation_window_minutes)}
                onChange={(event) => update('correlation_window_minutes', Number(event.target.value))}
              />
            </label>
            <label className="block">
              <span className="label">Rétention des alertes (jours)</span>
              <input
                type="number"
                min={1}
                max={3650}
                className="input mt-1"
                value={Number(form.alert_retention_days)}
                onChange={(event) => update('alert_retention_days', Number(event.target.value))}
              />
            </label>
            <label className="block">
              <span className="label">IAM-004 · fenêtre clés (min)</span>
              <input
                type="number"
                min={1}
                max={1440}
                className="input mt-1"
                value={Number(form.multiple_keys_window_minutes)}
                onChange={(event) => update('multiple_keys_window_minutes', Number(event.target.value))}
              />
            </label>
            <label className="block">
              <span className="label">IAM-004 · seuil</span>
              <input
                type="number"
                min={2}
                max={20}
                className="input mt-1"
                value={Number(form.multiple_keys_threshold)}
                onChange={(event) => update('multiple_keys_threshold', Number(event.target.value))}
              />
            </label>
            <label className="block">
              <span className="label">IAM-011 · échecs console</span>
              <input
                type="number"
                min={2}
                max={20}
                className="input mt-1"
                value={Number(form.console_failure_threshold)}
                onChange={(event) => update('console_failure_threshold', Number(event.target.value))}
              />
            </label>
            <label className="block">
              <span className="label">IAM-011 · fenêtre (min)</span>
              <input
                type="number"
                min={1}
                max={1440}
                className="input mt-1"
                value={Number(form.console_failure_window_minutes)}
                onChange={(event) => update('console_failure_window_minutes', Number(event.target.value))}
              />
            </label>
          </div>
        </Card>

        <Card title="Heures ouvrées et adresses IP de confiance" subtitle="Utilisées par les facteurs contextuels du scoring">
          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="label">Début (heure UTC)</span>
              <input
                type="number"
                min={0}
                max={23}
                className="input mt-1"
                value={hours.start}
                onChange={(event) => update('business_hours', { ...hours, start: Number(event.target.value) })}
              />
            </label>
            <label className="block">
              <span className="label">Fin (heure UTC)</span>
              <input
                type="number"
                min={1}
                max={24}
                className="input mt-1"
                value={hours.end}
                onChange={(event) => update('business_hours', { ...hours, end: Number(event.target.value) })}
              />
            </label>
          </div>
          <label className="mt-3 block">
            <span className="label">Adresses IP considérées comme fiables (IAM-013, séparées par des virgules)</span>
            <textarea
              className="input mt-1 font-mono"
              rows={3}
              placeholder="203.0.113.10, 198.51.100.0/24"
              value={knownIps}
              onChange={(event) => setKnownIps(event.target.value)}
            />
          </label>
          <p className="mt-2 text-[10.5px] leading-relaxed text-slate-500">
            Aucune géolocalisation n'est utilisée : seule l'appartenance à cette liste et à l'historique local est
            évaluée. Le format CIDR n'est pas interprété (comparaison exacte).
          </p>
        </Card>

        <Card title="Intégration et sécurité" subtitle="Valeurs en lecture seule, définies dans le fichier .env">
          <dl className="space-y-3 text-[12px]">
            {[
              ['Authentification locale', meta?.auth_enabled ? 'Activée' : 'Désactivée (démonstration)'],
              ['Intégration AWS', meta?.aws_enabled ? 'Activée (lecture seule)' : 'Désactivée'],
              ['Taille maximale d’import', `${meta?.max_upload_mb ?? 25} Mo`],
              ['Extensions autorisées', '.json, .jsonl, .txt'],
              ['Mode de collecte AWS', 'cloudtrail:LookupEvents (lecture seule)'],
            ].map(([label, value]) => (
              <div key={label} className="flex items-center justify-between gap-4 border-b border-sentinel-border/50 pb-2 last:border-0">
                <dt className="text-slate-400">{label}</dt>
                <dd className="text-right font-mono text-[11px] text-slate-200">{value}</dd>
              </div>
            ))}
          </dl>
          <div className="mt-3 flex items-start gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3 text-[11px] leading-relaxed text-emerald-200/70">
            <ShieldCheck size={14} className="mt-0.5 shrink-0" />
            Aucune clé AWS n'est stockée dans l'application. Les identifiants restent dans la chaîne standard de boto3
            (environnement, profil partagé, SSO, rôle d'instance).
          </div>
          <div className="mt-3 flex items-center gap-2 text-[10.5px] text-slate-600">
            <SettingsIcon size={12} /> Configuration persistée dans la table <span className="font-mono">system_settings</span>.
          </div>
        </Card>
      </div>
    </div>
  )
}
