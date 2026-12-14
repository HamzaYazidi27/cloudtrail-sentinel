/** Small formatting helpers shared by every page. */

export function fmtDate(value?: string | null): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleDateString('fr-FR', { day: '2-digit', month: 'short', year: 'numeric' })
}

export function fmtDateTime(value?: string | null): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString('fr-FR', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export function fmtTime(value?: string | null): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

export function relTime(value?: string | null): string {
  if (!value) return '—'
  const date = new Date(value).getTime()
  if (Number.isNaN(date)) return value
  const diff = Date.now() - date
  const minutes = Math.round(diff / 60000)
  if (minutes < 1) return "à l'instant"
  if (minutes < 60) return `il y a ${minutes} min`
  const hours = Math.round(minutes / 60)
  if (hours < 24) return `il y a ${hours} h`
  const days = Math.round(hours / 24)
  return `il y a ${days} j`
}

export function truncate(value: string | null | undefined, length = 60): string {
  if (!value) return '—'
  return value.length > length ? `${value.slice(0, length - 1)}…` : value
}

export function fmtNumber(value: number): string {
  return new Intl.NumberFormat('fr-FR').format(value)
}

export function categoryLabel(category: string): string {
  const labels: Record<string, string> = {
    privilege_escalation: 'Escalade de privilèges',
    excessive_permissions: 'Permissions excessives',
    credential_exposure: "Exposition d'identifiants",
    policy_modification: 'Modification de politique',
    logging_tampering: 'Altération de journalisation',
    root_activity: 'Activité root',
    authentication: 'Authentification',
    network_anomaly: 'Anomalie réseau',
    suspicious_sequence: 'Séquence suspecte',
    defense_evasion: 'Contournement de défense',
  }
  return labels[category] ?? category
}

const SHORT_CATEGORY: Record<string, string> = {
  privilege_escalation: 'Privilèges',
  excessive_permissions: 'Permissions',
  credential_exposure: 'Identifiants',
  policy_modification: 'Politiques',
  logging_tampering: 'Journalisation',
  root_activity: 'Compte root',
  authentication: 'Authentification',
  network_anomaly: 'Réseau',
  suspicious_sequence: 'Séquences',
  defense_evasion: 'Défense',
}

export function categoryShort(category: string): string {
  return SHORT_CATEGORY[category] ?? category
}
