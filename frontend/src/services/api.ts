import type {
  AlertDetail,
  AlertItem,
  AlertStatus,
  AnalysisResult,
  CloudTrailEventDetail,
  CloudTrailEvent,
  CorrelationGroup,
  DashboardSummary,
  DetectionRule,
  Health,
  Identity,
  ImportResult,
  Paged,
  SourcesInfo,
  TrendPoint,
} from '../types/api'

export class ApiError extends Error {
  status: number
  detail: string
  constructor(status: number, detail: string) {
    super(detail)
    this.status = status
    this.detail = detail
  }
}

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api${path}`, {
      ...init,
      headers: {
        'X-Sentinel':'1',
        ...(init?.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
        ...(init?.headers ?? {}),
      },
    })
  } catch {
    throw new ApiError(0, 'Backend injoignable. Vérifiez que le serveur FastAPI est démarré.')
  }
  if (!response.ok) {
    if(response.status===401 && !path.startsWith('/auth/')) window.dispatchEvent(new Event('expired'))
    let detail = `Erreur ${response.status}`
    try {
      const payload = await response.json()
      detail = payload.detail ?? detail
      if (Array.isArray(payload.errors)) {
        detail = `${payload.detail} ${payload.errors.map((e: { field: string; message: string }) => `${e.field}: ${e.message}`).join(' · ')}`
      }
    } catch {
      /* keep default message */
    }
    throw new ApiError(response.status, detail)
  }
  if(init?.method&&init.method!=='GET') window.dispatchEvent(new Event('refetch'))
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

function query(params: Record<string, string | number | boolean | undefined | null>): string {
  const search = new URLSearchParams()
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') search.set(key, String(value))
  })
  const encoded = search.toString()
  return encoded ? `?${encoded}` : ''
}

export const api = {
  health: () => request<Health>('/health'),

  dashboardSummary: () => request<DashboardSummary>('/dashboard/summary'),
  trends: (days = 30) => request<TrendPoint[]>(`/dashboard/trends${query({ days })}`),

  events: (params: Record<string, string | number | boolean | undefined | null>) =>
    request<Paged<CloudTrailEvent>>(`/events${query({ page: 1, page_size: 25, ...params })}`),
  event: (id: number) => request<CloudTrailEventDetail>(`/events/${id}`),
  importFile: async (file: File, scenarioId?: string) => {
    const form = new FormData()
    form.append('file', file)
    if (scenarioId) form.append('scenario_id', scenarioId)
    return request<ImportResult>('/events/import', { method: 'POST', body: form })
  },
  analyze: () => request<AnalysisResult>('/events/analyze', { method: 'POST' }),

  alerts: (params: Record<string, string | number | boolean | undefined | null>) =>
    request<Paged<AlertItem>>(`/alerts${query({ page: 1, page_size: 25, ...params })}`),
  alert: (id: number | string) => request<AlertDetail>(`/alerts/${id}`),
  updateAlertStatus: (id: number, status: AlertStatus, note?: string) =>
    request<AlertDetail>(`/alerts/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status, note }),
    }),

  rules: () => request<DetectionRule[]>('/rules'),
  rule: (id: string) => request<DetectionRule>(`/rules/${id}`),
  toggleRule: (id: string, enabled: boolean) =>
    request<DetectionRule>(`/rules/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled }),
    }),

  identities: () => request<Identity[]>('/identities'),
  correlationGroups: () => request<CorrelationGroup[]>('/correlation/groups'),

  sources: () => request<SourcesInfo>('/sources'),
  runSimulation: () => request<AnalysisResult>('/sources/simulation', { method: 'POST' }),
  collectAws: () => request<AnalysisResult>('/sources/aws/collect', { method: 'POST' }),

  settings: () => request<{ settings: Record<string, unknown>; auth_enabled: boolean; aws_enabled: boolean; max_upload_mb: number }>('/settings'),
  updateSettings: (settings: Record<string, unknown>) =>
    request<{ settings: Record<string, unknown>; auth_enabled: boolean; aws_enabled: boolean; max_upload_mb: number }>('/settings', {
      method: 'PUT',
      body: JSON.stringify({ settings }),
    }),

}

export function exportUrl(kind: 'events' | 'alerts', format: 'json' | 'csv', filters: Record<string,string> = {}): string {
  return `/api/${kind}/export${query({format,...filters})}`
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'] as const
export const SEVERITY_LABEL: Record<string, string> = {
  critical: 'Critique',
  high: 'Élevée',
  medium: 'Moyenne',
  low: 'Faible',
  informational: 'Informationnelle',
}
export const STATUS_LABEL: Record<string, string> = {
  new: 'Nouvelle',
  investigating: 'En investigation',
  resolved: 'Résolue',
  false_positive: 'Faux positif',
}
