/** Typed view of the CloudTrail Sentinel REST API. */

export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical'
export type AlertStatus = 'new' | 'investigating' | 'resolved' | 'false_positive'

export interface Paged<T> {
  items: T[]
  total: number
  page: number
  page_size: number
  pages: number
}

export interface CloudTrailEvent {
  id: number
  event_id: string
  event_time: string
  event_name: string
  event_source: string | null
  aws_region: string | null
  source_ip: string | null
  identity_type: string | null
  identity_name: string | null
  identity_arn: string | null
  event_status: string
  risk_level: Severity
  risk_score: number
  is_synthetic: boolean
  scenario_id: string | null
}

export interface CloudTrailEventDetail extends CloudTrailEvent {
  event_version: string | null
  user_agent: string | null
  principal_id: string | null
  recipient_account_id: string | null
  read_only: boolean | null
  management_event: boolean | null
  error_code: string | null
  error_message: string | null
  request_parameters: unknown
  response_elements: unknown
  raw_event: unknown
}

export interface AlertItem {
  id: number
  alert_ref: string
  rule_id: string
  rule_name: string
  category: string
  severity: Severity
  risk_score: number
  title: string
  identity_name: string | null
  identity_arn: string | null
  identity_type: string | null
  source_ip: string | null
  aws_region: string | null
  scenario_id: string | null
  detected_at: string
  status: AlertStatus
  is_synthetic: boolean
  correlation_group_id: number | null
  event_id: string | null
}

export interface ScoreFactor {
  key: string
  label: string
  points: number
}

export interface EvidenceItem {
  event_id: string
  event_name: string
  event_time: string | null
  role: string | null
  summary: string | null
}

export interface AlertDetail extends AlertItem {
  description: string | null
  justification: string | null
  remediation: string | null
  evidence: EvidenceItem[]
  score_breakdown: ScoreFactor[]
  metadata: unknown
  created_at: string | null
  updated_at: string | null
}

export interface DetectionRule {
  id: number
  rule_id: string
  name: string
  description: string | null
  category: string
  severity: Severity
  base_score: number
  enabled: boolean
  matcher: string
  parameters: Record<string, unknown>
  mitre_attack: string | null
  explanation: string | null
  remediation: string | null
}

export interface Identity {
  id: number
  arn: string
  name: string
  type: string | null
  account_id: string | null
  first_seen: string | null
  last_seen: string | null
  event_count: number
  sensitive_event_count: number
  max_risk_score: number
  risk_level: Severity
  is_synthetic: boolean
}

export interface DashboardSummary {
  total_events: number
  total_alerts: number
  critical_alerts: number
  high_alerts: number
  medium_alerts: number
  low_alerts: number
  informational_alerts: number
  identities_count: number
  sensitive_events: number
  correlation_groups: number
  synthetic_events: number
  aws_events: number
  last_import_at: string | null
  recent_alerts: AlertItem[]
  severity_breakdown: Record<string, number>
  category_breakdown: { category: string; count: number }[]
  rule_breakdown: { rule_id: string; rule_name: string; count: number; max_score: number }[]
}

export interface TrendPoint {
  date: string
  events: number
  alerts: number
  critical: number
  high: number
  medium: number
  low: number
  informational: number
}

export interface AnalysisResult {
  events_analysed: number
  alerts_created: number
  alerts_updated: number
  alerts_removed: number
  correlation_groups: number
  rules_executed: number
  duration_ms: number
}

export interface ImportResult {
  job_id: number
  status: string
  events_read: number
  events_imported: number
  events_skipped: number
  alerts_created: number
  error_message: string | null
  scenario_id: string | null
  is_synthetic: boolean
}

export interface ImportJob {
  id: number
  source_type: string
  file_name: string | null
  scenario_id: string | null
  status: string
  events_read: number
  events_imported: number
  events_skipped: number
  alerts_created: number
  error_message: string | null
  started_at: string
  finished_at: string | null
}

export interface CorrelationGroup {
  id: number
  sequence_id: string
  sequence_name: string
  identity_name: string | null
  identity_arn: string | null
  started_at: string
  ended_at: string
  event_count: number
  event_ids: string[]
  risk_score: number
  severity: Severity
  description: string | null
}

export interface SourceMode {
  id: string
  label: string
  description: string
  available: boolean
  recommended?: boolean
  max_upload_mb?: number
  allowed_extensions?: string[]
  config?: Record<string, unknown>
}

export interface SourcesInfo {
  modes: SourceMode[]
  counts: {
    total_events: number
    synthetic_events: number
    aws_events: number
    scenarios: { scenario_id: string; events: number }[]
  }
  recent_jobs: ImportJob[]
}

export interface Health {
  status: string
  version: string
  database: string
  events: number
  alerts: number
  rules: number
  aws_integration_enabled: boolean
  auth_enabled: boolean
  synthetic_events: number
}

export interface SettingsOut {
  settings: Record<string, unknown>
  auth_enabled: boolean
  aws_enabled: boolean
  max_upload_mb: number
}
