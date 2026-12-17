export interface AuthEvent {
  id: number
  timestamp: string
  source: string
  source_ip: string
  destination_ip: string | null
  username: string | null
  result: 'success' | 'failure' | string
  service: string | null
  port: number | null
  hostname: string | null
  user_agent: string | null
  event_id: string | null
  raw_event: Record<string, unknown> | null
  created_at: string
}

/**
 * Server-side grouped events: one row per correlation key, aggregated by the
 * backend (``GET /api/v1/events/groups``).  ``AuthEvent`` has no session
 * foreign key, so Source IP is the strongest correlation identifier that
 * exists on raw events (NOT NULL + indexed on every event); ``alert_types``
 * and ``session_ids`` are derived from alerts sharing the group's source IP —
 * real data, never fabricated.  ``events`` holds the capped most-recent events
 * of the group so the expanded accordion row renders without a second request.
 */
export interface EventGroup {
  group_key: string
  group_field: string
  event_count: number
  success_count: number
  failure_count: number
  usernames: string[]
  services: string[]
  first_seen: string
  last_seen: string
  alert_types: string[]
  session_ids: number[]
  events: AuthEvent[]
}

export interface EventGroupsPage {
  items: EventGroup[]
  total: number
}

export interface AlertRiskFactor {
  factor: string
  value: number
  reason: string
}

/**
 * Detection-rule context returned with every alert (`detection_rule`).
 *
 * The values come from the backend's detection configuration, so the panel can
 * explain a detection without the browser duplicating (and drifting from) the
 * thresholds the engine actually ran with.  `null` for alert types the engine
 * no longer knows, in which case only the persisted evidence is available.
 */
export interface AlertDetectionRule {
  alert_type: string
  label: string
  threshold_label: string
  threshold: number
  secondary_label: string | null
  secondary_threshold: number | null
  window_seconds: number
  requirement: string
}

/**
 * Structured explanation returned with every alert (`explanation`).
 *
 * Generated server-side from the alert's recorded evidence plus the detection
 * rule configuration; `text` is the human-readable sentence composed from the
 * fields below (never hard-coded), so the panel never has to - and must not -
 * invent its own wording or thresholds.
 */
export interface AlertExplanation {
  detection_type: string
  rule_name: string | null
  threshold: number | null
  threshold_label: string | null
  observed_value: number | null
  window_seconds: number | null
  failure_count: number | null
  success_count: number
  source_ip: string | null
  username: string | null
  service: string | null
  reason: string
  /** Detection timestamp (ISO 8601). */
  detected_at: string
  /** Human-readable sentence generated from the structured fields above. */
  text: string
}

/** Phase 7 threat-intelligence payload persisted on an alert. */
export interface AlertThreatIntel {
  known: boolean
  confidence: number | null
  categories: string[] | null
  threat_type: string | null
  source: string | null
}

/** Phase 7 source-reputation payload persisted on an alert. */
export interface AlertReputation {
  internal_reputation_score: number
  internal_reputation_level: string
  failure_rate: number | null
  unique_usernames: number
  unique_services: number
  attack_sessions: number
  alert_count: number
  first_seen?: string | null
  last_seen?: string | null
}

/** Phase 7 MITRE ATT&CK context persisted on an alert. */
export interface AlertMitreContext {
  technique_id: string
  technique_name: string
  tactic: string
  description: string
  is_mapped: boolean
}

export interface Alert {
  id: number
  alert_type: string
  severity: 'critical' | 'high' | 'medium' | 'low' | string
  confidence: number
  title: string
  description: string
  source_ip: string | null
  username: string | null
  service: string | null
  mitre_technique: string | null
  status: string
  evidence: Record<string, unknown>
  created_at: string
  /** Detection-rule context behind `alert_type` (see `AlertDetectionRule`). */
  detection_rule?: AlertDetectionRule | null
  /** Generated "why this alert exists" context (see `AlertExplanation`). */
  explanation?: AlertExplanation | null
  // Alert lifecycle (last transition snapshot; NULL before any triage action)
  status_updated_at?: string | null
  status_updated_by?: string | null
  /** Optional reason recorded with the last transition (e.g. a closure). */
  status_reason?: string | null
  // Phase 7 intelligence enrichment
  risk_score: number
  risk_level: string
  risk_factors: AlertRiskFactor[] | null
  threat_intelligence: AlertThreatIntel | null
  source_reputation: AlertReputation | null
  mitre_context: AlertMitreContext | null
}

/** Phase 7 behavioral profile persisted on an attack session. */
export interface BehavioralProfile {
  unique_source_ips: number
  unique_usernames: number
  unique_services: number
  detection_types: string[]
  source_reputation_levels: string[]
}

export interface AttackSession {
  id: number
  session_type: string
  severity: string
  status: 'active' | 'closed' | string
  event_count: number
  source_ips: string[]
  usernames: string[]
  services: string[]
  detection_types: string[]
  started_at: string
  last_seen_at: string
  created_at: string
  // Phase 7 intelligence enrichment
  risk_score: number
  risk_level: string
  risk_factors: AlertRiskFactor[] | null
  behavioral_profile: BehavioralProfile | null
}

export interface DashboardSummary {
  total_events: number
  total_alerts: number
  active_sessions: number
  unique_source_ips: number
  unique_usernames: number
  severity: {
    critical: number
    high: number
    medium: number
    low: number
  }
  detections: Record<string, number>
  // Phase 7 intelligence KPIs (backend-computed)
  critical_risk: number
  high_risk_alerts: number
  high_risk_sessions: number
  known_malicious_indicators: number
  threat_indicators: number
}

export interface ActivityBucket {
  time: string
  failure: number
  success: number
}

export interface TopItem {
  value: string
  count: number
}

export interface DashboardAnalytics {
  activity: ActivityBucket[]
  top_ips: TopItem[]
  top_users: TopItem[]
  top_services: TopItem[]
}

/** Liveness payload returned by `GET /health` (never touches the database). */
export interface HealthStatus {
  status: string
  service: string
  version: string
}

/**
 * Readiness checks returned by `GET /health/ready`.
 * `configuration` validates the detection/risk configuration, `database`
 * proves PostgreSQL answers a trivial query.
 */
export interface ReadinessChecks {
  configuration: string
  database: string
}

/**
 * Readiness payload returned by `GET /health/ready`. The backend answers
 * HTTP 503 with the same body shape when a check fails, so callers can show
 * *which* dependency is unhealthy.
 */
export interface ReadinessStatus {
  status: string
  service?: string
  version?: string
  environment?: string
  checks: ReadinessChecks
  detail?: string
}

/**
 * Tri-state health of one backend subsystem (`GET /health/status`).
 *
 * `HEALTHY` — working; `DEGRADED` — working but impaired (stale input, slow
 * probe, missing detectors); `UNAVAILABLE` — cannot perform its required
 * work. The page renders these verdicts verbatim and never invents its own.
 */
export type SubsystemHealth = 'HEALTHY' | 'DEGRADED' | 'UNAVAILABLE'

/** One subsystem row of the system-status payload. */
export interface SubsystemStatus {
  name: string
  status: SubsystemHealth
  details: string | null
  last_checked_at: string | null
}

/**
 * Operational counters sampled by `GET /health/status`.
 *
 * All counters are process-local (reset on backend restart) and moved by
 * the real ingestion pipeline — they are never synthesized.
 */
export interface OperationalMetrics {
  last_event_received: string | null
  events_processed_total: number
  events_per_second: number
  alerts_generated_total: number
  processing_errors_total: number
  /** Always 0 here: event processing is synchronous — there is no queue. */
  queue_depth: number
}

/** Full payload of the authenticated system-status surface. */
export interface SystemStatusResponse {
  overall_status: SubsystemHealth
  subsystems: Record<string, SubsystemStatus>
  metrics: OperationalMetrics
  last_updated_at: string
}

/** Analyst triage lifecycle of an alert (`alerts.status` in the backend). */
export type AlertStatus =
  | 'open'
  | 'acknowledged'
  | 'investigating'
  | 'resolved'
  | 'false_positive'

/**
 * One recorded lifecycle transition from `GET /api/v1/alerts/{id}/history`.
 *
 * `changed_at` / `changed_by` / `changed_by_role` make every status change
 * attributable; `reason` carries the optional closure justification.
 */
export interface AlertStatusTransition {
  from_status: AlertStatus | string
  to_status: AlertStatus | string
  changed_at: string
  changed_by: string
  changed_by_role: string
  reason: string | null
}

/** Facet counts returned by `GET /api/v1/alerts/stats`. */
export interface AlertStats {
  total: number
  by_status: Record<string, number>
  by_severity: Record<string, number>
  by_alert_type: Record<string, number>
}

export type Severity = 'critical' | 'high' | 'medium' | 'low'

/**
 * Blacklist entry as returned by `GET/POST /api/v1/blacklist/`.
 *
 * `Region` entries carry `region_code`, `RANGE` entries carry the inclusive
 * start/end bounds and `SINGLE` entries carry `ip_address`.
 */
export interface BlacklistEntry {
  id: number
  entry_type: 'SINGLE' | 'RANGE' | 'REGION'
  ip_address: string | null
  ip_range_start: string | null
  ip_range_end: string | null
  region_code: string | null
  description: string | null
  list_type: 'BLOCKLIST' | 'WHITELIST'
  added_by: string | null
  expires_at: string | null
  created_at: string
  updated_at: string
}

/** Body of `POST /api/v1/blacklist/` (backend validates the IP format). */
export interface BlacklistEntryCreate {
  entry_type: 'SINGLE' | 'RANGE' | 'REGION'
  list_type?: 'BLOCKLIST' | 'WHITELIST'
  ip_address?: string
  description?: string
  added_by?: string
  expires_at?: string | null
}

/**
 * Canonical actions recorded in `security_audit_logs`.
 *
 * The backend writes these server-side (there is no audit write endpoint);
 * `auth.login` / `auth.logout` / `settings.change` / `role.change` are
 * reserved values for endpoints that do not exist yet - BruteForceGuard
 * authenticates with stateless bearer tokens and configures roles through the
 * environment, so no request path can produce them today.
 */
export type AuditAction =
  | 'alert.status_change'
  | 'ip.blocklist.add'
  | 'ip.blocklist.remove'
  | 'ip.whitelist.add'
  | 'ip.whitelist.remove'
  | 'auth.failed'
  | 'auth.login'
  | 'auth.logout'
  | 'settings.change'
  | 'role.change'
  | 'system.create'
  | 'system.rotate_token'
  | 'system.revoke'

/** Outcome recorded for one audit entry. */
export type AuditResult = 'success' | 'failure' | 'denied'

/**
 * One immutable entry from `GET /api/v1/audit/` (newest first).
 *
 * Rows are append-only evidence: they are written by server-side hooks in the
 * same transaction as the change they describe and can never be created,
 * edited or deleted through the API. `actor` comes from the `X-User-Id`
 * header while `actor_role` is the role bound to the acting token server-side
 * (`null` when the credential carries no role). `detail` is sanitized on write
 * - secret-looking values are replaced with `[REDACTED]`.
 */
export interface AuditLogEntry {
  id: number
  created_at: string
  action: AuditAction | string
  actor: string
  actor_role: string | null
  target_type: string | null
  target_id: string | null
  result: AuditResult | string
  source_ip: string | null
  detail: Record<string, unknown> | null
  note: string | null
}

/** Server-side paginated envelope from `GET /api/v1/audit/`. */
export interface AuditLogPage {
  items: AuditLogEntry[]
  total: number
}

export { detectionLabel, DETECTION_LABELS } from '../lib/detectionLabels'
