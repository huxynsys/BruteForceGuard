import type {
  Alert,
  AlertDetectionRule,
  AlertExplanation,
  AttackSession,
  AuditLogEntry,
  AuditLogPage,
  AuthEvent,
  BlacklistEntry,
  DashboardAnalytics,
  DashboardSummary,
  EventGroup,
  EventGroupsPage,
  HealthStatus,
  ReadinessStatus,
  SystemStatusResponse,
} from '../types'
import type { ReputationResult } from '../types/intelligence'
import type {
  RuntimeConfigData,
  SystemConfigResponse,
} from '../types/config'

/** Shared API fixtures for component and flow tests. */

/**
 * Detection-rule context returned with every alert (`detection_rule`).
 *
 * Mirrors `get_detection_rule("single_account_bruteforce", "ssh")` in the
 * backend, so the panel never has to carry its own threshold copy.
 */
export const detectionRuleFixture: AlertDetectionRule = {
  alert_type: 'single_account_bruteforce',
  label: 'Single Account Brute Force',
  threshold_label: 'Failed attempts against the same account',
  threshold: 5,
  secondary_label: null,
  secondary_threshold: null,
  window_seconds: 300,
  requirement:
    '5 failed authentication attempts against the same account from the same source IP within 300 seconds.',
}

/**
 * Structured explanation returned with every alert (`explanation`).
 *
 * Mirrors `build_alert_explanation()` in the backend for `alertFixture`'s
 * recorded evidence, so tests exercise the same shape the API produces.
 */
export const alertExplanationFixture: AlertExplanation = {
  detection_type: 'single_account_bruteforce',
  rule_name: 'Single Account Brute Force',
  threshold: 5,
  threshold_label: 'Failed attempts against the same account',
  observed_value: 10,
  window_seconds: 300,
  failure_count: 10,
  success_count: 0,
  source_ip: '192.168.1.44',
  username: 'admin',
  service: 'ssh',
  reason: '10 failures exceeded the threshold of 5.',
  detected_at: '2026-09-08T10:42:00Z',
  text: '10 failed SSH authentication attempts from 192.168.1.44 against user admin within 5 minutes exceeded the configured threshold of 5.',
}

export const alertFixture: Alert = {
  id: 1,
  alert_type: 'single_account_bruteforce',
  severity: 'high',
  confidence: 65,
  title: 'Possible Single-Account Brute Force',
  description: '10 failed authentication attempts.',
  source_ip: '192.168.1.44',
  username: 'admin',
  service: 'ssh',
  mitre_technique: 'T1110.001',
  status: 'open',
  evidence: { failure_count: 10, window_seconds: 300 },
  created_at: '2026-09-08T10:42:00Z',
  detection_rule: detectionRuleFixture,
  explanation: alertExplanationFixture,
  // Phase 7 intelligence
  risk_score: 72,
  risk_level: 'high',
  risk_factors: [
    { factor: 'detection_severity', value: 24, reason: 'High severity detection' },
    { factor: 'confidence', value: 13, reason: 'Detection confidence 65%' },
    {
      factor: 'threat_intelligence',
      value: 15,
      reason: 'Known indicator from local (confidence 90%)',
    },
  ],
  threat_intelligence: {
    known: true,
    confidence: 90,
    categories: ['brute_force'],
    threat_type: 'brute_force',
    source: 'local',
  },
  source_reputation: {
    internal_reputation_score: 78,
    internal_reputation_level: 'high',
    failure_rate: 1.0,
    unique_usernames: 2,
    unique_services: 1,
    attack_sessions: 3,
    alert_count: 4,
    first_seen: '2026-09-08T10:31:22Z',
    last_seen: '2026-09-08T10:42:00Z',
  },
  mitre_context: {
    technique_id: 'T1110.001',
    technique_name: 'Password Guessing',
    tactic: 'Credential Access',
    description: 'Password guessing against a single account.',
    is_mapped: true,
  },
}

/** Alert where threat intelligence enrichment is entirely unavailable. */
export const noIntelAlertFixture: Alert = {
  ...alertFixture,
  id: 3,
  risk_score: 0,
  risk_level: 'informational',
  risk_factors: null,
  threat_intelligence: null,
  source_reputation: null,
  mitre_context: null,
}

/** Alert with a known-malicious indicator match. */
export const maliciousAlertFixture: Alert = {
  ...alertFixture,
  id: 4,
  risk_score: 88,
  risk_level: 'critical',
  threat_intelligence: {
    known: true,
    confidence: 95,
    categories: ['brute_force', 'scanner'],
    threat_type: 'brute_force',
    source: 'local',
  },
}

export const criticalAlertFixture: Alert = {
  ...alertFixture,
  id: 2,
  alert_type: 'failed_then_success',
  severity: 'critical',
  confidence: 90,
  source_ip: '10.0.0.8',
  username: 'administrator',
  explanation: {
    ...alertExplanationFixture,
    detection_type: 'failed_then_success',
    rule_name: 'Failed -> Success',
    threshold: 3,
    threshold_label: 'Failed attempts before the successful login',
    source_ip: '10.0.0.8',
    username: 'administrator',
    reason: '10 failures exceeded the threshold of 3.',
    text: '10 failed SSH authentication attempts from 10.0.0.8 against user administrator within 5 minutes exceeded the configured threshold of 3.',
  },
}

export const sessionFixture: AttackSession = {
  id: 41,
  session_type: 'single_account',
  severity: 'high',
  status: 'active',
  event_count: 6,
  source_ips: ['192.168.1.44'],
  usernames: ['admin'],
  services: ['ssh'],
  detection_types: ['single_account', 'failed_success'],
  started_at: '2026-09-08T10:31:22Z',
  last_seen_at: '2026-09-08T10:34:18Z',
  created_at: '2026-09-08T10:31:22Z',
  // Phase 7 intelligence
  risk_score: 64,
  risk_level: 'medium',
  risk_factors: [
    { factor: 'detection_severity', value: 24, reason: 'High severity session' },
    { factor: 'attack_frequency', value: 8, reason: '6 failed attempts against 1 account' },
  ],
  behavioral_profile: {
    unique_source_ips: 1,
    unique_usernames: 1,
    unique_services: 1,
    detection_types: ['single_account', 'failed_success'],
    source_reputation_levels: ['high'],
  },
}

export const closedSessionFixture: AttackSession = {
  ...sessionFixture,
  id: 39,
  status: 'closed',
  session_type: 'password_spray',
}

export const eventFixture: AuthEvent = {
  id: 7,
  timestamp: '2026-09-08T10:42:01Z',
  source: 'linux',
  source_ip: '10.0.0.10',
  destination_ip: '192.168.1.10',
  username: 'admin',
  result: 'failure',
  service: 'ssh',
  port: 22,
  hostname: null,
  user_agent: null,
  event_id: null,
  raw_event: { message: 'Failed password for admin from 10.0.0.10' },
  created_at: '2026-09-08T10:42:01Z',
}

/** Second event in the same source-IP group (different user + result). */
export const secondEventFixture: AuthEvent = {
  ...eventFixture,
  id: 8,
  timestamp: '2026-09-08T10:43:05Z',
  created_at: '2026-09-08T10:43:05Z',
  username: 'root',
  result: 'success',
  raw_event: { message: 'Accepted password for root from 10.0.0.10' },
}

/** Server-side grouped events payload (`GET /api/v1/events/groups`). */
export const eventGroupsFixture: EventGroupsPage = {
  items: [
    {
      group_key: '10.0.0.10',
      group_field: 'source_ip',
      event_count: 2,
      success_count: 1,
      failure_count: 1,
      usernames: ['admin', 'root'],
      services: ['ssh'],
      first_seen: '2026-09-08T10:42:01Z',
      last_seen: '2026-09-08T10:43:05Z',
      alert_types: ['single_account_bruteforce'],
      session_ids: [41],
      events: [secondEventFixture, eventFixture],
    },
  ],
  total: 1,
}

/** Empty grouped-events payload — exercises the empty state. */
export const emptyEventGroupsFixture: EventGroupsPage = {
  items: [],
  total: 0,
}

/**
 * Grouped events for `alertFixture`'s source IP, as returned by
 * `GET /api/v1/events/groups?search=192.168.1.44`.  `event_count` is the true
 * total while `events` holds the capped most-recent page, exactly like the
 * backend, so the panel's truncation note can be verified.
 */
export const alertEventGroupFixture: EventGroup = {
  group_key: '192.168.1.44',
  group_field: 'source_ip',
  event_count: 3,
  success_count: 1,
  failure_count: 2,
  usernames: ['admin'],
  services: ['ssh'],
  first_seen: '2026-09-08T10:40:00Z',
  last_seen: '2026-09-08T10:43:05Z',
  alert_types: ['single_account_bruteforce'],
  session_ids: [41],
  events: [
    { ...secondEventFixture, id: 8, source_ip: '192.168.1.44' },
    { ...eventFixture, id: 7, source_ip: '192.168.1.44' },
  ],
}

/** `GET /api/v1/intelligence/reputation/{ip}` payload. */
export const reputationFixture: ReputationResult = {
  source_ip: '192.168.1.44',
  internal_reputation_score: 78,
  internal_reputation_level: 'high',
  failure_rate: 1,
  unique_usernames: 2,
  unique_services: 1,
  attack_sessions: 3,
  alert_count: 4,
  first_seen: '2026-09-08T10:31:22Z',
  last_seen: '2026-09-08T10:42:00Z',
}

/** `POST/GET /api/v1/blacklist/` entry created by "Block Source IP". */
export const blacklistEntryFixture: BlacklistEntry = {
  id: 9,
  entry_type: 'SINGLE',
  ip_address: '192.168.1.44',
  ip_range_start: null,
  ip_range_end: null,
  region_code: null,
  description: 'Blocked from alert #1',
  list_type: 'BLOCKLIST',
  added_by: 'analyst',
  expires_at: null,
  created_at: '2026-09-08T11:00:00Z',
  updated_at: '2026-09-08T11:00:00Z',
}

export const summaryFixture: DashboardSummary = {
  total_events: 1247,
  total_alerts: 42,
  active_sessions: 4,
  unique_source_ips: 37,
  unique_usernames: 18,
  severity: { critical: 2, high: 8, medium: 15, low: 17 },
  detections: {
    single_account: 14,
    password_spray: 9,
    distributed: 7,
    failed_success: 4,
    credential_stuffing: 5,
    low_and_slow: 3,
  },
  // Phase 7 intelligence KPIs
  critical_risk: 3,
  high_risk_alerts: 10,
  high_risk_sessions: 2,
  known_malicious_indicators: 5,
  threat_indicators: 12,
}

/** `GET /health` liveness payload. */
export const healthFixture: HealthStatus = {
  status: 'healthy',
  service: 'bruteforceguard-api',
  version: '0.5.0',
}

/** `GET /health/ready` payload when every check passes. */
export const readinessFixture: ReadinessStatus = {
  status: 'ready',
  service: 'bruteforceguard-api',
  version: '0.5.0',
  environment: 'development',
  checks: { configuration: 'ok', database: 'ok' },
}

/** `GET /health/ready` payload served with HTTP 503 when a check fails. */
export const notReadyFixture: ReadinessStatus = {
  status: 'not_ready',
  service: 'bruteforceguard-api',
  checks: { configuration: 'ok', database: 'error' },
  detail: 'database unavailable',
}

/**
 * `GET /health/status` payload: the healthy steady state.
 *
 * Notifications stays honestly UNAVAILABLE (no notifier exists in this
 * deployment) while every required subsystem is HEALTHY — mirroring the
 * backend roll-up, which excludes the optional subsystem.
 */
export const systemStatusFixture: SystemStatusResponse = {
  overall_status: 'HEALTHY',
  subsystems: {
    backend_api: {
      name: 'Backend API',
      status: 'HEALTHY',
      details: 'Serving requests',
      last_checked_at: '2026-10-15T09:59:58Z',
    },
    database: {
      name: 'Database',
      status: 'HEALTHY',
      details: 'Reachable (3 ms round-trip)',
      last_checked_at: '2026-10-15T09:59:58Z',
    },
    detection_engine: {
      name: 'Detection Engine',
      status: 'HEALTHY',
      details: '8 detection rules compiled',
      last_checked_at: '2026-10-15T09:59:58Z',
    },
    event_collector: {
      name: 'Event Collector',
      status: 'HEALTHY',
      details: 'Last event 12s ago',
      last_checked_at: '2026-10-15T09:59:58Z',
    },
    realtime_connection: {
      name: 'Real-time Connection',
      status: 'HEALTHY',
      details: 'Live change feed responding',
      last_checked_at: '2026-10-15T09:59:58Z',
    },
    notifications: {
      name: 'Notifications',
      status: 'UNAVAILABLE',
      details: 'No notification subsystem is present in this deployment',
      last_checked_at: '2026-10-15T09:59:58Z',
    },
  },
  metrics: {
    last_event_received: '2026-10-15T09:59:48Z',
    events_processed_total: 12874,
    events_per_second: 2.35,
    alerts_generated_total: 132,
    processing_errors_total: 0,
    queue_depth: 0,
  },
  last_updated_at: '2026-10-15T10:00:00Z',
}

export const analyticsFixture: DashboardAnalytics = {
  activity: [
    { time: '2026-09-08T09:00', failure: 12, success: 4 },
    { time: '2026-09-08T10:00', failure: 31, success: 2 },
  ],
  top_ips: [{ value: '192.168.1.44', count: 25 }],
  top_users: [{ value: 'admin', count: 18 }],
  top_services: [{ value: 'ssh', count: 30 }],
}

/*
 * Security audit log (`GET /api/v1/audit/`).
 *
 * The three entries mirror the real server-side writes: an alert triage
 * success (alert_service.update_status), an IP blocklist addition and a
 * rejected authorization (`audit.failed`). Detail payloads and the
 * `[REDACTED]` marker match what the backend sanitizer stores.
 */

/** Successful alert triage transition recorded alongside the change. */
export const auditStatusChangeFixture: AuditLogEntry = {
  id: 12,
  created_at: '2026-09-08T11:05:00Z',
  action: 'alert.status_change',
  actor: 'analyst-1',
  actor_role: 'analyst',
  target_type: 'alert',
  target_id: '1',
  result: 'success',
  source_ip: '10.1.2.3',
  detail: {
    from_status: 'open',
    to_status: 'acknowledged',
    reason: 'Investigating',
  },
  note: null,
}

/** Rejected authorization on a role-gated endpoint (secret redacted). */
export const auditDeniedAuthFixture: AuditLogEntry = {
  id: 11,
  created_at: '2026-09-08T11:00:00Z',
  action: 'auth.failed',
  actor: 'unknown',
  actor_role: null,
  target_type: 'endpoint',
  target_id: 'PATCH /api/v1/alerts/1',
  result: 'denied',
  source_ip: '203.0.113.7',
  detail: {
    path: 'PATCH /api/v1/alerts/1',
    status: 403,
    token: '[REDACTED]',
  },
  note: 'Analyst tokens cannot reopen closed alerts',
}

/** Successful blocklist entry creation. */
export const auditBlocklistAddFixture: AuditLogEntry = {
  id: 10,
  created_at: '2026-09-08T10:58:00Z',
  action: 'ip.blocklist.add',
  actor: 'ip-operator',
  actor_role: 'admin',
  target_type: 'blacklist_entry',
  target_id: 'BLOCKLIST:SINGLE',
  result: 'success',
  source_ip: '10.1.2.3',
  detail: {
    list_type: 'BLOCKLIST',
    entry_type: 'SINGLE',
    value: '192.168.1.44',
    description: 'Blocked from alert #1',
  },
  note: null,
}

/** One page of audit entries, newest first (server ordering). */
export const auditLogPageFixture: AuditLogPage = {
  items: [
    auditStatusChangeFixture,
    auditDeniedAuthFixture,
    auditBlocklistAddFixture,
  ],
  total: 3,
}

export const emptyAuditLogPageFixture: AuditLogPage = {
  items: [],
  total: 0,
}

/*
 * Runtime configuration (`GET/PUT /api/v1/config/`, `POST /config/reset`).
 *
 * The profile mirrors the engine defaults built by the backend's
 * `RuntimeConfigData()` (`app/schemas/system_config.py`), so tests exercise
 * the same shape the API produces, including `deferred_sections` for the
 * categories the detection engine cannot consume.
 */

export const runtimeConfigFixture: RuntimeConfigData = {
  detection: {
    services: {
      ssh: {
        failure_threshold: 5,
        window_seconds: 300,
        password_spray_users: 5,
        distributed_ips: 3,
        credential_stuffing_users: 10,
        credential_stuffing_failures: 20,
      },
      rdp: {
        failure_threshold: 5,
        window_seconds: 300,
        password_spray_users: 5,
        distributed_ips: 3,
        credential_stuffing_users: 10,
        credential_stuffing_failures: 20,
      },
      web: {
        failure_threshold: 10,
        window_seconds: 300,
        password_spray_users: 5,
        distributed_ips: 3,
        credential_stuffing_users: 10,
        credential_stuffing_failures: 20,
      },
      api: {
        failure_threshold: 20,
        window_seconds: 300,
        password_spray_users: 5,
        distributed_ips: 3,
        credential_stuffing_users: 10,
        credential_stuffing_failures: 20,
      },
    },
    rules: {
      failed_then_success_minimum_failures: 3,
      failed_then_success_window_seconds: 300,
      credential_stuffing_window_seconds: 600,
      low_and_slow_minimum_failures: 10,
      low_and_slow_window_seconds: 3600,
      low_and_slow_minimum_active_intervals: 5,
    },
    session_correlation_timeout_seconds: 600,
  },
}

/** Configuration categories the engine cannot consume (absent by design). */
export const deferredSectionsFixture: string[] = [
  'detection.alert_lockout_duration',
  'event_processing.polling_interval',
  'event_processing.event_batch_size',
  'notifications.email',
  'notifications.slack_or_webhook',
]

/** `GET /api/v1/config/` payload for a freshly deployed server (defaults). */
export const systemConfigFixture: SystemConfigResponse = {
  version: 1,
  config: runtimeConfigFixture,
  updated_at: null,
  updated_by: null,
  updated_by_role: null,
  deferred_sections: deferredSectionsFixture,
}

/** `PUT /api/v1/config/` payload after a successful admin save. */
export const savedSystemConfigFixture: SystemConfigResponse = {
  ...systemConfigFixture,
  version: 2,
  updated_at: '2026-10-02T09:15:00Z',
  updated_by: 'admin',
  updated_by_role: 'admin',
  config: {
    detection: {
      ...runtimeConfigFixture.detection,
      services: {
        ...runtimeConfigFixture.detection.services,
        ssh: {
          ...runtimeConfigFixture.detection.services.ssh,
          failure_threshold: 8,
        },
      },
    },
  },
}
