import {
  CONFIG_SERVICE_KEYS,
  type RuntimeConfigData,
  type RuleWindows,
  type ServiceThresholds,
} from '../types/config'

/**
 * Pure helpers for the runtime configuration editor on the Settings page.
 *
 * The limits below mirror the server-side `Field(ge=…, le=…)` bounds in
 * `backend/app/schemas/system_config.py` exactly: the backend remains the
 * authority (it re-validates every write with `extra="forbid"` and its own
 * ranges), while these copies give the operator instant feedback without a
 * round-trip.  If a bound changes on the server it must change here too.
 */

export interface NumberLimit {
  min: number
  max: number
  label: string
  hint: string
}

/** Per-service threshold field specs (same keys as `ServiceThresholds`). */
export const SERVICE_FIELD_SPECS: Record<
  keyof ServiceThresholds,
  NumberLimit
> = {
  failure_threshold: {
    min: 1,
    max: 1000,
    label: 'Failed-attempt threshold',
    hint: 'Failures against one account before a single-account brute-force alert.',
  },
  window_seconds: {
    min: 1,
    max: 2_592_000,
    label: 'Detection window (seconds)',
    hint: 'Sliding window the failed-attempt threshold is counted within.',
  },
  password_spray_users: {
    min: 1,
    max: 1000,
    label: 'Password-spray accounts',
    hint: 'Distinct accounts one source IP must target to count as a spray.',
  },
  distributed_ips: {
    min: 1,
    max: 1000,
    label: 'Distributed-attack IPs',
    hint: 'Distinct source IPs attacking one account to count as distributed.',
  },
  credential_stuffing_users: {
    min: 1,
    max: 1000,
    label: 'Credential-stuffing accounts',
    hint: 'Distinct accounts one source IP must target to count as stuffing.',
  },
  credential_stuffing_failures: {
    min: 1,
    max: 10_000,
    label: 'Credential-stuffing failures',
    hint: 'Failed attempts from one source IP to count as credential stuffing.',
  },
}

/** Service-independent rule-window specs (same keys as `RuleWindows`). */
export const RULE_FIELD_SPECS: Record<keyof RuleWindows, NumberLimit> = {
  failed_then_success_minimum_failures: {
    min: 1,
    max: 1000,
    label: 'Failed→success minimum failures',
    hint: 'Failures required before a following success is treated as an attack.',
  },
  failed_then_success_window_seconds: {
    min: 1,
    max: 2_592_000,
    label: 'Failed→success window (seconds)',
    hint: 'Window linking the failure streak to the successful login.',
  },
  credential_stuffing_window_seconds: {
    min: 1,
    max: 2_592_000,
    label: 'Credential-stuffing window (seconds)',
    hint: 'Service-independent window for the credential-stuffing rule.',
  },
  low_and_slow_minimum_failures: {
    min: 1,
    max: 1000,
    label: 'Low & slow minimum failures',
    hint: 'Failures required across intervals to raise a low-and-slow alert.',
  },
  low_and_slow_window_seconds: {
    min: 60,
    max: 2_592_000,
    label: 'Low & slow window (seconds)',
    hint: 'Maximum span the low-and-slow failure pattern may span.',
  },
  low_and_slow_minimum_active_intervals: {
    min: 1,
    max: 500,
    label: 'Low & slow active intervals',
    hint: 'Distinct active intervals the failures must be spread across.',
  },
}

/** Attack-session correlation (alert dedup) window spec. */
export const SESSION_CORRELATION_SPEC: NumberLimit = {
  min: 60,
  max: 2_592_000,
  label: 'Session correlation window (seconds)',
  hint: 'A new detection joins an active attack session only inside this window.',
}

/**
 * Structural equality of two profiles (field order is irrelevant because both
 * sides are walked key-by-key).
 */
export function configsEqual(
  a: RuntimeConfigData | null,
  b: RuntimeConfigData | null,
): boolean {
  if (a === b) return true
  if (!a || !b) return false
  return JSON.stringify(sortDeep(a)) === JSON.stringify(sortDeep(b))
}

function sortDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortDeep)
  if (value && typeof value === 'object') {
    const source = value as Record<string, unknown>
    const sorted: Record<string, unknown> = {}
    for (const key of Object.keys(source).sort()) {
      sorted[key] = sortDeep(source[key])
    }
    return sorted
  }
  return value
}

/**
 * Dot-path of one editable number inside a profile, e.g.
 * `services.ssh.failure_threshold`, `rules.low_and_slow_window_seconds` or
 * `session_correlation_timeout_seconds`.
 */
export type ConfigFieldPath = string

/** One editable numeric field of a profile: its path, value and bounds. */
export interface ConfigField {
  path: ConfigFieldPath
  value: number
  spec: NumberLimit
}

/** Every editable numeric field of the profile, in editor order. */
export function listConfigFields(config: RuntimeConfigData): ConfigField[] {
  const detection = config.detection
  const fields: ConfigField[] = []

  for (const service of CONFIG_SERVICE_KEYS) {
    const thresholds = detection.services[service]
    for (const key of Object.keys(SERVICE_FIELD_SPECS) as (keyof ServiceThresholds)[]) {
      fields.push({
        path: `services.${service}.${key}`,
        value: thresholds[key],
        spec: SERVICE_FIELD_SPECS[key],
      })
    }
  }

  for (const key of Object.keys(RULE_FIELD_SPECS) as (keyof RuleWindows)[]) {
    fields.push({
      path: `rules.${key}`,
      value: detection.rules[key],
      spec: RULE_FIELD_SPECS[key],
    })
  }

  fields.push({
    path: 'session_correlation_timeout_seconds',
    value: detection.session_correlation_timeout_seconds,
    spec: SESSION_CORRELATION_SPEC,
  })

  return fields
}

/** Read one editable value by its dot-path. */
export function getConfigFieldValue(
  config: RuntimeConfigData,
  path: ConfigFieldPath,
): number {
  const parts = path.split('.')
  let cursor: unknown = config.detection
  for (const part of parts) {
    if (!cursor || typeof cursor !== 'object') return Number.NaN
    cursor = (cursor as Record<string, unknown>)[part]
  }
  return typeof cursor === 'number' ? cursor : Number.NaN
}

/**
 * Return a copy of `config` with one numeric field replaced by the parsed
 * `raw` input.  Unparseable input becomes `NaN`, which
 * `validateConfigDraft` reports as an error — saving is blocked while any
 * field is invalid, so `NaN` never reaches the API.
 */
export function withFieldValue(
  config: RuntimeConfigData,
  path: ConfigFieldPath,
  raw: string,
): RuntimeConfigData {
  const next = cloneConfig(config)
  const parts = path.split('.')
  let cursor: Record<string, unknown> = next.detection as unknown as Record<
    string,
    unknown
  >
  for (let i = 0; i < parts.length - 1; i += 1) {
    cursor = cursor[parts[i]] as Record<string, unknown>
  }
  const parsed = Number(raw)
  cursor[parts[parts.length - 1]] =
    raw.trim() === '' || Number.isNaN(parsed) ? Number.NaN : parsed
  return next
}

/**
 * Validate every numeric field against the same bounds the server enforces.
 *
 * Returns a map of `path -> message` (empty when the profile is valid).  The
 * backend re-validates on save; this exists purely so the operator sees the
 * problem before submitting.
 */
export function validateConfigDraft(
  config: RuntimeConfigData,
): Record<ConfigFieldPath, string> {
  const errors: Record<ConfigFieldPath, string> = {}

  for (const { path, value, spec } of listConfigFields(config)) {
    if (!Number.isInteger(value)) {
      errors[path] = 'Enter a whole number.'
      continue
    }
    if (value < spec.min || value > spec.max) {
      errors[path] = `Must be between ${spec.min} and ${spec.max.toLocaleString('en-US')}.`
    }
  }

  return errors
}


/**
 * Human labels for the backend's `deferred_sections` entries.
 *
 * These configuration categories have **no consumer** in this codebase (no
 * account lockout, no polling or batching ingestion, no notification
 * subsystem), so the backend refuses them and reports them here as absent by
 * design.  The editor renders them as disabled rows rather than inventing
 * toggles that would silently do nothing (golden rule 5, BRAIN.md).
 */
export const DEFERRED_SECTION_INFO: Record<
  string,
  { label: string; reason: string }
> = {
  'detection.alert_lockout_duration': {
    label: 'Account lockout duration',
    reason:
      'BruteForceGuard detects and correlates attacks but never locks accounts, so a lockout duration would have no effect.',
  },
  'event_processing.polling_interval': {
    label: 'Event polling interval',
    reason:
      'Events are pushed one at a time over HTTP (POST /api/v1/events/); nothing is polled.',
  },
  'event_processing.event_batch_size': {
    label: 'Event batch size',
    reason:
      'Event processing is synchronous per request; there is no batching stage to size.',
  },
  'notifications.email': {
    label: 'Email notifications',
    reason:
      'No email subsystem exists in this version; alerting integrations are a planned future phase.',
  },
  'notifications.slack_or_webhook': {
    label: 'Slack / webhook notifications',
    reason:
      'No webhook or Slack notifier exists in this version; alerting integrations are a planned future phase.',
  },
}

/** Human label for one deferred section, falling back to its raw key. */
export function deferredSectionLabel(key: string): string {
  return DEFERRED_SECTION_INFO[key]?.label ?? key
}

/** Explanation for one deferred section, falling back to a generic sentence. */
export function deferredSectionReason(key: string): string {
  return (
    DEFERRED_SECTION_INFO[key]?.reason ??
    'This category has no consumer in the detection engine yet.'
  )
}

/** A deep, immutable copy of a runtime configuration profile. */
export function cloneConfig(config: RuntimeConfigData): RuntimeConfigData {
  return JSON.parse(JSON.stringify(config)) as RuntimeConfigData
}
