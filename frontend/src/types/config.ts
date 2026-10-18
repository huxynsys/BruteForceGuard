/**
 * Runtime detection configuration (`GET/PUT /api/v1/config/`).
 *
 * These types mirror the backend Pydantic schemas in
 * `backend/app/schemas/system_config.py` one-to-one (whole-document replace,
 * `extra="forbid"` server-side). Only knobs the detection engine genuinely
 * consumes are modelled - account lockout duration, event polling interval /
 * batch size and notification channels have no consumer in this codebase and
 * are reported through `deferred_sections` instead of being configurable
 * (golden rule 5 in BRAIN.md; do not add dead configuration).
 */

/** The four services the detection engine can tune. */
export type ConfigServiceKey = 'ssh' | 'rdp' | 'web' | 'api'

export const CONFIG_SERVICE_KEYS: readonly ConfigServiceKey[] = [
  'ssh',
  'rdp',
  'web',
  'api',
]

/** Per-service detection thresholds (consumed by `get_service_thresholds`). */
export interface ServiceThresholds {
  /** Failed attempts against one account before a single-account alert. */
  failure_threshold: number
  /** Sliding window (seconds) for the per-service failure count. */
  window_seconds: number
  /** Distinct accounts one IP must target to count as a password spray. */
  password_spray_users: number
  /** Distinct source IPs attacking one account to count as distributed. */
  distributed_ips: number
  /** Distinct accounts one IP must target to count as credential stuffing. */
  credential_stuffing_users: number
  /** Failed attempts from one IP to count as credential stuffing. */
  credential_stuffing_failures: number
}

/** Service-independent detector windows (consumed by `get_rule_windows`). */
export interface RuleWindows {
  failed_then_success_minimum_failures: number
  failed_then_success_window_seconds: number
  credential_stuffing_window_seconds: number
  low_and_slow_minimum_failures: number
  low_and_slow_window_seconds: number
  low_and_slow_minimum_active_intervals: number
}

/** The detection engine's tunable surface. */
export interface DetectionConfig {
  services: Record<ConfigServiceKey, ServiceThresholds>
  rules: RuleWindows
  /** Alert-correlation / dedup window for attack sessions (seconds). */
  session_correlation_timeout_seconds: number
}

/** The complete runtime configuration profile (whole-document replace). */
export interface RuntimeConfigData {
  detection: DetectionConfig
}

/**
 * Response of `GET/PUT /api/v1/config/` and `POST /api/v1/config/reset`.
 *
 * `version` is the optimistic lock: every save/reset bumps it, and a stale
 * `version` on `PUT` is rejected with HTTP 409. `deferred_sections` lists
 * configuration categories the engine cannot act on, surfaced so operators
 * know they are absent by design.
 */
export interface SystemConfigResponse {
  version: number
  config: RuntimeConfigData
  updated_at?: string | null
  updated_by?: string | null
  updated_by_role?: string | null
  deferred_sections: string[]
}
