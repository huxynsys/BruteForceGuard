import { api } from './client'
import type { RuntimeConfigData, SystemConfigResponse } from '../types/config'

/**
 * Runtime configuration API client (`/api/v1/config/`).
 *
 *   GET  /api/v1/config/         effective profile (persisted or defaults)
 *   PUT  /api/v1/config/         versioned full-profile replace
 *   POST /api/v1/config/reset    restore the engine's built-in defaults
 *
 * Every route requires the admin role server-side, so the request
 * interceptor in `client.ts` sends the role-bound triage token for these
 * paths.  The backend validates, persists (``system_config`` table), applies
 * the profile to the running detection engine and appends a
 * `settings.change` entry to the audit log; the browser never stores or
 * displays secrets (the schema has no secret fields, and the API masks any
 * secret-looking key on the way out).
 */

/** Turn an axios failure into an actionable, operator-facing message. */
function mapConfigError(err: unknown, fallback: string): Error {
  const status =
    err && typeof err === 'object' && 'response' in err
      ? // eslint-disable-next-line @typescript-eslint/no-explicit-any
        (err as any).response?.status
      : undefined

  if (status === 401 || status === 403) {
    return new Error(
      'Changing the system configuration requires the admin role. Configure VITE_ALERT_TRIAGE_TOKEN with an admin token (ALERT_TRIAGE_API_TOKENS on the server).',
      { cause: err },
    )
  }
  if (status === 503) {
    return new Error(
      'The configuration API is disabled on the server: no admin tokens are configured (ALERT_TRIAGE_API_TOKENS is unset).',
      { cause: err },
    )
  }
  if (status === 409) {
    return new Error(
      'The configuration changed on the server while you were editing. Reload the latest version and try again.',
      { cause: err },
    )
  }
  if (status === 422) {
    return new Error(
      'The server rejected the submitted values. Reload the latest configuration and review the highlighted fields.',
      { cause: err },
    )
  }
  if (err instanceof Error) return err
  return new Error(fallback)
}

/** Load the effective configuration profile and its version metadata. */
export async function fetchRuntimeConfig(): Promise<SystemConfigResponse> {
  try {
    const response = await api.get<SystemConfigResponse>('/api/v1/config/')
    return response.data
  } catch (err) {
    throw mapConfigError(
      err,
      'The system configuration could not be loaded from the server.',
    )
  }
}

/**
 * Persist a full profile (`PUT`) under the optimistic lock.
 *
 * `expectedVersion` must be the version the editor was loaded from; the
 * server answers 409 when it no longer matches (another admin saved/reset).
 */
export async function saveRuntimeConfig(
  expectedVersion: number,
  config: RuntimeConfigData,
): Promise<SystemConfigResponse> {
  try {
    const response = await api.put<SystemConfigResponse>('/api/v1/config/', {
      version: expectedVersion,
      config,
    })
    return response.data
  } catch (err) {
    throw mapConfigError(
      err,
      'The configuration could not be saved on the server.',
    )
  }
}

/** Restore the engine's built-in defaults (`POST /api/v1/config/reset`). */
export async function resetRuntimeConfig(): Promise<SystemConfigResponse> {
  try {
    const response = await api.post<SystemConfigResponse>(
      '/api/v1/config/reset',
    )
    return response.data
  } catch (err) {
    throw mapConfigError(
      err,
      'The configuration could not be reset on the server.',
    )
  }
}
