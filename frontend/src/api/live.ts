import { api } from './client'
import type { LiveUpdatesResponse } from '../types/live'

/**
 * Live change feed API client (`GET /api/v1/live/updates`).
 *
 * A cursor-based poll, not a push: the caller sends the previous response's
 * `server_time` as `since` and receives only what changed after it (plus a
 * short overlap window the store deduplicates). Omitting `since` bootstraps
 * with empty sections and a fresh cursor, so a new tab never replays history.
 *
 * The route is guarded by `require_reader` (any authenticated principal), so
 * the standard request interceptor attaches whichever token is configured -
 * no role-gated routing needed, exactly like the other dashboard reads.
 */

/** Turn an axios failure into an actionable, operator-facing message. */
function mapLiveError(err: unknown, fallback: string): Error {
  const status =
    err && typeof err === 'object' && 'response' in err
      ? // eslint-disable-next-line @typescript-eslint/no-explicit-any
        (err as any).response?.status
      : undefined

  if (status === 401 || status === 403) {
    return new Error(
      'Live updates require authentication. Configure VITE_IP_MANAGEMENT_TOKEN (or VITE_ALERT_TRIAGE_TOKEN) with a valid dashboard token.',
      { cause: err },
    )
  }
  if (status === 503) {
    return new Error(
      'The live feed is unavailable: no dashboard tokens are configured on the server.',
      { cause: err },
    )
  }
  if (err instanceof Error) return err
  return new Error(fallback)
}

export interface LiveUpdatesQuery {
  /** Server-issued cursor (a previous `server_time`); omit to bootstrap. */
  since?: string | null
  /** Maximum items returned per section (backend clamps to 1-50). */
  limit?: number
}

/** Fetch the changes recorded after the cursor (one round of the poll loop). */
export async function fetchLiveUpdates(
  query: LiveUpdatesQuery = {},
): Promise<LiveUpdatesResponse> {
  try {
    const params: Record<string, string | number> = {}
    if (query.since) params.since = query.since
    if (query.limit !== undefined) params.limit = query.limit

    const response = await api.get<LiveUpdatesResponse>(
      '/api/v1/live/updates',
      { params },
    )
    return response.data
  } catch (err) {
    throw mapLiveError(
      err,
      'The live update feed could not be reached.',
    )
  }
}
