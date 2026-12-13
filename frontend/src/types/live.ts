/**
 * TypeScript mirrors of the live change feed contract
 * (`backend/app/schemas/live.py`, served by `GET /api/v1/live/updates`).
 *
 * The feed answers "what changed since my cursor?" so the dashboard can
 * refresh in near real time without push (WebSocket/SSE) infrastructure: one
 * small, cursor-based GET per interval replaces per-page full refetches.
 *
 * Every item is a **slim change summary**, never the authoritative read model.
 * The store uses them only to decide *which* page to re-read; no page ever
 * renders from this feed alone, so nothing is faked or stale.
 */

/** A newly ingested authentication event (identified by `id`). */
export interface EventChange {
  id: number
  timestamp: string
  created_at: string
  result: string
  username: string | null
  source_ip: string
  service: string | null
}

/** A newly generated alert (identified by `id`). */
export interface AlertChange {
  id: number
  alert_type: string
  severity: string
  title: string
  status: string
  source_ip: string | null
  username: string | null
  created_at: string
}

/**
 * An alert whose triage status changed (identified by `id` + timestamp).
 *
 * `status_updated_at` differs for every transition, so a re-emission after a
 * cursor overlap is distinguishable from a genuine second change by the
 * store's deduplication - reconnects never surface a duplicate.
 */
export interface AlertStatusChange {
  id: number
  alert_type: string
  severity: string
  title: string
  status: string
  status_updated_at: string
  status_updated_by: string | null
}

/** An attack session that was created or touched (by `last_seen_at`). */
export interface SessionChange {
  id: number
  session_type: string
  severity: string
  status: string
  event_count: number
  started_at: string
  last_seen_at: string
}

/**
 * A blocklist/whitelist entry that was added or updated (by `updated_at`).
 *
 * `value` is the human-readable entry (single IP, range or region code).
 * Deletions leave no timestamp trace, so the response carries row totals the
 * store compares between polls to notice removed entries.
 */
export interface BlacklistChange {
  id: number
  list_type: string
  entry_type: string
  value: string
  updated_at: string
}

/** Number of items *returned* per section (capped by `limit`). */
export interface LiveCounts {
  events: number
  alerts_new: number
  alerts_status: number
  sessions: number
  blacklist: number
}

/**
 * Whether more matches existed than the per-section limit allowed.
 *
 * A truncated section means the delta is incomplete: the store marks the
 * section as changed so the page refreshes from its authoritative endpoint
 * instead of merging only the visible subset.
 */
export interface LiveTruncated {
  events: boolean
  alerts_new: boolean
  alerts_status: boolean
  sessions: boolean
  blacklist: boolean
}

/** Current row counts for lists whose deletions timestamps cannot show. */
export interface LiveTotals {
  blacklist_total: number
  blocklist_total: number
  whitelist_total: number
}

/**
 * Everything that changed after the caller's cursor.
 *
 * `server_time` is the authoritative cursor to send back as the next `since`
 * value (never the browser clock). `cursor_since` echoes the parsed request
 * cursor (`null` on the bootstrap call).
 */
export interface LiveUpdatesResponse {
  server_time: string
  cursor_since: string | null
  counts: LiveCounts
  truncated: LiveTruncated
  totals: LiveTotals
  events: EventChange[]
  alerts_new: AlertChange[]
  alerts_status: AlertStatusChange[]
  sessions: SessionChange[]
  blacklist: BlacklistChange[]
}

/** The five change streams the dashboard follows. */
export type LiveSection =
  | 'events'
  | 'alerts_new'
  | 'alerts_status'
  | 'sessions'
  | 'blacklist'
