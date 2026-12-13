import type {
  LiveSection,
  LiveTotals,
  LiveUpdatesResponse,
} from '../types/live'
import { fetchLiveUpdates as fetchLiveUpdatesLive } from '../api/live'

/**
 * Live connection store - the browser half of the cursor-poll change feed.
 *
 * `GET /api/v1/live/updates` is polled on a timer (WebSockets/SSE are a
 * deliberate non-fit for this backend: every handler is synchronous, so a held
 * connection would pin a threadpool thread and a DB session per tab, and
 * multi-worker deployments would need an external fan-out bus - see the
 * endpoint docstring).  This store turns that poll into something the UI can
 * treat like a live connection:
 *
 * * **lifecycle** - `start()` / `stop()`; only one timer runs app-wide, and it
 *   pauses while the tab is hidden so background tabs cost nothing;
 * * **automatic reconnect** - a failed poll is retried with exponential
 *   backoff + jitter (capped), and resumes instantly when the browser fires
 *   `online` or the tab becomes visible again;
 * * **authentication** - reuses the shared axios client, which attaches the
 *   configured dashboard token; 401/403/503 are surfaced as a clear message
 *   and retried slowly rather than hammered;
 * * **no duplicate events after reconnect** - the server re-delivers a short
 *   overlap window behind the cursor, so every item is de-duplicated by its
 *   identity (id plus the per-transition timestamp) before it is treated as a
 *   change; a reconnect therefore never re-triggers a page;
 * * **reasonable resource use** - a bounded seen-set caps memory, a single
 *   in-flight guard prevents overlapping requests, and only genuine deltas
 *   notify subscribers.
 *
 * Pages subscribe to *changes* (which sections moved) and re-read their own
 * authoritative endpoint; the status subscribers drive the connection
 * indicator.  Nothing renders from this feed alone.
 */

/** Coarse connection state for the status indicator. */
export type LiveStatus =
  | 'idle'
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'error'

export interface LiveState {
  status: LiveStatus
  /** Last time a non-empty delta (or a truncation) was received. */
  lastChangeAt: Date | null
  /** Most recent error message (cleared on the next successful poll). */
  lastError: string | null
  /** Consecutive failed polls since the last success (drives backoff). */
  failures: number
  /** Sections that changed on the most recent poll. */
  lastChanged: LiveSection[]
  /** Cursor sent on the last request (`null` until the first bootstrap). */
  cursor: string | null
}

/** A change notification delivered to page subscribers after each poll. */
export interface LiveChange {
  sections: LiveSection[]
  counts: LiveUpdatesResponse['counts']
  truncated: LiveUpdatesResponse['truncated']
  totals: LiveTotals
  /** True when a section was truncated, so pages must fully re-read. */
  mustRefresh: boolean
}

export type StatusListener = () => void
export type ChangeListener = (change: LiveChange) => void

/** Injected fetch so tests can drive the loop without a network. */
export type LiveFetcher = (
  since: string | null,
) => Promise<LiveUpdatesResponse>

export interface LiveConnectionOptions {
  /** Steady-state gap between successful polls (ms). */
  intervalMs?: number
  /** First backoff step after a failure (ms); doubles up to `maxBackoffMs`. */
  backoffMs?: number
  maxBackoffMs?: number
  /** Maximum identity keys remembered for de-duplication. */
  maxSeen?: number
  /** Test seam for timers; defaults to the real `setTimeout`. */
  setTimeoutFn?: (handler: () => void, ms: number) => number
  clearTimeoutFn?: (handle: number) => void
  /** Test seam for the visibility check; defaults to `document`. */
  isVisible?: () => boolean
  /** Test seam for the `online` probe; defaults to `navigator`. */
  isOnline?: () => boolean
}

/** Steady-state poll cadence - fast enough to feel live, light on the API. */
const DEFAULT_INTERVAL_MS = 5000
const DEFAULT_BACKOFF_MS = 5000
const DEFAULT_MAX_BACKOFF_MS = 60_000
const DEFAULT_MAX_SEEN = 5000

/**
 * A bounded, insertion-ordered set of identity keys.
 *
 * The overlap window and reconnects re-deliver recent items; remembering
 * their identities lets the store drop duplicates. Memory is capped by
 * evicting the oldest entries once the limit is exceeded.
 */
class BoundedSeenSet {
  private readonly seen = new Set<string>()
  private readonly max: number

  constructor(max: number) {
    this.max = max
  }

  /** Return the subset of `keys` not seen before, recording all of them. */
  accept(keys: string[]): string[] {
    const fresh: string[] = []
    for (const key of keys) {
      if (!this.seen.has(key)) {
        this.seen.add(key)
        fresh.push(key)
      }
    }
    if (this.seen.size > this.max) this.evict()
    return fresh
  }

  private evict(): void {
    // Drop the oldest half to amortise the scan across many inserts.
    const drop = Math.floor(this.max / 2)
    let removed = 0
    for (const key of this.seen) {
      this.seen.delete(key)
      if (++removed >= drop) break
    }
  }
}

/** Identity key for each change type (timestamp distinguishes re-touches). */
function eventKey(id: number, at: string): string {
  return `e:${id}:${at}`
}
function alertNewKey(id: number, at: string): string {
  return `an:${id}:${at}`
}
function alertStatusKey(id: number, at: string): string {
  return `as:${id}:${at}`
}
function sessionKey(id: number, at: string): string {
  return `s:${id}:${at}`
}
function blacklistKey(id: number, at: string): string {
  return `bl:${id}:${at}`
}

/**
 * A single live-feed connection. One instance is shared app-wide (exported as
 * `liveConnection`); tests construct their own via this factory.
 */
export class LiveConnection {
  private state: LiveState = {
    status: 'idle',
    lastChangeAt: null,
    lastError: null,
    failures: 0,
    lastChanged: [],
    cursor: null,
  }

  private readonly statusListeners = new Set<StatusListener>()
  private readonly changeListeners = new Set<ChangeListener>()
  private readonly seen: BoundedSeenSet

  private timer: number | null = null
  private inFlight = false
  private started = false
  private lastTotals: LiveTotals | null = null

  private readonly fetcher: LiveFetcher
  private readonly intervalMs: number
  private readonly backoffMs: number
  private readonly maxBackoffMs: number
  private readonly setTimeoutFn: (h: () => void, ms: number) => number
  private readonly clearTimeoutFn: (h: number) => void
  private readonly isVisible: () => boolean
  private readonly isOnline: () => boolean

  private readonly onVisibility = () => {
    // Returning to the tab (or regaining the network) resumes immediately.
    if (this.started && this.isVisible()) {
      this.clearTimer()
      void this.poll()
    }
  }

  private readonly onOnline = () => this.onVisibility()

  constructor(fetcher: LiveFetcher, options: LiveConnectionOptions) {
    this.fetcher = fetcher
    this.intervalMs = options.intervalMs ?? DEFAULT_INTERVAL_MS
    this.backoffMs = options.backoffMs ?? DEFAULT_BACKOFF_MS
    this.maxBackoffMs = options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS
    this.seen = new BoundedSeenSet(options.maxSeen ?? DEFAULT_MAX_SEEN)
    this.setTimeoutFn =
      options.setTimeoutFn ??
      ((h, ms) => setTimeout(h, ms) as unknown as number)
    this.clearTimeoutFn =
      options.clearTimeoutFn ?? ((h) => clearTimeout(h))
    this.isVisible =
      options.isVisible ?? (() => document.visibilityState !== 'hidden')
    this.isOnline = options.isOnline ?? (() => navigator.onLine)
  }

  // --- React integration (useSyncExternalStore) ---------------------------

  subscribeStatus = (listener: StatusListener): (() => void) => {
    this.statusListeners.add(listener)
    return () => {
      this.statusListeners.delete(listener)
    }
  }

  getSnapshot = (): LiveState => this.state

  // --- Page subscriptions -------------------------------------------------

  /** Subscribe to genuine deltas; returns an unsubscribe function. */
  onChange = (listener: ChangeListener): (() => void) => {
    this.changeListeners.add(listener)
    return () => {
      this.changeListeners.delete(listener)
    }
  }

  // --- Lifecycle ----------------------------------------------------------

  start = (): void => {
    if (this.started) return
    this.started = true
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', this.onVisibility)
    }
    if (typeof window !== 'undefined') {
      window.addEventListener('online', this.onOnline)
    }
    this.setStatus('connecting')
    void this.poll()
  }

  stop = (): void => {
    this.started = false
    this.clearTimer()
    if (typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', this.onVisibility)
    }
    if (typeof window !== 'undefined') {
      window.removeEventListener('online', this.onOnline)
    }
    if (this.state.status !== 'idle') this.setStatus('idle')
  }

  /** Force an immediate poll (manual "refresh now" / retry button). */
  refreshNow = (): void => {
    this.clearTimer()
    void this.poll()
  }


  // --- Poll loop ----------------------------------------------------------

  private clearTimer(): void {
    if (this.timer !== null) {
      this.clearTimeoutFn(this.timer)
      this.timer = null
    }
  }

  private schedule(delayMs: number): void {
    this.clearTimer()
    // Only schedule while started; a stopped connection is inert.
    if (!this.started) return
    this.timer = this.setTimeoutFn(() => void this.poll(), delayMs)
  }

  private async poll(): Promise<void> {
    if (!this.started || this.inFlight) return

    // A hidden tab or an offline browser costs nothing: wait for the
    // visibility/online handlers to wake us instead of failing a request.
    if (!this.isVisible() || !this.isOnline()) {
      this.schedule(this.intervalMs)
      return
    }

    this.inFlight = true
    try {
      const response = await this.fetcher(this.state.cursor)
      this.handleSuccess(response)
    } catch (err) {
      this.handleFailure(err)
    } finally {
      this.inFlight = false
    }
  }

  private handleSuccess(response: LiveUpdatesResponse): void {
    this.state.cursor = response.server_time

    const sections = this.dedupe(response)
    const anyTruncated =
      response.truncated.events ||
      response.truncated.alerts_new ||
      response.truncated.alerts_status ||
      response.truncated.sessions ||
      response.truncated.blacklist
    const mustRefresh = sections.length > 0 || anyTruncated

    this.lastTotals = response.totals

    if (mustRefresh) this.state.lastChangeAt = new Date()

    this.state.failures = 0
    this.state.lastError = null
    this.state.lastChanged = sections
    this.setStatus('connected')

    if (mustRefresh) {
      const change: LiveChange = {
        sections,
        counts: response.counts,
        truncated: response.truncated,
        totals: response.totals,
        mustRefresh,
      }
      for (const listener of this.changeListeners) listener(change)
    }

    this.schedule(this.intervalMs)
  }

  private handleFailure(err: unknown): void {
    const failures = this.state.failures + 1
    this.state.failures = failures

    const status =
      err && typeof err === 'object' && 'response' in err
        ? // eslint-disable-next-line @typescript-eslint/no-explicit-any
          (err as any).response?.status
        : undefined
    // Auth / unavailable states deserve their own label so the operator knows
    // a token (not the network) is the problem; still retried, but slowly.
    const authProblem = status === 401 || status === 403 || status === 503

    this.state.lastError =
      err instanceof Error ? err.message : 'Live updates unavailable'
    this.setStatus(authProblem ? 'error' : 'reconnecting')

    // Exponential backoff with jitter, capped - never a thundering herd.
    const base = Math.min(
      this.backoffMs * 2 ** (failures - 1),
      this.maxBackoffMs,
    )
    const jitter = base * 0.25 * Math.random()
    this.schedule(Math.round(base + jitter))
  }

  /**
   * Filter a response down to the sections with *genuinely new* items,
   * recording every returned identity so overlap/reconnect re-deliveries are
   * dropped. A truncated section or a blacklist total change always counts.
   */
  private dedupe(response: LiveUpdatesResponse): LiveSection[] {
    const sections: LiveSection[] = []

    const freshEvents = this.seen.accept(
      response.events.map((e) => eventKey(e.id, e.created_at)),
    )
    if (freshEvents.length > 0 || response.truncated.events) {
      sections.push('events')
    }

    const freshAlerts = this.seen.accept(
      response.alerts_new.map((a) => alertNewKey(a.id, a.created_at)),
    )
    if (freshAlerts.length > 0 || response.truncated.alerts_new) {
      sections.push('alerts_new')
    }

    const freshStatus = this.seen.accept(
      response.alerts_status.map((a) => alertStatusKey(a.id, a.status_updated_at)),
    )
    if (freshStatus.length > 0 || response.truncated.alerts_status) {
      sections.push('alerts_status')
    }

    const freshSessions = this.seen.accept(
      response.sessions.map((s) => sessionKey(s.id, s.last_seen_at)),
    )
    if (freshSessions.length > 0 || response.truncated.sessions) {
      sections.push('sessions')
    }

    // Deletions leave no timestamp, so a total change is the only signal.
    const blacklistChanged = this.totalsChanged(response.totals)
    const freshBlacklist = this.seen.accept(
      response.blacklist.map((b) => blacklistKey(b.id, b.updated_at)),
    )
    if (
      freshBlacklist.length > 0 ||
      blacklistChanged ||
      response.truncated.blacklist
    ) {
      sections.push('blacklist')
    }

    return sections
  }

  private totalsChanged(totals: LiveTotals): boolean {
    if (this.lastTotals === null) return false
    return (
      this.lastTotals.blacklist_total !== totals.blacklist_total ||
      this.lastTotals.blocklist_total !== totals.blocklist_total ||
      this.lastTotals.whitelist_total !== totals.whitelist_total
    )
  }

  private setStatus(status: LiveStatus): void {
    if (this.state.status === status) return
    this.state = { ...this.state, status }
    for (const listener of this.statusListeners) listener()
  }
}

/** The single shared connection used by the running dashboard. */
export const liveConnection = new LiveConnection(
  (since) => fetchLiveUpdatesLive({ since }),
  {},
)

