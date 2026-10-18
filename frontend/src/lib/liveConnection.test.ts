import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { LiveConnection } from './liveConnection'
import type { LiveUpdatesResponse } from '../types/live'

/**
 * Store-level contract for the live change feed.
 *
 * The store is exercised with an injected fetcher and fake timers so the
 * reconnect/backoff/dedup guarantees can be asserted deterministically -
 * no network, no real clock.
 */

/** A fresh, empty feed response carrying the given cursor. */
function response(serverTime: string): LiveUpdatesResponse {
  return {
    server_time: serverTime,
    cursor_since: null,
    counts: { events: 0, alerts_new: 0, alerts_status: 0, sessions: 0, blacklist: 0 },
    truncated: { events: false, alerts_new: false, alerts_status: false, sessions: false, blacklist: false },
    totals: { blacklist_total: 0, blocklist_total: 0, whitelist_total: 0 },
    events: [],
    alerts_new: [],
    alerts_status: [],
    sessions: [],
    blacklist: [],
  }
}

function eventResponse(id: number, at: string): LiveUpdatesResponse {
  const base = response(at)
  base.counts.events = 1
  base.events = [
    { id, timestamp: at, created_at: at, result: 'failure', username: 'root', source_ip: '203.0.113.5', service: 'ssh' },
  ]
  return base
}

/** A connection whose timers/visibility/online are fully controllable. */
function makeConn(
  fetcher: () => Promise<LiveUpdatesResponse>,
  overrides: Partial<ConstructorParameters<typeof LiveConnection>[1]> = {},
): LiveConnection {
  return new LiveConnection(fetcher, {
    intervalMs: 5000,
    isVisible: () => true,
    isOnline: () => true,
    ...overrides,
  })
}

beforeEach(() => {
  vi.useFakeTimers()
})

afterEach(() => {
  vi.useRealTimers()
})

describe('LiveConnection lifecycle', () => {
  it('bootstraps with an empty delta and records the server cursor', async () => {
    const fetcher = vi.fn(async () => response('2026-10-14T12:00:00Z'))
    const conn = makeConn(fetcher)

    conn.start()
    await vi.advanceTimersByTimeAsync(0)

    // The first (bootstrap) poll passes no cursor.
    expect(fetcher).toHaveBeenLastCalledWith(null)
    expect(conn.getSnapshot().status).toBe('connected')
    expect(conn.getSnapshot().cursor).toBe('2026-10-14T12:00:00Z')
    conn.stop()
  })

  it('sends the previous server_time as the next cursor', async () => {
    const fetcher = vi
      .fn<() => Promise<LiveUpdatesResponse>>()
      .mockResolvedValueOnce(response('2026-10-14T12:00:00Z'))
      .mockResolvedValueOnce(response('2026-10-14T12:00:05Z'))
    const conn = makeConn(fetcher)

    conn.start()
    await vi.advanceTimersByTimeAsync(0)
    await vi.advanceTimersByTimeAsync(5000)

    expect(fetcher).toHaveBeenLastCalledWith('2026-10-14T12:00:00Z')
    expect(conn.getSnapshot().cursor).toBe('2026-10-14T12:00:05Z')
    conn.stop()
  })

  it('does not poll again after stop()', async () => {
    const fetcher = vi.fn(async () => response('2026-10-14T12:00:00Z'))
    const conn = makeConn(fetcher)

    conn.start()
    await vi.advanceTimersByTimeAsync(0)
    const callsAfterStart = fetcher.mock.calls.length

    conn.stop()
    await vi.advanceTimersByTimeAsync(30_000)

    expect(fetcher.mock.calls.length).toBe(callsAfterStart)
    expect(conn.getSnapshot().status).toBe('idle')
  })

  it('ignores a redundant second start()', async () => {
    const fetcher = vi.fn(async () => response('2026-10-14T12:00:00Z'))
    const conn = makeConn(fetcher)

    conn.start()
    conn.start()
    await vi.advanceTimersByTimeAsync(0)

    expect(fetcher).toHaveBeenCalledTimes(1)
    conn.stop()
  })
})

describe('LiveConnection resource use', () => {
  it('skips the request while the tab is hidden', async () => {
    const fetcher = vi.fn(async () => response('2026-10-14T12:00:00Z'))
    const conn = makeConn(fetcher, { isVisible: () => false })

    conn.start()
    await vi.advanceTimersByTimeAsync(5000)

    expect(fetcher).not.toHaveBeenCalled()
    conn.stop()
  })

  it('skips the request while the browser is offline', async () => {
    const fetcher = vi.fn(async () => response('2026-10-14T12:00:00Z'))
    const conn = makeConn(fetcher, { isOnline: () => false })

    conn.start()
    await vi.advanceTimersByTimeAsync(5000)

    expect(fetcher).not.toHaveBeenCalled()
    conn.stop()
  })
})

describe('LiveConnection reconnect + backoff', () => {
  it('retries with growing delays and recovers on success', async () => {
    // Deterministic jitter (Math.random -> 0) so the backoff delays are exact:
    // first failure waits `backoffMs`, the next waits `backoffMs * 2`.
    const randomSpy = vi.spyOn(Math, 'random').mockReturnValue(0)
    const fetcher = vi
      .fn<() => Promise<LiveUpdatesResponse>>()
      .mockRejectedValueOnce(new Error('network down'))
      .mockRejectedValueOnce(new Error('network down'))
      .mockResolvedValue(response('2026-10-14T12:00:20Z'))
    const conn = makeConn(fetcher, { backoffMs: 5000, maxBackoffMs: 60_000 })

    try {
      conn.start()
      await vi.advanceTimersByTimeAsync(0) // first failure -> schedules 5s

      expect(conn.getSnapshot().status).toBe('reconnecting')
      expect(conn.getSnapshot().failures).toBe(1)

      await vi.advanceTimersByTimeAsync(5000) // second failure -> schedules 10s
      expect(conn.getSnapshot().failures).toBe(2)

      await vi.advanceTimersByTimeAsync(10_000) // second backoff was exactly 10s
      expect(conn.getSnapshot().status).toBe('connected')
      expect(conn.getSnapshot().failures).toBe(0)
    } finally {
      randomSpy.mockRestore()
      conn.stop()
    }
  })

  it('labels auth/unavailable failures distinctly from a transient blip', async () => {
    const authErr = Object.assign(new Error('Authentication required'), {
      response: { status: 401 },
    })
    const fetcher = vi.fn<() => Promise<LiveUpdatesResponse>>().mockRejectedValue(authErr)
    const conn = makeConn(fetcher)

    conn.start()
    await vi.advanceTimersByTimeAsync(0)

    expect(conn.getSnapshot().status).toBe('error')
    expect(conn.getSnapshot().lastError).toMatch(/Authentication required/)
    conn.stop()
  })

  it('refreshNow() forces an immediate poll outside the backoff schedule', async () => {
    const fetcher = vi
      .fn<() => Promise<LiveUpdatesResponse>>()
      .mockRejectedValueOnce(new Error('network down'))
      .mockResolvedValue(response('2026-10-14T12:00:30Z'))
    const conn = makeConn(fetcher, { backoffMs: 60_000 })

    conn.start()
    await vi.advanceTimersByTimeAsync(0) // failure -> long backoff scheduled
    expect(conn.getSnapshot().status).toBe('reconnecting')

    conn.refreshNow()
    await vi.advanceTimersByTimeAsync(0)

    expect(conn.getSnapshot().status).toBe('connected')
    conn.stop()
  })
})

describe('LiveConnection de-duplication', () => {
  it('notifies once for a new event, then suppresses the overlap re-delivery', async () => {
    const fetcher = vi
      .fn<() => Promise<LiveUpdatesResponse>>()
      .mockResolvedValueOnce(response('2026-10-14T12:00:00Z')) // bootstrap
      .mockResolvedValueOnce(eventResponse(101, '2026-10-14T12:00:03Z')) // new event
      .mockResolvedValueOnce(eventResponse(101, '2026-10-14T12:00:03Z')) // overlap re-delivery
    const changes: string[][] = []
    const conn = makeConn(fetcher)
    conn.onChange((c) => changes.push(c.sections))

    conn.start()
    await vi.advanceTimersByTimeAsync(0) // bootstrap
    await vi.advanceTimersByTimeAsync(5000) // new event -> notify
    await vi.advanceTimersByTimeAsync(5000) // same event again -> suppressed

    expect(changes).toEqual([['events']])
    conn.stop()
  })

  it('treats a changed status_updated_at as a distinct alert-status change', async () => {
    const status = (id: number, at: string): LiveUpdatesResponse => {
      const base = response(at)
      base.counts.alerts_status = 1
      base.alerts_status = [
        {
          id,
          alert_type: 'single_account_bruteforce',
          severity: 'high',
          title: 'Brute force',
          status: 'acknowledged',
          status_updated_at: at,
          status_updated_by: 'analyst-1',
        },
      ]
      return base
    }
    const fetcher = vi
      .fn<() => Promise<LiveUpdatesResponse>>()
      .mockResolvedValueOnce(response('2026-10-14T12:00:00Z'))
      .mockResolvedValueOnce(status(7, '2026-10-14T12:00:02Z'))
      .mockResolvedValueOnce(status(7, '2026-10-14T12:00:02Z')) // same transition
      .mockResolvedValueOnce(status(7, '2026-10-14T12:00:09Z')) // new transition
    const changes: number[] = []
    const conn = makeConn(fetcher)
    conn.onChange((c) => changes.push(c.counts.alerts_status))

    conn.start()
    await vi.advanceTimersByTimeAsync(0)
    await vi.advanceTimersByTimeAsync(5000) // first transition
    await vi.advanceTimersByTimeAsync(5000) // duplicate suppressed
    await vi.advanceTimersByTimeAsync(5000) // genuine second transition

    expect(changes).toEqual([1, 1])
    conn.stop()
  })

  it('flags a truncated section so the page fully re-reads', async () => {
    const truncated = response('2026-10-14T12:00:03Z')
    truncated.truncated.events = true
    truncated.counts.events = 20
    const fetcher = vi
      .fn<() => Promise<LiveUpdatesResponse>>()
      .mockResolvedValueOnce(response('2026-10-14T12:00:00Z'))
      .mockResolvedValueOnce(truncated)
    const changes: boolean[] = []
    const conn = makeConn(fetcher)
    conn.onChange((c) => changes.push(c.mustRefresh))

    conn.start()
    await vi.advanceTimersByTimeAsync(0)
    await vi.advanceTimersByTimeAsync(5000)

    expect(changes).toEqual([true])
    conn.stop()
  })

  it('detects a blacklist deletion through a total change', async () => {
    const first = response('2026-10-14T12:00:00Z')
    first.totals = { blacklist_total: 2, blocklist_total: 2, whitelist_total: 0 }
    const second = response('2026-10-14T12:00:05Z')
    second.totals = { blacklist_total: 1, blocklist_total: 1, whitelist_total: 0 }
    const fetcher = vi
      .fn<() => Promise<LiveUpdatesResponse>>()
      .mockResolvedValueOnce(first)
      .mockResolvedValueOnce(second)
    const changes: string[][] = []
    const conn = makeConn(fetcher)
    conn.onChange((c) => changes.push(c.sections))

    conn.start()
    await vi.advanceTimersByTimeAsync(0)
    await vi.advanceTimersByTimeAsync(5000)

    expect(changes).toEqual([['blacklist']])
    conn.stop()
  })
})

