import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest'
import { fetchEvents, fetchEventGroups } from './events'
import { fetchAlerts } from './alerts'
import { fetchAuditLog } from './audit'
import { blockIpAddress, fetchBlacklistEntries } from './blacklist'
import { closeSession, fetchSession, fetchSessionStats, fetchSessions } from './sessions'
import {
  fetchAnalytics,
  fetchHealth,
  fetchReadiness,
  fetchSummary,
  fetchSystemStatus,
} from './dashboard'
import { api } from './client'
import {
  alertFixture,
  analyticsFixture,
  auditLogPageFixture,
  blacklistEntryFixture,
  emptyAuditLogPageFixture,
  eventFixture,
  eventGroupsFixture,
  sessionFixture,
  notReadyFixture,
  readinessFixture,
  summaryFixture,
  systemStatusFixture,
} from '../test/fixtures'

// API-layer tests: verify each client function hits the right endpoint
// with the right parameters and unwraps response.data.

describe('api layer', () => {
  let get: ReturnType<typeof vi.spyOn>
  let post: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    get = vi.spyOn(api, 'get').mockResolvedValue({ data: [] })
    post = vi.spyOn(api, 'post').mockResolvedValue({ data: {} })
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('fetchEvents requests /api/v1/events/ with limit param', async () => {
    get.mockResolvedValue({ data: [eventFixture] })

    const events = await fetchEvents(50)

    expect(get).toHaveBeenCalledWith('/api/v1/events/', { params: { limit: 50 } })
    expect(events).toEqual([eventFixture])
  })

  it('fetchAlerts defaults to limit 100', async () => {
    get.mockResolvedValue({ data: [alertFixture] })

    const alerts = await fetchAlerts()

    expect(get).toHaveBeenCalledWith('/api/v1/alerts/', { params: { limit: 100 } })
    expect(alerts).toHaveLength(1)
  })

  it('fetchSessions passes status filter only when provided', async () => {
    await fetchSessions('active')
    expect(get).toHaveBeenCalledWith('/api/v1/attack-sessions/', {
      params: { status: 'active' },
    })

    await fetchSessions()
    expect(get).toHaveBeenCalledWith('/api/v1/attack-sessions/', {
      params: undefined,
    })
  })

  it('fetchSession requests a single session by id', async () => {
    get.mockResolvedValue({ data: sessionFixture })

    const session = await fetchSession(41)

    expect(get).toHaveBeenCalledWith('/api/v1/attack-sessions/41')
    expect(session.id).toBe(41)
  })

  it('closeSession POSTs to the close endpoint', async () => {
    post.mockResolvedValue({ data: { ...sessionFixture, status: 'closed' } })

    const closed = await closeSession(41)

    expect(post).toHaveBeenCalledWith('/api/v1/attack-sessions/41/close')
    expect(closed.status).toBe('closed')
  })

  it('fetchSessionStats hits the stats endpoint', async () => {
    const stats = {
      active_sessions: 4,
      total_events: 30,
      unique_source_ips: 37,
      unique_usernames: 18,
    }
    get.mockResolvedValue({ data: stats })

    expect(await fetchSessionStats()).toEqual(stats)
    expect(get).toHaveBeenCalledWith('/api/v1/attack-sessions/stats/active')
  })

  it('fetchSummary hits the dashboard summary endpoint', async () => {
    get.mockResolvedValue({ data: summaryFixture })

    const summary = await fetchSummary()

    expect(get).toHaveBeenCalledWith('/api/v1/dashboard/summary')
    expect(summary.total_events).toBe(1247)
  })

  it('fetchAnalytics hits the dashboard analytics endpoint', async () => {
    get.mockResolvedValue({ data: analyticsFixture })

    const analytics = await fetchAnalytics()

    expect(get).toHaveBeenCalledWith('/api/v1/dashboard/analytics')
    expect(analytics.top_ips[0].value).toBe('192.168.1.44')
  })

  it('fetchHealth hits /health', async () => {
    get.mockResolvedValue({ data: { status: 'healthy', service: 'bruteforceguard-api', version: '0.5.0' } })

    const health = await fetchHealth()

    expect(get).toHaveBeenCalledWith('/health')
    expect(health.status).toBe('healthy')
  })

  it('fetchSystemStatus hits the authenticated /health/status surface', async () => {
    get.mockResolvedValue({ data: systemStatusFixture })

    expect(await fetchSystemStatus()).toEqual(systemStatusFixture)
    expect(get).toHaveBeenCalledWith('/health/status')
  })

  it('fetchReadiness hits /health/ready and keeps a 503 body as data', async () => {
    get.mockResolvedValue({ data: readinessFixture })

    const ready = await fetchReadiness()

    expect(get).toHaveBeenCalledWith('/health/ready')
    expect(ready.checks.database).toBe('ok')

    // A 503 is a real answer ("not_ready"), not a transport failure: the
    // probe body still describes which dependency failed.
    get.mockRejectedValue({
      isAxiosError: true,
      response: { status: 503, data: notReadyFixture },
    })

    const notReady = await fetchReadiness()

    expect(notReady.status).toBe('not_ready')
    expect(notReady.checks.database).toBe('error')
  })

  it('fetchEventGroups hits /api/v1/events/groups with paging and sort params', async () => {
    get.mockResolvedValue({ data: eventGroupsFixture })

    const page = await fetchEventGroups({
      search: '10.0.0',
      result: 'failure',
      sort: 'events',
      skip: 20,
      limit: 20,
      events_limit: 50,
    })

    expect(get).toHaveBeenCalledWith('/api/v1/events/groups', {
      params: {
        search: '10.0.0',
        result: 'failure',
        sort: 'events',
        skip: 20,
        limit: 20,
        events_limit: 50,
      },
    })
    expect(page.items).toHaveLength(1)
    expect(page.total).toBe(1)
  })

  it('fetchBlacklistEntries lists the stored entries with a bounded limit', async () => {
    get.mockResolvedValue({ data: [blacklistEntryFixture] })

    const entries = await fetchBlacklistEntries()

    expect(get).toHaveBeenCalledWith('/api/v1/blacklist/', {
      params: { limit: 100 },
    })
    expect(entries).toHaveLength(1)
    expect(entries[0].entry_type).toBe('SINGLE')
  })

  it('blockIpAddress POSTs a SINGLE blacklist entry for the IP', async () => {
    post.mockResolvedValue({ data: blacklistEntryFixture })

    const entry = await blockIpAddress('192.168.1.44', 'Blocked from alert #1')

    expect(post).toHaveBeenCalledWith('/api/v1/blacklist/', {
      entry_type: 'SINGLE',
      ip_address: '192.168.1.44',
      description: 'Blocked from alert #1',
    })
    expect(entry.id).toBe(9)
  })

  it('blockIpAddress omits a blank description', async () => {
    post.mockResolvedValue({ data: blacklistEntryFixture })

    await blockIpAddress('192.168.1.44', '   ')

    expect(post).toHaveBeenCalledWith('/api/v1/blacklist/', {
      entry_type: 'SINGLE',
      ip_address: '192.168.1.44',
    })
  })

  it('fetchAuditLog passes every filter, page bound and unwraps the page', async () => {
    get.mockResolvedValue({ data: auditLogPageFixture })

    const page = await fetchAuditLog({
      action: 'auth.failed',
      user: 'analyst-1',
      result: 'denied',
      since: '2026-09-08T00:00:00.000Z',
      until: '2026-09-09T00:00:00.000Z',
      skip: 25,
      limit: 25,
    })

    expect(get).toHaveBeenCalledWith('/api/v1/audit/', {
      params: {
        action: 'auth.failed',
        user: 'analyst-1',
        result: 'denied',
        since: '2026-09-08T00:00:00.000Z',
        until: '2026-09-09T00:00:00.000Z',
        skip: 25,
        limit: 25,
      },
    })
    expect(page.items[0].action).toBe('alert.status_change')
    expect(page.total).toBe(3)
  })

  it('fetchAuditLog omits blank filters so the backend sees no constraint', async () => {
    get.mockResolvedValue({ data: emptyAuditLogPageFixture })

    const page = await fetchAuditLog({ action: '   ', user: '', result: '', limit: 25 })

    expect(get).toHaveBeenCalledWith('/api/v1/audit/', { params: { limit: 25 } })
    expect(page.items).toHaveLength(0)
  })

  it('fetchAuditLog explains a rejected or unconfigured audit read', async () => {
    // Roless / analyst token: the API answers 403.
    get.mockRejectedValue({ isAxiosError: true, response: { status: 403 } })
    await expect(fetchAuditLog()).rejects.toThrow(/admin role/)

    // No ALERT_TRIAGE_API_TOKENS configured: fail closed with 503.
    get.mockRejectedValue({ isAxiosError: true, response: { status: 503 } })
    await expect(fetchAuditLog()).rejects.toThrow(/not configured/)
  })

  it('propagates request failures so callers can render error states', async () => {
    get.mockRejectedValue(new Error('Network Error'))

    await expect(fetchEvents()).rejects.toThrow('Network Error')
  })
})
