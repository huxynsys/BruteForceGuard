import { describe, expect, it } from 'vitest'
import { api } from './client'
import { exportAlertsCsv } from './alerts'

describe('exportAlertsCsv', () => {
  it('requests the export route with the active filters mapped to API names', async () => {
    let seen: { url?: string; params?: Record<string, string>; responseType?: string } = {}
    const original = api.defaults.adapter
    api.defaults.adapter = async (config) => {
      seen = { url: config.url, params: config.params, responseType: config.responseType }
      return { data: new Blob(['id']), status: 200, statusText: 'OK', headers: {}, config }
    }
    try {
      const blob = await exportAlertsCsv({ severity: 'critical', alertType: 'failed_then_success', search: ' 10.0.0.1 ' })
      expect(blob).toBeInstanceOf(Blob)
    } finally {
      api.defaults.adapter = original
    }
    expect(seen.url).toBe('/api/v1/alerts/export')
    expect(seen.responseType).toBe('blob')
    expect(seen.params).toEqual({ severity: 'critical', alert_type: 'failed_then_success', search: '10.0.0.1' })
  })
})
