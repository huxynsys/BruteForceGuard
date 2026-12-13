import { describe, expect, it } from 'vitest'
import { pageTitleFor } from './pageTitles'

describe('pageTitleFor', () => {
  it('returns the title for a known route', () => {
    expect(pageTitleFor('/alerts').title).toBe('Alerts')
    expect(pageTitleFor('/status').title).toBe('System Status')
  })

  it('titles alert detail pages as alerts, not sessions', () => {
    expect(pageTitleFor('/alerts/42').title).toBe('Alert Details')
  })

  it('falls back to session details for session pages', () => {
    expect(pageTitleFor('/sessions/7').title).toBe('Session Details')
  })
})
