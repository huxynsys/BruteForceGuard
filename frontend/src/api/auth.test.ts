import { describe, expect, it } from 'vitest'
import { mapLoginError } from './auth'

const http = (status: number, headers: Record<string, string> = {}) => ({
  response: { status, headers },
})

describe('mapLoginError', () => {
  it('maps 401 to a generic credentials message', () => {
    expect(mapLoginError(http(401)).message).toBe('Invalid username or password.')
  })

  it('includes the wait time for 429 when Retry-After is present', () => {
    expect(mapLoginError(http(429, { 'retry-after': '30' })).message).toContain('30 seconds')
  })

  it('handles 429 without Retry-After', () => {
    expect(mapLoginError(http(429)).message).toContain('Try again later')
  })

  it('reports an unreachable server when there is no response', () => {
    expect(mapLoginError(new Error('Network Error')).message).toContain('Cannot reach')
  })

  it('uses a generic message for other statuses', () => {
    expect(mapLoginError(http(500)).message).toBe('Login failed. Please try again.')
  })
})
