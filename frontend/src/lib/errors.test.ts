import { AxiosError, AxiosHeaders } from 'axios'
import { describe, expect, it } from 'vitest'
import { describeError } from './errors'

function http(status: number, data: unknown = {}, headers: Record<string, string> = {}) {
  const err = new AxiosError('Request failed with status code ' + status)
  err.response = {
    status,
    data,
    statusText: '',
    headers: new AxiosHeaders(headers),
    config: { headers: new AxiosHeaders() },
  }
  return err
}

describe('describeError', () => {
  it('explains an unreachable server instead of "Network Error"', () => {
    const err = new AxiosError('Network Error', 'ERR_NETWORK')
    expect(describeError(err)).toMatch(/Can't reach the server/)
  })
  it('explains a timeout', () => {
    expect(describeError(new AxiosError('timeout', 'ECONNABORTED'))).toMatch(/too long/)
  })
  it('never shows the raw status-code text for a server error', () => {
    const message = describeError(http(500))
    expect(message).not.toMatch(/status code/)
    expect(message).toMatch(/System Status/)
  })
  it('tells the user to sign in again on 401', () => {
    expect(describeError(http(401))).toMatch(/Sign in again/)
  })
  it('keeps a useful server detail for 403 and 409', () => {
    expect(describeError(http(403, { detail: 'Only admins can do this.' }))).toBe('Only admins can do this.')
    expect(describeError(http(409, { detail: 'IP already blocked.' }))).toBe('IP already blocked.')
  })
  it('falls back to a safe sentence when there is no detail', () => {
    expect(describeError(http(403))).toMatch(/permission/)
  })
  it('names the offending field for validation errors', () => {
    const data = { detail: [{ loc: ['body', 'ip_address'], msg: 'not a valid IP address' }] }
    expect(describeError(http(422, data))).toBe('ip_address: not a valid IP address')
  })
  it('uses Retry-After when rate limited', () => {
    expect(describeError(http(429, {}, { 'retry-after': '30' }))).toMatch(/30 seconds/)
    expect(describeError(http(429))).toMatch(/Wait a moment/)
  })
  it('keeps messages from our own code', () => {
    expect(describeError(new Error('Could not save'))).toBe('Could not save')
  })
  it('uses the fallback for unknown values', () => {
    expect(describeError('boom', 'Fallback text')).toBe('Fallback text')
  })
})
