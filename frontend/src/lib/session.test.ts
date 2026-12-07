import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  clearSession,
  getRole,
  getSession,
  getToken,
  isExpired,
  saveSession,
  subscribe,
  type Session,
} from './session'

const FUTURE = new Date(Date.now() + 3_600_000).toISOString()
const PAST = new Date(Date.now() - 1000).toISOString()

const make = (over: Partial<Session> = {}): Session => ({
  token: 'tok',
  username: 'admin',
  role: 'admin',
  expiresAt: FUTURE,
  ...over,
})

describe('session store', () => {
  beforeEach(() => sessionStorage.clear())

  it('returns null when nothing is stored', () => {
    expect(getSession()).toBeNull()
    expect(getToken()).toBeNull()
  })

  it('saves and reads a session', () => {
    saveSession(make())
    expect(getSession()?.username).toBe('admin')
    expect(getToken()).toBe('tok')
    expect(getRole()).toBe('admin')
  })

  it('drops an expired session and clears storage', () => {
    saveSession(make({ expiresAt: PAST }))
    expect(getSession()).toBeNull()
    expect(sessionStorage.getItem('bfg.session')).toBeNull()
  })

  it('treats malformed or wrong-shape data as logged out', () => {
    sessionStorage.setItem('bfg.session', '{not json')
    expect(getSession()).toBeNull()
    sessionStorage.setItem('bfg.session', JSON.stringify({ token: 'x', role: 'root' }))
    expect(getSession()).toBeNull()
  })

  it('defaults to the least-privileged role when logged out', () => {
    expect(getRole()).toBe('analyst')
  })

  it('detects expiry, including an unparsable date', () => {
    expect(isExpired(make({ expiresAt: PAST }))).toBe(true)
    expect(isExpired(make({ expiresAt: 'nope' }))).toBe(true)
    expect(isExpired(make())).toBe(false)
  })

  it('notifies subscribers on save and clear, and stops after unsubscribe', () => {
    const fn = vi.fn()
    const off = subscribe(fn)
    saveSession(make())
    clearSession()
    expect(fn).toHaveBeenCalledTimes(2)
    off()
    saveSession(make())
    expect(fn).toHaveBeenCalledTimes(2)
  })
})
