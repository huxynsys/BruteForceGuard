import { describe, expect, it } from 'vitest'
import { isValidIp } from './ip'

describe('isValidIp', () => {
  it.each(['203.0.113.10', '0.0.0.0', '255.255.255.255', '::1', '2001:db8::1', 'fe80::1ff:fe23:4567:890a'])(
    'accepts %s',
    (ip) => expect(isValidIp(ip)).toBe(true),
  )
  it.each(['', '  ', '256.1.1.1', '1.2.3', '1.2.3.4.5', 'abc', '203.0.113.10/24', 'http://1.2.3.4', ':::', '12345::1'])(
    'rejects %j',
    (ip) => expect(isValidIp(ip)).toBe(false),
  )
  it('ignores surrounding spaces', () => expect(isValidIp(' 10.0.0.1 ')).toBe(true))
})
