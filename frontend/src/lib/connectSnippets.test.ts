import { describe, expect, it } from 'vitest'
import { buildSnippets, resolveBaseUrl, TOKEN_PLACEHOLDER } from './connectSnippets'

const input = { baseUrl: 'https://bfg.example.com', name: 'shop', domain: 'shop.example.com', service: 'web' }

describe('connect snippets', () => {
  it('uses the placeholder when the token is not known', () => {
    const text = buildSnippets(input).map((s) => s.code).join('\n')
    expect(text).toContain(TOKEN_PLACEHOLDER)
    expect(text).toContain('"source":"shop"')
  })

  it('embeds the real token when it is shown once', () => {
    const text = buildSnippets({ ...input, token: 'bfg_abc' }).map((s) => s.code).join('\n')
    expect(text).toContain('Bearer bfg_abc')
    expect(text).not.toContain(TOKEN_PLACEHOLDER)
  })

  it('resolves the base URL without a trailing slash', () => {
    expect(resolveBaseUrl('', 'http://localhost:8080/')).toBe('http://localhost:8080')
    expect(resolveBaseUrl('https://api.example.com/', 'http://x')).toBe('https://api.example.com')
  })
})
