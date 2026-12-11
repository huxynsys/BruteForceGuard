import axios from 'axios'

/**
 * Turn any thrown value into a message a person can act on (NN/g heuristic 9:
 * say what happened in plain language and what to do next, never show
 * "Request failed with status code 500").
 *
 * Plain `Error`s keep their own message: those are written by our code.
 */
function detailText(data: unknown): string | null {
  if (!data || typeof data !== 'object') return null
  const detail = (data as { detail?: unknown }).detail
  if (typeof detail === 'string' && detail.trim()) return detail.trim()
  if (Array.isArray(detail) && detail.length > 0) {
    const first = detail[0] as { loc?: unknown[]; msg?: unknown }
    const field = Array.isArray(first.loc) ? String(first.loc[first.loc.length - 1] ?? '') : ''
    const msg = typeof first.msg === 'string' ? first.msg : ''
    if (msg) return field && field !== 'body' ? `${field}: ${msg}` : msg
  }
  return null
}

export function describeError(
  err: unknown,
  fallback = 'Something went wrong. Please try again.',
): string {
  if (axios.isAxiosError(err)) {
    if (!err.response) {
      return err.code === 'ECONNABORTED' || err.code === 'ETIMEDOUT'
        ? 'The server took too long to answer. Try again in a moment.'
        : "Can't reach the server. Check your connection, then try again."
    }
    const { status, data, headers } = err.response
    const detail = detailText(data)
    if (status === 400 || status === 422) {
      return detail ?? 'The request was not accepted. Check what you entered and try again.'
    }
    if (status === 401) return 'Your session has expired. Sign in again to continue.'
    if (status === 403) return detail ?? "You don't have permission to do this."
    if (status === 404) return 'That item no longer exists. Refresh the page to see current data.'
    if (status === 409) return detail ?? 'This conflicts with existing data. Refresh and try again.'
    if (status === 429) {
      const wait = Number((headers as Record<string, unknown> | undefined)?.['retry-after'])
      return Number.isFinite(wait) && wait > 0
        ? `Too many requests. Wait ${wait} seconds and try again.`
        : 'Too many requests. Wait a moment and try again.'
    }
    if (status >= 500) {
      return 'The server had a problem. Try again in a moment. If it keeps happening, check System Status.'
    }
    return detail ?? fallback
  }
  if (err instanceof Error && err.message) return err.message
  return fallback
}
