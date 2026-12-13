import { api } from './client'
import type { Session } from '../lib/session'

/** Login API client (`POST /api/v1/auth/login`, `POST /api/v1/auth/logout`). */

interface LoginResponse {
  access_token: string
  expires_at: string
  user: { username: string; role: 'admin' | 'analyst' }
}

function statusOf(err: unknown): number | undefined {
  if (err && typeof err === 'object' && 'response' in err) {
    return (err as { response?: { status?: number } }).response?.status
  }
  return undefined
}

function retryAfterOf(err: unknown): number | undefined {
  const headers = (err as { response?: { headers?: Record<string, unknown> } })
    ?.response?.headers
  const value = Number(headers?.['retry-after'])
  return Number.isFinite(value) && value > 0 ? value : undefined
}

/** Turn a failed login into a message safe to show on the form. */
export function mapLoginError(err: unknown): Error {
  const status = statusOf(err)
  if (status === 401) return new Error('Invalid username or password.')
  if (status === 429) {
    const wait = retryAfterOf(err)
    return new Error(
      wait
        ? `Too many failed attempts. Try again in ${wait} seconds.`
        : 'Too many failed attempts. Try again later.',
    )
  }
  if (status === undefined) {
    return new Error('Cannot reach the server. Check your connection.')
  }
  return new Error('Login failed. Please try again.')
}

export async function login(
  username: string,
  password: string,
): Promise<Session> {
  try {
    const { data } = await api.post<LoginResponse>('/api/v1/auth/login', {
      username,
      password,
    })
    return {
      token: data.access_token,
      username: data.user.username,
      role: data.user.role,
      expiresAt: data.expires_at,
    }
  } catch (err) {
    throw mapLoginError(err)
  }
}

/** Best effort: the local session is cleared even if the server call fails. */
export async function logout(): Promise<void> {
  try {
    await api.post('/api/v1/auth/logout')
  } catch {
    // the token may already be expired or revoked
  }
}
