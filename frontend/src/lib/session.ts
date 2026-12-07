// Login session store. The token lives in sessionStorage (cleared when the tab
// closes) and never in the build, so no secret ships in the browser bundle.

export type Role = 'admin' | 'analyst'

export interface Session {
  token: string
  username: string
  role: Role
  /** ISO timestamp from the server; the session is dead after this. */
  expiresAt: string
}

const KEY = 'bfg.session'
const listeners = new Set<() => void>()

function notify(): void {
  listeners.forEach((fn) => fn())
}

function isValid(value: unknown): value is Session {
  if (!value || typeof value !== 'object') return false
  const s = value as Record<string, unknown>
  return (
    typeof s.token === 'string' &&
    s.token.length > 0 &&
    typeof s.username === 'string' &&
    (s.role === 'admin' || s.role === 'analyst') &&
    typeof s.expiresAt === 'string'
  )
}

export function isExpired(session: Session, now: number = Date.now()): boolean {
  const expires = Date.parse(session.expiresAt)
  return Number.isNaN(expires) || expires <= now
}

/** Current session, or null when absent, malformed or expired. */
export function getSession(now: number = Date.now()): Session | null {
  let raw: string | null = null
  try {
    raw = sessionStorage.getItem(KEY)
  } catch {
    return null
  }
  if (!raw) return null
  try {
    const parsed: unknown = JSON.parse(raw)
    if (isValid(parsed) && !isExpired(parsed, now)) return parsed
  } catch {
    // fall through: malformed JSON is treated as no session
  }
  clearSession()
  return null
}

export function saveSession(session: Session): void {
  sessionStorage.setItem(KEY, JSON.stringify(session))
  notify()
}

export function clearSession(): void {
  try {
    sessionStorage.removeItem(KEY)
  } catch {
    // storage unavailable: nothing to clear
  }
  notify()
}

export function getToken(): string | null {
  return getSession()?.token ?? null
}

/** Role of the logged-in user; analyst (least privilege) when logged out. */
export function getRole(): Role {
  return getSession()?.role ?? 'analyst'
}

/** For useSyncExternalStore: call `fn` whenever the session changes. */
export function subscribe(fn: () => void): () => void {
  listeners.add(fn)
  return () => {
    listeners.delete(fn)
  }
}
