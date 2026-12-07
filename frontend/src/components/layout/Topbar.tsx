import { useLocation, useNavigate } from 'react-router-dom'
import { LogOut } from 'lucide-react'
import { logout } from '../../api/auth'
import { clearSession, getSession } from '../../lib/session'
import { useApi, POLL_INTERVAL } from '../../hooks/useApi'
import { fetchHealth } from '../../api/dashboard'
import LiveStatusIndicator from './LiveStatusIndicator'

const PAGE_TITLES: Record<string, { title: string; subtitle: string }> = {
  '/': { title: 'Security Overview', subtitle: 'Real-time authentication threat monitoring' },
  '/events': { title: 'Authentication Events', subtitle: 'Raw authentication activity' },
  '/alerts': { title: 'Alerts', subtitle: 'Detection engine output' },
  '/sessions': { title: 'Attack Sessions', subtitle: 'Correlated attack activity' },
  '/ip-management': { title: 'IP Management', subtitle: 'Blocklist and whitelist controls' },
  '/analytics': { title: 'Analytics', subtitle: 'Visual threat analysis' },
  '/audit': { title: 'Security Audit Log', subtitle: 'Immutable trail of security-sensitive actions' },
  '/settings': { title: 'Settings', subtitle: 'Dashboard configuration' },
}

function formatTime(date: Date): string {
  return date.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

export default function Topbar() {
  const location = useLocation()
  const navigate = useNavigate()
  const user = getSession()
  async function signOut() {
    await logout()
    clearSession()
    navigate('/login', { replace: true })
  }
  const { data, error, lastUpdated } = useApi(
    fetchHealth,
    POLL_INTERVAL,
  )

  const page = PAGE_TITLES[location.pathname] ?? {
    title: 'Session Details',
    subtitle: 'Attack session forensics',
  }

  const healthy = !error && data?.status === 'healthy'

  return (
    <header className="topbar">
      <div>
        <h1>{page.title}</h1>
        <div className="topbar-sub">{page.subtitle}</div>
      </div>

      <div className="topbar-status">
        <LiveStatusIndicator />
        <div
          className={`health ${healthy ? 'ok' : 'down'}`}
          role="status"
          aria-live="polite"
        >
          <span className="dot" aria-hidden="true" />
          {healthy ? 'SYSTEM HEALTHY' : 'DISCONNECTED'}
          {lastUpdated && (
            <span className="updated">Last updated: {formatTime(lastUpdated)}</span>
          )}
        </div>
        {user && (
          <button className="neo-button" onClick={signOut} aria-label={`Sign out ${user.username}`}>
            <LogOut size={14} aria-hidden="true" /> {user.username}
          </button>
        )}
      </div>
    </header>
  )
}
