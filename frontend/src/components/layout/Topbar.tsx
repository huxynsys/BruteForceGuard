import { useLocation, useNavigate } from 'react-router-dom'
import { LogOut, UserRound } from 'lucide-react'
import { logout } from '../../api/auth'
import { clearSession, getSession } from '../../lib/session'
import { pageTitleFor } from '../../lib/pageTitles'
import { useApi, POLL_INTERVAL } from '../../hooks/useApi'
import { fetchHealth } from '../../api/dashboard'
import LiveStatusIndicator from './LiveStatusIndicator'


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

  const page = pageTitleFor(location.pathname)

  const healthy = !error && data?.status === 'healthy'

  return (
    <header className="topbar">
      <div>
        <h1>{page.title}</h1>
        <div className="topbar-sub">{page.subtitle}</div>
      </div>

      <div className="topbar-status">
        {/* Status on the left, account on the right, with a divider between:
            two different jobs, so they are visibly grouped apart (Proximity). */}
        <div className="topbar-group">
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
        </div>
        {user && (
          <div className="topbar-group topbar-account">
            {/* The familiar account pattern (Jakob's law): who you are, shown as
                information, and a separate, clearly labelled Sign out. */}
            <span className="topbar-user" title={`Signed in as ${user.username} (${user.role})`}>
              <UserRound size={15} aria-hidden="true" />
              <span className="topbar-user__name">{user.username}</span>
              <span className="topbar-user__role">{user.role}</span>
            </span>
            <button className="neo-button" onClick={signOut} aria-label="Sign out">
              <LogOut size={14} aria-hidden="true" /> Sign out
            </button>
          </div>
        )}
      </div>
    </header>
  )
}
