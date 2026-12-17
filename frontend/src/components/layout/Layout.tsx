import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import {
  LayoutDashboard,
  ScrollText,
  ShieldAlert,
  Network,
  ChartLine,
  Settings as SettingsIcon,
  ShieldCheck,
  LifeBuoy,
  Shield,
  History,
  CircleHelp,
  Server,
} from 'lucide-react'
import Topbar from './Topbar'
import { liveConnection } from '../../lib/liveConnection'
import { pageTitleFor } from '../../lib/pageTitles'
import { createShortcutHandler } from '../../lib/shortcuts'
import ShortcutsDialog from './ShortcutsDialog'
import { getRole } from '../../lib/session'

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/events', label: 'Events', icon: ScrollText },
  { to: '/alerts', label: 'Alerts', icon: ShieldAlert },
  { to: '/sessions', label: 'Attack Sessions', icon: Network },
  { to: '/ip-management', label: 'IP Management', icon: Shield },
  { to: '/analytics', label: 'Analytics', icon: ChartLine },
]

export default function Layout() {
  const location = useLocation()
  const navigate = useNavigate()
  const [helpOpen, setHelpOpen] = useState(false)

  // The browser tab names the page (heuristic 1: always say where you are).
  useEffect(() => {
    document.title = `${pageTitleFor(location.pathname).title} · BruteForceGuard`
  }, [location.pathname])

  // Keyboard shortcuts (heuristic 7). Off while typing; see lib/shortcuts.
  useEffect(() => {
    const onKeyDown = createShortcutHandler({
      navigate,
      openHelp: () => setHelpOpen(true),
      focusSearch: () => {
        const box = document.querySelector<HTMLInputElement>('input[type="search"]')
        if (!box) return false
        box.focus()
        box.select()
        return true
      },
    })
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [navigate])

  // Start the single shared live-feed poll loop for the whole app; stop it on
  // unmount so no timer or listener leaks. Pages subscribe to its changes.
  useEffect(() => {
    liveConnection.start()
    return () => liveConnection.stop()
  }, [])

  return (
    <div className="app">
      <nav className="sidebar" aria-label="Main navigation">
        <div className="brand">
          <span className="brand-mark"><ShieldCheck size={19} aria-hidden="true" /></span>
          <span><strong>BruteForceGuard</strong><small>Threat operations</small></span>
        </div>

        <div className="nav-group-label">Monitor</div>
        {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            className={({ isActive }) =>
              `nav-link${isActive ? ' active' : ''}`
            }
          >
            <Icon size={17} aria-hidden="true" />
            {label}
          </NavLink>
        ))}

        <div className="sidebar-separator" role="presentation" />

        <div className="nav-group-label">Workspace</div>

        {getRole() === 'admin' && (
          <NavLink
            to="/systems"
            className={({ isActive }) =>
              `nav-link${isActive ? ' active' : ''}`
            }
          >
            <Server size={17} aria-hidden="true" />
            Protected Systems
          </NavLink>
        )}
        <NavLink
          to="/audit"
          className={({ isActive }) =>
            `nav-link${isActive ? ' active' : ''}`
          }
        >
          <History size={17} aria-hidden="true" />
          Audit Log
        </NavLink>

        <NavLink
          to="/settings"
          className={({ isActive }) =>
            `nav-link${isActive ? ' active' : ''}`
          }
        >
          <SettingsIcon size={17} aria-hidden="true" />
          Settings
        </NavLink>
        <NavLink
          to="/help"
          className={({ isActive }) =>
            `nav-link${isActive ? ' active' : ''}`
          }
        >
          <CircleHelp size={17} aria-hidden="true" />
          Help
        </NavLink>

        <div className="sidebar-footer">
          <div className="sidebar-footer-icon"><LifeBuoy size={15} aria-hidden="true" /></div>
          <div><strong>Protection active</strong><span>All collectors online</span></div>
          <span className="status-pulse" aria-label="Online" />
        </div>
      </nav>

      <main className="main">
        <Topbar />
        {/* One padded column for every page: children stack with a fixed gap
            instead of each getting its own page padding. */}
        <div className="page-content">
          <Outlet />
        </div>
      </main>

      {helpOpen && <ShortcutsDialog onClose={() => setHelpOpen(false)} />}
      <nav className="mobile-nav" aria-label="Mobile navigation">
        {NAV_ITEMS.slice(0, 5).map(({ to, label, icon: Icon, end }) => (
          <NavLink key={to} to={to} end={end} className={({ isActive }) => `mobile-nav__item${isActive ? ' active' : ''}`}>
            <Icon size={17} aria-hidden="true" />
            <span>{label === 'Attack Sessions' ? 'Sessions' : label === 'IP Management' ? 'IP Rules' : label}</span>
          </NavLink>
        ))}
      </nav>
    </div>
  )
}
