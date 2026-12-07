import { useSyncExternalStore } from 'react'
import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { getToken, subscribe } from '../../lib/session'

/** Renders the nested routes only for a logged-in user; otherwise goes to /login. */
export default function AuthGate() {
  // The token string is a stable snapshot (the parsed session object is not).
  const token = useSyncExternalStore(subscribe, getToken, () => null)
  const location = useLocation()
  if (!token) {
    const from = location.pathname + location.search
    return <Navigate to="/login" replace state={{ from }} />
  }
  return <Outlet />
}
