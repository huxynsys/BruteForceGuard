import { BrowserRouter, Routes, Route } from 'react-router-dom'
import Layout from './components/layout/Layout'
import DashboardPage from './pages/DashboardPage'
import Events from './pages/Events'
import Alerts from './pages/Alerts'
import AlertDetailPage from './pages/AlertDetail'
import Sessions from './pages/Sessions'
import SessionDetailPage from './pages/SessionDetail'
import Analytics from './pages/Analytics'
import Settings from './pages/Settings'
import IPManagementPage from './pages/IPManagement'
import AuditLog from './pages/AuditLog'
import SystemStatus from './pages/SystemStatus'
import Login from './pages/Login'
import Help from './pages/Help'
import ProtectedSystems from './pages/ProtectedSystems'
import AuthGate from './components/layout/AuthGate'

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route element={<AuthGate />}>
          <Route element={<Layout />}>
            <Route path="/" element={<DashboardPage />} />
            <Route path="/events" element={<Events />} />
            <Route path="/alerts" element={<Alerts />} />
            <Route path="/alerts/:id" element={<AlertDetailPage />} />
            <Route path="/sessions" element={<Sessions />} />
            <Route path="/sessions/:id" element={<SessionDetailPage />} />
            <Route path="/analytics" element={<Analytics />} />
            <Route path="/ip-management" element={<IPManagementPage />} />
            <Route path="/systems" element={<ProtectedSystems />} />
            <Route path="/audit" element={<AuditLog />} />
            <Route path="/status" element={<SystemStatus />} />
            <Route path="/help" element={<Help />} />
            <Route path="/settings" element={<Settings />} />
          </Route>
        </Route>
      </Routes>
    </BrowserRouter>
  )
}
