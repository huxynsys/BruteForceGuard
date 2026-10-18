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

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/events" element={<Events />} />
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/alerts/:id" element={<AlertDetailPage />} />
          <Route path="/sessions" element={<Sessions />} />
          <Route path="/sessions/:id" element={<SessionDetailPage />} />
          <Route path="/analytics" element={<Analytics />} />
          <Route path="/ip-management" element={<IPManagementPage />} />
          <Route path="/audit" element={<AuditLog />} />
          <Route path="/status" element={<SystemStatus />} />
          <Route path="/settings" element={<Settings />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}
