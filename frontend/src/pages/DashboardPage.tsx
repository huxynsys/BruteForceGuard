import { useApi, POLL_INTERVAL } from '../hooks/useApi'
import { useLiveRefresh } from '../hooks/useLive'
import {
  fetchAnalytics,
  fetchHealth,
  fetchReadiness,
  fetchSummary,
} from '../api/dashboard'
import { fetchAlerts } from '../api/alerts'
import Dashboard from './Dashboard'
import { ErrorState, LoadingState } from '../components/ui/States'

/**
 * Number of recent alerts the overview highlights. The full, filterable
 * alert list is the /alerts page's job.
 */
const RECENT_ALERT_LIMIT = 3

/**
 * Data-fetching wrapper for the security overview.
 *
 * Owns every request the overview needs so the presentational Dashboard stays
 * pure: posture KPIs (summary), the 24-hour trend (analytics), the newest
 * detections (alerts) and the two health probes (/health, /health/ready).
 *
 * The data panels are driven by the shared live change feed: when the feed
 * reports a relevant change the panels refetch at once, so there is no blind
 * per-panel polling. The two health probes are system checks (not part of the
 * feed), so they keep a slow independent cadence.
 */
export default function DashboardPage() {
  const summary = useApi(fetchSummary)
  const analytics = useApi(fetchAnalytics)
  const alerts = useApi(() => fetchAlerts(RECENT_ALERT_LIMIT))
  const health = useApi(fetchHealth, POLL_INTERVAL)
  const readiness = useApi(fetchReadiness, POLL_INTERVAL)

  const refreshData = () => {
    summary.refresh()
    analytics.refresh()
    alerts.refresh()
  }

  // Refetch the data panels the instant the live feed reports a change in any
  // stream the overview aggregates.
  useLiveRefresh({
    sections: ['events', 'alerts_new', 'alerts_status', 'sessions', 'blacklist'],
    onChange: refreshData,
  })

  const refreshAll = () => {
    refreshData()
    health.refresh()
    readiness.refresh()
  }

  // The KPIs are the backbone of the page: block on the first load, then keep
  // the last good data when a later poll fails so an analyst is never left
  // blind. Panel-level failures render inside their own panel.
  if (summary.loading && !summary.data) {
    return <LoadingState label="Loading security overview..." />
  }

  if (summary.error && !summary.data) {
    return <ErrorState message={summary.error} onRetry={refreshAll} />
  }

  return (
    <Dashboard
      summary={summary}
      analytics={analytics}
      alerts={alerts}
      health={health}
      readiness={readiness}
      onRefresh={refreshAll}
    />
  )
}
