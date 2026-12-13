import { Link } from 'react-router-dom'
import type { Alert, AlertStatus } from '../../types'
import { detectionLabel } from '../../lib/detectionLabels'
import { canTransition, failedAttempts, isClosedStatus, type TriageRole } from '../../lib/alerts'
import { TRIAGE_ROLE } from '../../api/client'
import { getSession } from '../../lib/session'
import { formatDateTime } from '../../lib/format'
import { SeverityBadge, StatusBadge } from '../ui/Cards'

interface AlertTableProps {
  alerts: Alert[]
  /** Persist a triage transition; the page owns the API call. */
  onStatusChange: (alert: Alert, status: AlertStatus) => void
  /** Alert currently being updated (its actions are disabled). */
  pendingId?: number | null
  /** Alert whose details panel is open (its row is highlighted). */
  selectedId?: number | null
  /** Select an alert; the page opens the details side panel. */
  onSelect?: (alert: Alert) => void
  /**
   * Role the UI may offer admin-only transitions for. Defaults to the role the
   * triage token is configured with; the backend re-validates every write.
   */
  role?: TriageRole
}
/**
 * Detailed alert work queue.
 *
 * Selecting a row - clicking anywhere on it or activating the detection-type
 * button in its first cell - opens the alert details side panel owned by the
 * page.  The explicit "View details" link still navigates to the full alert
 * page, and triage actions report through `onStatusChange` so the page owns the
 * API persistence.
 */
export default function AlertTable({
  alerts,
  onStatusChange,
  pendingId = null,
  selectedId = null,
  onSelect,
  role = getSession()?.role ?? TRIAGE_ROLE,
}: AlertTableProps) {
  return (
    <div className="table-wrap">
      <table className="data">
        <thead>
          <tr>
            <th scope="col">Timestamp</th>
            <th scope="col">Severity</th>
            <th scope="col">Detection Type</th>
            <th scope="col">Source IP</th>
            <th scope="col">Username</th>
            <th scope="col">Failed Attempts</th>
            <th scope="col">Status</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((alert) => {
            const attempts = failedAttempts(alert)
            const busy = pendingId === alert.id
            const selected = selectedId === alert.id
            const canAcknowledge = canTransition(
              alert.status,
              'acknowledged',
              role,
            )
            const canResolve = canTransition(alert.status, 'resolved', role)
            const canReopen = canTransition(alert.status, 'open', role)
            // A closed alert has one sensible next step: reopen it (admins only).
            // Active alerts get acknowledge / resolve / back-to-open as allowed.
            const closed = isClosedStatus(alert.status)
            const showAcknowledge = canAcknowledge && !closed
            const showResolve = canResolve && !closed

            return (
              <tr
                key={alert.id}
                className={`clickable${selected ? ' is-selected' : ''}`}
                onClick={() => onSelect?.(alert)}
              >
                <td className="mono" title={alert.created_at}>
                  {formatDateTime(alert.created_at)}
                </td>
                <td>
                  <SeverityBadge severity={alert.severity} />
                </td>
                <td className="strong">
                  <button
                    type="button"
                    className="alert-row__toggle"
                    aria-expanded={selected}
                    aria-label={`Open details for alert ${alert.id}`}
                    onClick={(event) => {
                      event.stopPropagation()
                      onSelect?.(alert)
                    }}
                  >
                    {detectionLabel(alert.alert_type)}{' '}
                    <span
                      className="mono"
                      style={{ color: 'var(--text-muted)' }}
                    >
                      #{alert.id}
                    </span>
                  </button>
                </td>
                <td className="mono">{alert.source_ip ?? '—'}</td>
                <td className="mono">{alert.username ?? '—'}</td>
                <td className="mono">{attempts ?? '—'}</td>
                <td>
                  <StatusBadge status={alert.status} />
                </td>
                <td>
                  <div
                    className="row-actions"
                    onClick={(event) => event.stopPropagation()}
                  >
                    <Link
                      className="neo-button neo-button--sm"
                      to={`/alerts/${alert.id}`}
                      aria-label={`View details for alert ${alert.id}`}
                    >
                      View details
                    </Link>
                    {/* Only the moves that are valid for this alert's status are
                        offered (Hick's law). The likely next step is filled in so
                        the eye lands on it first. */}
                    {showAcknowledge && (
                      <button
                        type="button"
                        className="neo-button neo-button--sm neo-button--primary"
                        disabled={busy}
                        aria-busy={busy}
                        aria-label={`Acknowledge alert ${alert.id}`}
                        onClick={() => onStatusChange(alert, 'acknowledged')}
                      >
                        Acknowledge
                      </button>
                    )}
                    {showResolve && (
                      <button
                        type="button"
                        className={`neo-button neo-button--sm${showAcknowledge ? '' : ' neo-button--primary'}`}
                        disabled={busy}
                        aria-busy={busy}
                        aria-label={`Resolve alert ${alert.id}`}
                        onClick={() => onStatusChange(alert, 'resolved')}
                      >
                        Resolve
                      </button>
                    )}
                    {canReopen && (
                      <button
                        type="button"
                        className={`neo-button neo-button--sm${closed ? ' neo-button--primary' : ''}`}
                        disabled={busy}
                        aria-busy={busy}
                        aria-label={`Reopen alert ${alert.id}`}
                        onClick={() => onStatusChange(alert, 'open')}
                      >
                        Reopen
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
