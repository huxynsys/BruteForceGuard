import type { ReactNode } from 'react'
import {
  Activity,
  Bell,
  Database,
  Inbox,
  Radio,
  RefreshCw,
  Server,
  ShieldCheck,
} from 'lucide-react'
import { useApi, POLL_INTERVAL } from '../hooks/useApi'
import { fetchHealth, fetchReadiness, fetchSystemStatus } from '../api/dashboard'
import { API_BASE_URL } from '../api/client'
import { useLiveStatus } from '../hooks/useLive'
import type { LiveStatus } from '../lib/liveConnection'
import { ErrorState, LoadingState } from '../components/ui/States'
import { formatTime, timeAgo } from '../lib/format'
import type { SubsystemHealth, SubsystemStatus } from '../types'

/**
 * System Status — the dedicated health surface (`/status`).
 *
 * Every subsystem row renders the backend's tri-state verdict verbatim
 * (`GET /health/status`); this page never invents health of its own. Two
 * genuinely different questions are answered separately below: *liveness*
 * (is the process running — public `GET /health`) and *readiness* (can it
 * actually serve traffic — public `GET /health/ready`). The real-time row
 * additionally reports what *this browser* observes through the shared
 * live-connection store, so both halves of the connection are real signals.
 */

type PillTone = 'ok' | 'degraded' | 'error' | 'unknown'

const SUBSYSTEM_PILL: Record<SubsystemHealth, PillTone> = {
  HEALTHY: 'ok',
  DEGRADED: 'degraded',
  UNAVAILABLE: 'error',
}

const OVERALL_SUMMARY: Record<SubsystemHealth, string> = {
  HEALTHY: 'All required subsystems operational',
  DEGRADED: 'Degraded — at least one required subsystem is impaired',
  UNAVAILABLE: 'Unavailable — a required subsystem cannot serve traffic',
}

/** Fixed render order for the six subsystems of the status contract. */
const SUBSYSTEM_ORDER: { key: string; icon: ReactNode; role: string }[] = [
  {
    key: 'backend_api',
    icon: <Server size={15} aria-hidden="true" />,
    role: 'HTTP API for the dashboard and collectors',
  },
  {
    key: 'database',
    icon: <Database size={15} aria-hidden="true" />,
    role: 'PostgreSQL — events, alerts, sessions',
  },
  {
    key: 'detection_engine',
    icon: <ShieldCheck size={15} aria-hidden="true" />,
    role: 'Rule evaluation on every ingested event',
  },
  {
    key: 'event_collector',
    icon: <Inbox size={15} aria-hidden="true" />,
    role: 'Authentication events arriving at the API',
  },
  {
    key: 'realtime_connection',
    icon: <Radio size={15} aria-hidden="true" />,
    role: 'Cursor-based live change feed',
  },
  {
    key: 'notifications',
    icon: <Bell size={15} aria-hidden="true" />,
    role: 'Optional alerting integrations — not present in this deployment',
  },
]

/** What this browser's shared poll loop currently reports (real state). */
const LIVE_CLIENT_LABEL: Record<LiveStatus, string> = {
  idle: 'poll loop not started',
  connecting: 'connecting',
  connected: 'receiving updates',
  reconnecting: 'reconnecting',
  error: 'disconnected',
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="row spread" style={{ padding: '8px 0' }}>
      <span style={{ color: 'var(--text-secondary)' }}>{label}</span>
      <span className="mono">{value}</span>
    </div>
  )
}

function SubsystemRow({
  subsystem,
  icon,
  role,
  clientNote,
}: {
  subsystem: SubsystemStatus
  icon: ReactNode
  role: string
  clientNote?: string
}) {
  return (
    <li className="status-row">
      <span className="status-row__icon" aria-hidden="true">
        {icon}
      </span>
      <div className="status-row__body">
        <span className="status-row__name">{subsystem.name}</span>
        <span className="status-row__detail">
          {role}
          {subsystem.details ? ` · ${subsystem.details}` : ''}
        </span>
        {clientNote && (
          <span className="status-row__detail">This browser: {clientNote}</span>
        )}
      </div>
      <span className={`status-pill status-pill--${SUBSYSTEM_PILL[subsystem.status]}`}>
        {subsystem.status}
      </span>
    </li>
  )
}

function ProbeRow({
  name,
  icon,
  label,
  tone,
  detail,
}: {
  name: string
  icon: ReactNode
  label: string
  tone: PillTone
  detail: string
}) {
  return (
    <li className="status-row">
      <span className="status-row__icon" aria-hidden="true">
        {icon}
      </span>
      <div className="status-row__body">
        <span className="status-row__name">{name}</span>
        <span className="status-row__detail">{detail}</span>
      </div>
      <span className={`status-pill status-pill--${tone}`}>{label}</span>
    </li>
  )
}

function LegendItem({
  tone,
  label,
  meaning,
}: {
  tone: PillTone
  label: string
  meaning: string
}) {
  return (
    <span className="status-legend__item">
      <span className={`status-pill status-pill--${tone}`}>{label}</span>
      {meaning}
    </span>
  )
}

function MetricRow({
  label,
  value,
  hint,
}: {
  label: string
  value: string
  hint?: string
}) {
  return (
    <div className="row spread" style={{ padding: '8px 0' }}>
      <span style={{ color: 'var(--text-secondary)' }}>{label}</span>
      <span className="mono" title={hint}>
        {value}
      </span>
    </div>
  )
}

export default function SystemStatus() {
  const status = useApi(fetchSystemStatus, POLL_INTERVAL)
  const health = useApi(fetchHealth, POLL_INTERVAL)
  const readiness = useApi(fetchReadiness, POLL_INTERVAL)
  const live = useLiveStatus()

  const recheck = () => {
    status.refresh()
    health.refresh()
    readiness.refresh()
  }

  if (status.loading && !status.data) {
    return <LoadingState label="Loading system status..." />
  }
  if (!status.data) {
    return (
      <ErrorState
        message={status.error ?? 'System status unavailable'}
        onRetry={status.refresh}
      />
    )
  }

  const data = status.data
  const { metrics } = data

  // Liveness: is the process running? This probe never touches the database.
  const livenessOk = health.data?.status === 'healthy'
  const livenessTone: PillTone = health.error
    ? 'error'
    : health.data
      ? livenessOk
        ? 'ok'
        : 'error'
      : 'unknown'
  const livenessLabel = health.error
    ? 'UNREACHABLE'
    : health.data
      ? livenessOk
        ? 'ALIVE'
        : 'DOWN'
      : 'PROBING'
  const livenessDetail = health.error
    ? health.error
    : health.data
      ? 'Process running — GET /health never touches the database'
      : 'Awaiting first probe'

  // Readiness: can it actually serve traffic (configuration + database)?
  const ready = readiness.data?.status === 'ready'
  const readinessTone: PillTone = readiness.error
    ? 'error'
    : readiness.data
      ? ready
        ? 'ok'
        : 'error'
      : 'unknown'
  const readinessLabel = readiness.error
    ? 'UNREACHABLE'
    : readiness.data
      ? ready
        ? 'READY'
        : 'NOT READY'
      : 'PROBING'
  const failedChecks =
    readiness.data && !ready
      ? Object.entries(readiness.data.checks)
          .filter(([, verdict]) => verdict !== 'ok')
          .map(([name]) => name)
          .join(', ')
      : null
  const readinessDetail = readiness.error
    ? readiness.error
    : readiness.data
      ? ready
        ? 'Configuration valid · database answering queries'
        : `Failing: ${failedChecks ?? 'unknown check'}${
            readiness.data.detail ? ` — ${readiness.data.detail}` : ''
          }`
      : 'Awaiting first probe'

  const lastEvent = metrics.last_event_received

  return (
    <>
      <div className="dashboard-heading">
        <div>
          <span className="eyebrow">BruteForceGuard / Operations</span>
          <h2 className="dashboard-title">System Status</h2>
          <p className="dashboard-subtitle">
            Live subsystem health from real probes — nothing on this page is
            hard-coded. Liveness (the process is running) is reported
            separately from readiness (it can actually serve traffic).
          </p>
        </div>
        <div className="dashboard-actions">
          <button className="toolbar-button" type="button" onClick={recheck}>
            <RefreshCw size={14} aria-hidden="true" /> Re-check
          </button>
        </div>
      </div>

      <div className="neo-card">
        <div className="section-heading">
          <div>
            <span className="eyebrow">Subsystem health</span>
            <h3 className="panel-title">Overall status</h3>
          </div>
          <Server size={18} aria-hidden="true" />
        </div>

        <p
          className={`system-health__summary system-health__summary--${SUBSYSTEM_PILL[data.overall_status]}`}
          role="status"
          aria-live="polite"
        >
          <Activity size={16} aria-hidden="true" />
          {OVERALL_SUMMARY[data.overall_status]}
        </p>

        <div className="status-legend">
          <LegendItem tone="ok" label="HEALTHY" meaning="working" />
          <LegendItem tone="degraded" label="DEGRADED" meaning="impaired" />
          <LegendItem
            tone="error"
            label="UNAVAILABLE"
            meaning="cannot serve"
          />
        </div>

        <ul className="status-list">
          {SUBSYSTEM_ORDER.map(({ key, icon, role }) => {
            const subsystem = data.subsystems[key]
            if (!subsystem) return null
            return (
              <SubsystemRow
                key={key}
                subsystem={subsystem}
                icon={icon}
                role={role}
                clientNote={
                  key === 'realtime_connection'
                    ? LIVE_CLIENT_LABEL[live.status] +
                      (live.status === 'error' && live.lastError
                        ? ` — ${live.lastError}`
                        : '')
                    : undefined
                }
              />
            )
          })}
        </ul>

        <div className="system-health__footer">
          <span>
            {status.lastUpdated
              ? `Checked ${formatTime(status.lastUpdated.toISOString())}`
              : 'Awaiting first status read'}
          </span>
          <button type="button" className="neo-button" onClick={status.refresh}>
            <RefreshCw size={12} aria-hidden="true" /> Re-check
          </button>
        </div>
      </div>

      <div className="dashboard-grid dashboard-grid--overview">
        <div className="neo-card">
          <div className="section-heading">
            <div>
              <span className="eyebrow">Probes</span>
              <h3 className="panel-title">Liveness &amp; readiness</h3>
            </div>
            <Radio size={18} aria-hidden="true" />
          </div>
          <p className="status-intro">
            Liveness asks whether the API process is running — this probe
            never touches the database. Readiness asks whether the service
            can actually perform its required work (valid configuration and a
            reachable database), which is what orchestrators gate on.
          </p>
          <ul className="status-list">
            <ProbeRow
              name="Liveness — GET /health"
              icon={<Activity size={15} aria-hidden="true" />}
              label={livenessLabel}
              tone={livenessTone}
              detail={livenessDetail}
            />
            <ProbeRow
              name="Readiness — GET /health/ready"
              icon={<ShieldCheck size={15} aria-hidden="true" />}
              label={readinessLabel}
              tone={readinessTone}
              detail={readinessDetail}
            />
          </ul>
        </div>

        <div className="neo-card">
          <div className="section-heading">
            <div>
              <span className="eyebrow">Throughput</span>
              <h3 className="panel-title">Operational metrics</h3>
            </div>
            <Activity size={18} aria-hidden="true" />
          </div>
          <p className="status-intro">
            Counters are maintained by the ingestion pipeline itself and
            reset when the backend restarts.
          </p>
          <MetricRow
            label="Last event received"
            value={
              lastEvent
                ? `${formatTime(lastEvent)} (${timeAgo(lastEvent)} ago)`
                : 'None since backend restart'
            }
          />
          <MetricRow
            label="Events processed"
            value={String(metrics.events_processed_total)}
          />
          <MetricRow
            label="Events per second"
            value={metrics.events_per_second.toFixed(2)}
            hint="Measured between the two most recent status reads"
          />
          <MetricRow
            label="Alerts generated"
            value={String(metrics.alerts_generated_total)}
          />
          <MetricRow
            label="Processing errors"
            value={String(metrics.processing_errors_total)}
          />
          <MetricRow
            label="Queue depth"
            value={
              metrics.queue_depth === 0
                ? '0 — no queue'
                : String(metrics.queue_depth)
            }
            hint="Event processing is synchronous; this deployment has no queue"
          />
        </div>
      </div>

      <div className="neo-card" style={{ maxWidth: 640, marginTop: 20 }}>
        <h3 className="panel-title">Connection</h3>
        <Row label="API base URL" value={API_BASE_URL} />
        <Row
          label="Backend version"
          value={health.data?.version ?? (health.error ? 'unavailable' : '...')}
        />
        <Row label="Status polling interval" value={`${POLL_INTERVAL / 1000}s`} />
      </div>
    </>
  )
}