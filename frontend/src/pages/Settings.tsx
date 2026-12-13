import { useApi } from '../hooks/useApi'
import { fetchSessionStats } from '../api/sessions'
import ConfigEditor from '../components/settings/ConfigEditor'

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="row spread" style={{ padding: '8px 0' }}>
      <span style={{ color: 'var(--text-secondary)' }}>{label}</span>
      <span className="mono">{value}</span>
    </div>
  )
}

export default function Settings() {
  const stats = useApi(fetchSessionStats, undefined)

  return (
    <>
      {/* Runtime detection configuration: the admin editor wired to
          GET/PUT /api/v1/config/ - loads the effective profile, validates
          every field against the server's bounds, saves through the
          versioned PUT (audited as settings.change), restores defaults via
          POST /config/reset and surfaces the categories the detection
          engine cannot consume (deferred_sections) as explicit disabled
          rows instead of fake toggles. */}
      <ConfigEditor />

      {/* System health, connection details and operational metrics moved to
          the dedicated System Status page (/status) — Settings stays
          configuration-only. */}

      <div className="neo-card" style={{ maxWidth: 640, marginTop: 20 }}>
        <h3 className="panel-title">Live Session Statistics</h3>
        {stats.data ? (
          <>
            <Row label="Active sessions" value={String(stats.data.active_sessions)} />
            <Row label="Events in active sessions" value={String(stats.data.total_events)} />
            <Row label="Unique source IPs" value={String(stats.data.unique_source_ips)} />
            <Row label="Unique usernames" value={String(stats.data.unique_usernames)} />
          </>
        ) : (
          <p style={{ color: 'var(--text-muted)' }}>
            {stats.error ? 'Statistics unavailable.' : 'Loading...'}
          </p>
        )}
      </div>

      <div className="neo-card" style={{ maxWidth: 640, marginTop: 20 }}>
        <h3 className="panel-title">About</h3>
        <p style={{ color: 'var(--text-secondary)', margin: 0 }}>
          BruteForceGuard monitors authentication events, detects brute-force
          patterns, and correlates related detections into attack sessions.
          Configure collectors to feed authentication events into
          <span className="mono"> POST /api/v1/events/</span>.
        </p>
      </div>
    </>
  )
}
