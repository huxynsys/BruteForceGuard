import { Radio, RefreshCw } from 'lucide-react'
import { useLiveStatus } from '../../hooks/useLive'
import { liveConnection } from '../../lib/liveConnection'
import type { LiveStatus } from '../../lib/liveConnection'

/**
 * Connection status indicator for the live change feed.
 *
 * Reflects the shared `liveConnection` state (started once in `Layout`), so it
 * always describes the one poll loop the whole dashboard uses. When the feed
 * is down it offers an explicit retry that forces an immediate poll instead of
 * waiting out the backoff.
 */

const STATUS_LABEL: Record<LiveStatus, string> = {
  idle: 'LIVE OFF',
  connecting: 'CONNECTING',
  connected: 'LIVE',
  reconnecting: 'RECONNECTING',
  error: 'LIVE ERROR',
}

/** Map a status to the existing `health` colour semantics (text-first). */
function statusClass(status: LiveStatus): string {
  switch (status) {
    case 'connected':
      return 'ok'
    case 'connecting':
    case 'reconnecting':
      return 'pending'
    case 'error':
      return 'down'
    default:
      return 'down'
  }
}

function titleFor(status: LiveStatus, error: string | null): string {
  if (status === 'connected') return 'Receiving live updates'
  if (status === 'connecting') return 'Connecting to the live feed'
  if (status === 'reconnecting') return 'Connection lost - retrying automatically'
  if (status === 'error') return error ?? 'The live feed is unavailable'
  return 'The live feed is not running'
}

export default function LiveStatusIndicator() {
  const { status, lastError } = useLiveStatus()

  const showRetry = status === 'error' || status === 'reconnecting'

  return (
    <div
      className={`live-status ${statusClass(status)}`}
      role="status"
      aria-live="polite"
      title={titleFor(status, lastError)}
    >
      <Radio size={13} aria-hidden="true" />
      {STATUS_LABEL[status]}
      {showRetry && (
        <button
          type="button"
          className="live-status__retry"
          onClick={() => liveConnection.refreshNow()}
          aria-label="Retry the live connection now"
          title="Retry now"
        >
          <RefreshCw size={12} aria-hidden="true" />
        </button>
      )}
    </div>
  )
}
