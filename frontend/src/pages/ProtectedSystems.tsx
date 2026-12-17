import { useState, type FormEvent } from 'react'
import { Copy, KeyRound, Plus, RefreshCw, ShieldOff } from 'lucide-react'
import { createSystem, fetchSystems, revokeSystem, rotateSystemToken } from '../api/systems'
import { API_BASE_URL } from '../api/client'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/States'
import { useApi, POLL_INTERVAL } from '../hooks/useApi'
import { describeError } from '../lib/errors'
import { buildSnippets, resolveBaseUrl } from '../lib/connectSnippets'
import { formatDateTime, timeAgo } from '../lib/format'
import { getRole } from '../lib/session'
import type { ProtectedSystem, ProtectedSystemWithToken } from '../types/systems'

const SERVICES = ['web', 'api', 'ssh', 'rdp', 'other']

/**
 * Protected systems (admin only). An admin registers a domain or system, gets
 * its ingest token once, and copies ready-made connection instructions. The
 * server enforces the admin role and the optional allowed-domain list; this
 * page only hides what the user cannot use.
 */
export default function ProtectedSystems() {
  const isAdmin = getRole() === 'admin'
  const { data, loading, error, refresh } = useApi(
    () => (isAdmin ? fetchSystems() : Promise.resolve([])),
    POLL_INTERVAL,
  )
  const [name, setName] = useState('')
  const [domain, setDomain] = useState('')
  const [service, setService] = useState('web')
  const [busy, setBusy] = useState(false)
  const [formError, setFormError] = useState<string | null>(null)
  const [shown, setShown] = useState<ProtectedSystemWithToken | null>(null)
  const [selected, setSelected] = useState<ProtectedSystem | null>(null)
  const [confirmRevoke, setConfirmRevoke] = useState<number | null>(null)

  if (!isAdmin) {
    return (
      <EmptyState
        title="Admin access required"
        hint="Only administrators can connect systems and domains. Ask an admin to register yours."
      />
    )
  }

  const baseUrl = resolveBaseUrl(API_BASE_URL, window.location.origin)
  const guide = shown ?? selected

  async function onCreate(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setFormError(null)
    try {
      const created = await createSystem({ name: name.trim(), domain: domain.trim(), service })
      setShown(created)
      setSelected(null)
      setName('')
      setDomain('')
      refresh()
    } catch (err) {
      setFormError(describeError(err))
    } finally {
      setBusy(false)
    }
  }

  async function onRotate(system: ProtectedSystem) {
    setFormError(null)
    try {
      setShown(await rotateSystemToken(system.id))
      refresh()
    } catch (err) {
      setFormError(describeError(err))
    }
  }

  async function onRevoke(system: ProtectedSystem) {
    setFormError(null)
    try {
      await revokeSystem(system.id)
      setConfirmRevoke(null)
      if (shown?.id === system.id) setShown(null)
      refresh()
    } catch (err) {
      setFormError(describeError(err))
    }
  }

  return (
    <>
      <section className="neo-card" aria-labelledby="sys-add">
        <p className="eyebrow">Connect</p>
        <h2 className="panel-title" id="sys-add">Add a system, domain or subdomain</h2>
        <form className="filter-bar" onSubmit={onCreate}>
          <label>
            Name
            <input className="neo-input" value={name} onChange={(e) => setName(e.target.value)}
              placeholder="shop" maxLength={50} required />
          </label>
          <label>
            Domain
            <input className="neo-input" value={domain} onChange={(e) => setDomain(e.target.value)}
              placeholder="shop.example.com" maxLength={255} required />
          </label>
          <label>
            Login type
            <select className="neo-input" value={service} onChange={(e) => setService(e.target.value)}>
              {SERVICES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </label>
          <button className="neo-button" type="submit" disabled={busy}>
            <Plus size={14} aria-hidden="true" /> {busy ? 'Adding...' : 'Add system'}
          </button>
        </form>
        {formError && <p role="alert" className="text-danger">{formError}</p>}
      </section>

      {shown && (
        <section className="neo-card" aria-labelledby="sys-token" role="status">
          <p className="eyebrow">Save this now</p>
          <h2 className="panel-title" id="sys-token">Token for {shown.name}</h2>
          <p>It is shown only once. If you lose it, rotate the token.</p>
          <pre className="neo-inset">{shown.token}</pre>
          <button className="neo-button" onClick={() => navigator.clipboard?.writeText(shown.token)}>
            <Copy size={14} aria-hidden="true" /> Copy token
          </button>
          <button className="neo-button" onClick={() => setShown(null)}>I saved it</button>
        </section>
      )}

      <section className="neo-card" aria-labelledby="sys-list">
        <p className="eyebrow">Registered</p>
        <h2 className="panel-title" id="sys-list">Protected systems</h2>
        {loading && !data ? <LoadingState /> : null}
        {error && !data ? <ErrorState message={error} onRetry={refresh} /> : null}
        {data && data.length === 0 && (
          <EmptyState title="No systems yet" hint="Add your first system above to get a token and setup steps." />
        )}
        {data && data.length > 0 && (
          <div className="table-wrap">
            <table className="neo-table">
              <thead>
                <tr><th>Name</th><th>Domain</th><th>Type</th><th>Token</th><th>Last event</th><th>Events</th><th>Status</th><th>Actions</th></tr>
              </thead>
              <tbody>
                {data.map((system) => (
                  <tr key={system.id}>
                    <td>{system.name}</td>
                    <td>{system.domain}</td>
                    <td>{system.service}</td>
                    <td><code>{system.token_prefix}…</code></td>
                    <td title={formatDateTime(system.last_event_at)}>
                      {system.last_event_at ? timeAgo(system.last_event_at) : 'Nothing received yet'}
                    </td>
                    <td>{system.event_count}</td>
                    <td>{system.is_active ? 'Active' : 'Revoked'}</td>
                    <td>
                      <button className="neo-button" onClick={() => { setSelected(system); setShown(null) }}>
                        Setup steps
                      </button>
                      <button className="neo-button" onClick={() => onRotate(system)}
                        aria-label={`Rotate token for ${system.name}`}>
                        <RefreshCw size={14} aria-hidden="true" /> Rotate token
                      </button>
                      {system.is_active && (confirmRevoke === system.id ? (
                        <>
                          <button className="neo-button neo-button--danger" onClick={() => onRevoke(system)}>
                            Confirm revoke
                          </button>
                          <button className="neo-button" onClick={() => setConfirmRevoke(null)}>Cancel</button>
                        </>
                      ) : (
                        <button className="neo-button neo-button--danger" onClick={() => setConfirmRevoke(system.id)}
                          aria-label={`Revoke ${system.name}`}>
                          <ShieldOff size={14} aria-hidden="true" /> Revoke
                        </button>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {guide && (
        <section className="neo-card help-section" aria-labelledby="sys-guide">
          <p className="eyebrow">Setup</p>
          <h2 className="panel-title" id="sys-guide">
            <KeyRound size={14} aria-hidden="true" /> Connect {guide.name} ({guide.domain})
          </h2>
          {buildSnippets({
            baseUrl,
            name: guide.name,
            domain: guide.domain,
            service: guide.service,
            token: shown?.id === guide.id ? shown.token : undefined,
          }).map((snippet) => (
            <div key={snippet.id}>
              <h3>{snippet.title}</h3>
              <p>{snippet.hint}</p>
              <pre className="neo-inset">{snippet.code}</pre>
            </div>
          ))}
        </section>
      )}
    </>
  )
}
