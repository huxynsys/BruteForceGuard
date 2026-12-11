import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type FormEvent,
} from 'react'
import { AlertTriangle, RefreshCw, X } from 'lucide-react'

import {
  fetchRuntimeConfig,
  resetRuntimeConfig,
  saveRuntimeConfig,
} from '../../api/config'
import { ErrorState, LoadingState } from '../ui/States'
import {
  cloneConfig,
  configsEqual,
  deferredSectionLabel,
  deferredSectionReason,
  listConfigFields,
  validateConfigDraft,
  withFieldValue,
  type ConfigFieldPath,
  type NumberLimit,
} from '../../lib/config'
import {
  CONFIG_SERVICE_KEYS,
  type RuntimeConfigData,
  type SystemConfigResponse,
} from '../../types/config'
import { formatClock, formatDateTime } from '../../lib/format'
import { describeError } from '../../lib/errors'

/**
 * Runtime detection-configuration editor (Settings page).
 *
 * Loads the effective profile from `GET /api/v1/config/`, lets an admin edit
 * every number the detection engine actually consumes (per-service
 * thresholds, rule windows, session-correlation window) with client-side
 * bounds mirroring the backend schema, and saves the whole document back via
 * versioned `PUT` (optimistic lock → HTTP 409 on conflicts) or restores the
 * built-in defaults via `POST /config/reset`.  Every write is audited
 * server-side (`settings.change`); secrets never enter this API or UI.
 *
 * Categories the engine cannot consume - lockout duration, event polling /
 * batch sizes, notification channels - are rendered from the server's
 * `deferred_sections` as explicit "not available" rows instead of fake
 * controls that would silently do nothing (golden rule 5, BRAIN.md).
 */
export default function ConfigEditor() {
  // Config is policy, not telemetry: load once on mount, refresh on demand
  // only (no polling). Mirrors the useApi pattern - fetch in the effect,
  // state updates only after the promise settles.
  const [loaded, setLoaded] = useState<SystemConfigResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const [reloadTick, setReloadTick] = useState(0)

  const [draft, setDraft] = useState<RuntimeConfigData | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [pendingAction, setPendingAction] = useState<'save' | 'reset' | null>(
    null,
  )
  const [confirmReset, setConfirmReset] = useState(false)
  // Only one threshold group is open at first; the rest are one click away
  // (Hick's law: 36 fields at once is too many choices). Groups holding an
  // invalid value are forced open so an error is never hidden.
  const [openGroups, setOpenGroups] = useState<Set<string>>(() => new Set(['ssh']))

  const refresh = useCallback(() => setReloadTick((tick) => tick + 1), [])

  useEffect(() => {
    let cancelled = false

    const run = async () => {
      try {
        const response = await fetchRuntimeConfig()
        if (cancelled) return
        setLoaded(response)
        // Re-baseline the editable draft against the server's document.
        setDraft(cloneConfig(response.config))
        setError(null)
        setLastUpdated(new Date())
      } catch (err) {
        if (cancelled) return
        setError(describeError(err, 'The system configuration could not be loaded.'))
      } finally {
        if (!cancelled) setLoading(false)
      }
    }

    void run()

    return () => {
      cancelled = true
    }
  }, [reloadTick])

  const fieldErrors = useMemo(
    () => (draft ? validateConfigDraft(draft) : {}),
    [draft],
  )
  const invalid = Object.keys(fieldErrors).length > 0
  const dirty = Boolean(draft && loaded && !configsEqual(draft, loaded.config))
  const busy = pendingAction !== null
  // Closing or reloading the tab with unsaved edits would lose them silently
  // (heuristic 5: prevent the error before it happens).
  useEffect(() => {
    if (!dirty) return
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault()
      event.returnValue = ''
    }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [dirty])

  const handleFieldChange = (path: ConfigFieldPath, raw: string) => {
    setDraft((current) =>
      current ? withFieldValue(current, path, raw) : current,
    )
    setNotice(null)
    setActionError(null)
  }

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!loaded || !draft) return

    if (invalid) {
      setActionError('Fix the highlighted fields before saving.')
      return
    }

    setPendingAction('save')
    setActionError(null)
    setNotice(null)
    try {
      const response = await saveRuntimeConfig(loaded.version, draft)
      setNotice(
        `Configuration saved as version ${response.version}. The detection engine is now running with these values.`,
      )
      refresh()
    } catch (err) {
      setActionError(describeError(err, 'The configuration could not be saved.'))
    } finally {
      setPendingAction(null)
    }
  }

  const handleCancel = () => {
    if (!loaded) return
    setDraft(cloneConfig(loaded.config))
    setActionError(null)
    setNotice(null)
  }

  const handleReset = async () => {
    if (!loaded) return
    setPendingAction('reset')
    setActionError(null)
    setNotice(null)
    try {
      const response = await resetRuntimeConfig()
      setNotice(`Built-in defaults restored as version ${response.version}.`)
      refresh()
    } catch (err) {
      setActionError(describeError(err, 'The configuration could not be reset.'))
    } finally {
      setPendingAction(null)
      setConfirmReset(false)
    }
  }

  if (loading && !loaded) {
    return <LoadingState label="Loading detection configuration..." />
  }

  if (!loaded || !draft) {
    return (
      <ErrorState
        message={error ?? 'The system configuration could not be loaded.'}
        onRetry={refresh}
      />
    )
  }

  // The editor is rendered straight from `listConfigFields` (the same list
  // the validator walks), so a rendered field can never diverge from a
  // validated one.
  const fields = listConfigFields(draft)
  const serviceFields = fields.filter((f) => f.path.startsWith('services.'))
  const ruleFields = fields.filter((f) => f.path.startsWith('rules.'))
  const sessionFields = fields.filter(
    (f) => !f.path.startsWith('services.') && !f.path.startsWith('rules.'),
  )

  return (
    <>
      <section className="neo-card" aria-labelledby="config-title">
        <div className="section-header">
          <div>
            <p className="eyebrow">Admin only · live engine settings</p>
            <h2 className="panel-title" id="config-title">
              Detection configuration
            </h2>
          </div>
          <button
            className="neo-button neo-button--sm"
            type="button"
            onClick={refresh}
            disabled={busy}
          >
            <RefreshCw size={14} aria-hidden />
            Refresh
          </button>
        </div>

        {error && (
          <div className="alert-banner alert-banner--warn" role="alert">
            <span>Refresh failed: {error}. Showing the last loaded values.</span>
            <button
              className="neo-button neo-button--sm"
              type="button"
              onClick={refresh}
            >
              Retry
            </button>
          </div>
        )}

        {actionError && (
          <div className="alert-banner alert-banner--error" role="alert">
            <span>{actionError}</span>
            <button
              className="neo-button neo-button--sm"
              type="button"
              onClick={() => setActionError(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        {notice && (
          <div className="alert-banner alert-banner--ok" role="status">
            <span>{notice}</span>
            <button
              className="neo-button neo-button--sm"
              type="button"
              onClick={() => setNotice(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        <form className="config-editor" onSubmit={handleSubmit} noValidate>
          <p className="config-meta mono">
            Version {loaded.version}
            {loaded.updated_by
              ? ` · updated by ${loaded.updated_by} (${loaded.updated_by_role ?? 'unknown role'})`
              : ' · built-in defaults (never saved)'}
            {loaded.updated_at
              ? ` · ${formatDateTime(loaded.updated_at)}`
              : ''}
            {lastUpdated
              ? ` · reloaded ${formatClock(lastUpdated)}`
              : ''}
          </p>

          {(() => {
            type Group = {
              key: string
              title: string
              fields: typeof fields
              labelPrefix?: string
            }
            const groups: Group[] = [
              ...CONFIG_SERVICE_KEYS.map((service) => ({
                key: service,
                title: `${service.toUpperCase()} thresholds`,
                labelPrefix: service.toUpperCase(),
                fields: serviceFields.filter((f) =>
                  f.path.startsWith(`services.${service}.`),
                ),
              })),
              { key: 'rules', title: 'Rule windows', fields: ruleFields },
              {
                key: 'session',
                title: 'Attack session correlation',
                fields: sessionFields,
              },
            ]
            const allOpen = groups.every(
              (g) => openGroups.has(g.key),
            )
            return (
              <>
                <div className="config-toolbar">
                  <button
                    type="button"
                    className="neo-button neo-button--sm"
                    onClick={() =>
                      setOpenGroups(
                        allOpen ? new Set() : new Set(groups.map((g) => g.key)),
                      )
                    }
                  >
                    {allOpen ? 'Collapse all' : 'Expand all'}
                  </button>
                </div>
                <div className="config-grid">
                  {groups.map((group) => {
                    const errorCount = group.fields.filter(
                      (f) => fieldErrors[f.path],
                    ).length
                    const isOpen = openGroups.has(group.key) || errorCount > 0
                    return (
                      <details
                        key={group.key}
                        className="config-group"
                        open={isOpen}
                        onToggle={(event) => {
                          const open = event.currentTarget.open
                          setOpenGroups((prev) => {
                            if (prev.has(group.key) === open) return prev
                            const next = new Set(prev)
                            if (open) next.add(group.key)
                            else next.delete(group.key)
                            return next
                          })
                        }}
                      >
                        <summary className="config-group__summary">
                          <span className="config-group__legend">
                            {group.title}
                          </span>
                          <span className="config-group__meta">
                            {group.fields.length}{' '}
                            {group.fields.length === 1 ? 'setting' : 'settings'}
                            {errorCount > 0 && (
                              <span className="config-group__error">
                                {' · '}
                                {errorCount} to fix
                              </span>
                            )}
                          </span>
                        </summary>
                        <fieldset className="config-group__fields" disabled={busy}>
                          <legend className="visually-hidden">{group.title}</legend>
                          {group.fields.map(({ path, value, spec }) => (
                            <NumberField
                              key={path}
                              id={`config-${path}`}
                              label={
                                group.labelPrefix
                                  ? `${group.labelPrefix} · ${spec.label}`
                                  : spec.label
                              }
                              hint={spec.hint}
                              value={Number.isNaN(value) ? '' : String(value)}
                              spec={spec}
                              error={fieldErrors[path]}
                              disabled={busy}
                              onChange={(raw) => handleFieldChange(path, raw)}
                            />
                          ))}
                        </fieldset>
                      </details>
                    )
                  })}
                </div>
              </>
            )
          })()}
          <div className="config-actions">
            <button
              className="neo-button"
              type="submit"
              disabled={!dirty || invalid || busy}
            >
              Save changes
            </button>
            <button
              className="neo-button"
              type="button"
              onClick={handleCancel}
              disabled={!dirty || busy}
            >
              Cancel
            </button>
            <button
              className="neo-button neo-button--danger"
              type="button"
              onClick={() => setConfirmReset(true)}
              disabled={busy}
            >
              Reset to defaults
            </button>
            <span className="config-actions__hint" role="status">
              {invalid
                ? 'Fix the highlighted fields to save.'
                : dirty
                  ? 'Unsaved changes — the engine still runs the saved version.'
                  : 'All changes saved.'}
            </span>
          </div>
        </form>
      </section>

      <section className="neo-card" aria-labelledby="deferred-title">
        <div className="section-header">
          <div>
            <p className="eyebrow">Absent by design</p>
            <h2 className="panel-title" id="deferred-title">
              Not available in this version
            </h2>
          </div>
          <AlertTriangle size={18} className="section-icon" aria-hidden />
        </div>
        <p className="config-deferred-intro">
          These categories cannot be configured because nothing in the
          detection engine consumes them yet. The server reports them with
          every read so the absence is explicit, never a silently broken
          toggle.
        </p>
        <ul className="deferred-list">
          {loaded.deferred_sections.map((key) => (
            <li key={key} className="deferred-item">
              <div className="deferred-item__head">
                <span className="deferred-item__label">
                  {deferredSectionLabel(key)}
                </span>
                <span className="deferred-item__key mono">{key}</span>
              </div>
              <p className="deferred-item__reason">
                {deferredSectionReason(key)}
              </p>
            </li>
          ))}
        </ul>
      </section>

      {confirmReset && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={() => !busy && setConfirmReset(false)}
        >
          <section
            className="confirmation-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="reset-config-title"
            onMouseDown={(event) => event.stopPropagation()}
          >
            <button
              className="modal-close"
              type="button"
              aria-label="Close confirmation"
              onClick={() => setConfirmReset(false)}
              disabled={busy}
            >
              <X size={17} />
            </button>
            <div className="modal-icon">
              <AlertTriangle size={20} />
            </div>
            <p className="eyebrow">Replaces every saved value</p>
            <h2 id="reset-config-title">Reset detection configuration?</h2>
            <p>
              All thresholds, windows and the session correlation window return
              to the engine's built-in defaults. The change is versioned and
              written to the security audit log.
            </p>
            <div className="modal-actions">
              <button
                className="toolbar-button"
                type="button"
                onClick={() => setConfirmReset(false)}
                disabled={busy}
              >
                Cancel
              </button>
              <button
                className="toolbar-button toolbar-button--danger"
                type="button"
                onClick={() => void handleReset()}
                disabled={busy}
                aria-busy={busy}
              >
                Confirm reset
              </button>
            </div>
          </section>
        </div>
      )}
    </>
  )
}

/**
 * One labelled numeric setting.
 *
 * Mirrors the server's bounds as `min`/`max` hints on the input and shows the
 * field hint normally or the validation error when the draft is invalid —
 * text first, never colour alone (BRAIN.md UI rules).
 */
function NumberField({
  id,
  label,
  hint,
  value,
  spec,
  error,
  disabled,
  onChange,
}: {
  id: string
  label: string
  hint: string
  value: string
  spec: NumberLimit
  error?: string
  disabled: boolean
  onChange: (raw: string) => void
}) {
  return (
    <div className={`config-field${error ? ' config-field--invalid' : ''}`}>
      <label className="config-field__label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        className="neo-input"
        type="number"
        inputMode="numeric"
        step={1}
        min={spec.min}
        max={spec.max}
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value)}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : `${id}-hint`}
      />
      {error ? (
        <p className="config-field__error" id={`${id}-error`} role="alert">
          {error}
        </p>
      ) : (
        <p className="config-field__hint" id={`${id}-hint`}>
          {hint}
        </p>
      )}
    </div>
  )
}

