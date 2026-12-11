import { Link } from 'react-router-dom'
import { ALERT_STATUSES, alertStatusLabel } from '../lib/labels'
import { SHORTCUT_ROWS } from '../lib/shortcuts'

/**
 * In-app help (NN/g heuristic 10). Written in the words analysts use. It
 * deliberately holds no numeric thresholds: those are configured by an admin
 * under Settings and the alert pages show the values that apply.
 */
const STATUS_HELP: Record<string, string> = {
  open: 'New. Nobody has looked at it yet.',
  acknowledged: 'Someone has seen it and will deal with it.',
  investigating: 'Someone is actively looking into it.',
  resolved: 'Handled. Only an admin can reopen it.',
  false_positive: 'Looked at and found not to be an attack. Only an admin can reopen it.',
}

const SEVERITY_HELP: [string, string][] = [
  ['Critical', 'Likely a successful break-in or the strongest attack signal. Look at it first.'],
  ['High', 'A clear attack pattern in progress.'],
  ['Medium', 'Suspicious activity that is spread out or slow.'],
  ['Low', 'Weak signal. Review when time allows.'],
]

const DETECTIONS: [string, string][] = [
  ['Single Account Brute Force', 'Many failed logins against one account from one address in a short time.'],
  ['Password Spray', 'One address tries a few passwords across many accounts, to stay under per-account limits.'],
  ['Distributed Brute Force', 'Many addresses attack the same account together.'],
  ['Failed -> Success', 'Several failed logins followed by a success. The attacker may have got in, so this is rated critical.'],
  ['Credential Stuffing', 'One address works through many accounts with a high volume of failures, as with leaked password lists.'],
  ['Low & Slow Attack', 'Failures spread over a long time so each short window looks harmless.'],
]

export default function Help() {
  return (
    <>
      <section className="neo-card help-section" aria-labelledby="help-start">
        <p className="eyebrow">Getting started</p>
        <h2 className="panel-title" id="help-start">What this tool does</h2>
        <p>
          BruteForceGuard watches login attempts sent to it by your applications and servers. It spots attack
          patterns, raises <Link to="/alerts">alerts</Link>, groups related alerts into{' '}
          <Link to="/sessions">attack sessions</Link>, and lets an admin block addresses under{' '}
          <Link to="/ip-management">IP Management</Link>.
        </p>
        <p>
          Start at the <Link to="/">dashboard</Link> for the overall picture, open <Link to="/alerts">Alerts</Link> to
          decide what needs action, and use <Link to="/audit">Audit Log</Link> to see who changed what.
        </p>
      </section>

      <section className="neo-card help-section" aria-labelledby="help-connect">
        <p className="eyebrow">Connect an application</p>
        <h2 className="panel-title" id="help-connect">Send each login attempt</h2>
        <p>
          Your application sends one small message per login attempt, successful or failed. Ask an admin for the
          ingest token. Never send passwords.
        </p>
        <pre className="help-code mono">{`POST /api/v1/events/
Authorization: Bearer <ingest token>

{
  "timestamp": "2026-12-10T14:05:00Z",
  "source": "myapp",
  "source_ip": "203.0.113.50",
  "username": "alice",
  "result": "failure",      // or "success"
  "service": "web"          // web, api, ssh or rdp
}`}</pre>
        <p>
          Send it in the background with a short timeout, so a monitoring problem can never stop your users from
          signing in.
        </p>
      </section>

      <section className="neo-card help-section" aria-labelledby="help-status">
        <p className="eyebrow">Alerts</p>
        <h2 className="panel-title" id="help-status">What each status means</h2>
        <dl className="help-list">
          {ALERT_STATUSES.map((status) => (
            <div key={status}>
              <dt>{alertStatusLabel(status)}</dt>
              <dd>{STATUS_HELP[status]}</dd>
            </div>
          ))}
        </dl>
        <p className="help-tip">
          Made a mistake? After a change, use <strong>Undo</strong> in the message at the top of the Alerts page.
        </p>
      </section>

      <section className="neo-card help-section" aria-labelledby="help-severity">
        <p className="eyebrow">Alerts</p>
        <h2 className="panel-title" id="help-severity">Severity</h2>
        <dl className="help-list">
          {SEVERITY_HELP.map(([name, text]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{text}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section className="neo-card help-section" aria-labelledby="help-detections">
        <p className="eyebrow">Detections</p>
        <h2 className="panel-title" id="help-detections">Types of attack it recognizes</h2>
        <dl className="help-list">
          {DETECTIONS.map(([name, text]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{text}</dd>
            </div>
          ))}
        </dl>
        <p className="help-tip">
          The limits that trigger each detection are set by an admin in <Link to="/settings">Settings</Link>.
        </p>
      </section>

      <section className="neo-card help-section" aria-labelledby="help-data">
        <p className="eyebrow">Your data</p>
        <h2 className="panel-title" id="help-data">How long data is kept</h2>
        <p>
          An admin can set a retention period. Older events and long-closed alerts are then saved to CSV files on
          the server and removed from the app. Open alerts and the audit log are never removed. Export what you
          need from <Link to="/alerts">Alerts</Link> with <strong>Export CSV</strong> first.
        </p>
      </section>

      <section className="neo-card help-section" aria-labelledby="help-keys">
        <p className="eyebrow">Work faster</p>
        <h2 className="panel-title" id="help-keys">Keyboard shortcuts</h2>
        <table className="shortcuts-table">
          <tbody>
            {SHORTCUT_ROWS.map((row) => (
              <tr key={row.description}>
                <td>
                  {row.keys.map((key, index) => (
                    <span key={index}>
                      {index > 0 && <span className="shortcut-then"> then </span>}
                      <kbd>{key}</kbd>
                    </span>
                  ))}
                </td>
                <td>{row.description}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  )
}
