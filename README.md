# BruteForceGuard

**A self-hosted system that watches login attempts, detects brute-force and credential attacks as they happen, explains each alert, and gives a small team the tools to respond. Free, offline, and no SIEM budget needed.**

Version 0.5.0 · Backend 713 tests · Frontend 267 tests · Python/FastAPI · React · PostgreSQL

---

## Contents

1. [What it is](#1-what-it-is)
2. [The problem it solves](#2-the-problem-it-solves)
3. [How it works](#3-how-it-works)
4. [What makes it different](#4-what-makes-it-different)
5. [Features](#5-features)
6. [Detection: rules and machine learning](#6-detection-rules-and-machine-learning)
7. [Quick start (5 minutes)](#7-quick-start-5-minutes)
8. [User guide](#8-user-guide)
9. [Connect a system you want to protect](#9-connect-a-system-you-want-to-protect)
10. [Configuration](#10-configuration)
11. [Going to production](#11-going-to-production)
12. [Security model](#12-security-model)
13. [Architecture and repository layout](#13-architecture-and-repository-layout)
14. [API overview](#14-api-overview)
15. [Development and testing](#15-development-and-testing)
16. [Measured performance](#16-measured-performance)
17. [Limitations and roadmap](#17-limitations-and-roadmap)
18. [Troubleshooting and FAQ](#18-troubleshooting-and-faq)
19. [More documentation](#19-more-documentation)

---

## 1. What it is

BruteForceGuard receives **authentication events** ("user X tried to log in from IP Y and it failed/succeeded") from your servers and applications. It stores them, looks for attack patterns, and shows what it finds in a web dashboard.

For every attack it finds, it tells an analyst:

- **what** happened (which of seven attack types),
- **who** did it (source IP, targeted accounts, services),
- **how serious** it is (a 0-100 risk score with the factors behind it),
- **why** it was flagged (the exact counts and times that triggered it, plus the MITRE ATT&CK technique),
- **what to do** (triage states, an audit trail, blocking an IP, notifications).

It runs on one machine with Docker. It needs no cloud account, no paid service and no outside threat-intelligence feed.

## 2. The problem it solves

Anything with a login form or an SSH port gets guessed at, all day, by bots. Most small teams have the same three gaps:

| Gap | What usually happens |
|---|---|
| **No visibility** | Failed logins sit in `auth.log` or application logs that nobody reads. An attack is noticed after the breach. |
| **No budget for a SIEM** | Commercial security platforms cost more than a small company or a solo sysadmin can justify, and need staff to run. |
| **Simple blockers are blind** | Tools that ban an address after N failures stop the loud attacker but miss the quiet ones, and keep no history or analyst view. |

Attackers know this, so they adapt:

- **Password spraying**: a few common passwords across many accounts, so no single account trips a lockout.
- **Credential stuffing**: leaked username/password pairs replayed in bulk.
- **Distributed attacks**: many addresses each try a few times against one account.
- **Low and slow**: a few attempts per hour for days.
- **Takeover**: several failures and then one success, which means the attacker may be inside.

BruteForceGuard looks for exactly these, correlates them into one story per attack, and keeps the evidence.

## 3. How it works

```
 Your apps and servers (login code, sshd logs, collectors, scripts)
                    |  one small JSON message per login attempt
                    v
        POST /api/v1/events/        <- token required in production
                    |
        1. Validate (strict schema, unknown fields rejected)
        2. Store the event (PostgreSQL)
        3. Detect: 6 rule detectors + 1 learned (ML) detector
                    |
        4. Alert: create one, or fold a repeat into the open alert
        5. Enrich: risk score, source-IP reputation, MITRE technique
        6. Correlate: group related alerts into an attack session
        7. Notify: webhook / email for new alerts (optional)
                    |
                    v
        REST API  -->  React dashboard (live updates, roles, audit log)
```

**Ingestion never fails because analysis failed.** The event is saved first. If enrichment, correlation or notification throws an error, it is logged and the step is skipped. The sender still gets `200`, so it does not retry and create duplicates.

### The life of an alert

1. **Detection.** An event arrives and each detector looks at the recent past of that IP, user or service.
2. **Deduplication.** While an alert is *open*, a repeat detection of the same attack folds into it (counts grow, evidence merges, severity never drops). Once an analyst closes it, the next detection raises a fresh alert.
3. **Enrichment.** The alert gets a risk score, the source IP's behavioural reputation, and a MITRE ATT&CK technique. If any of this fails, the alert is still kept.
4. **Correlation.** Related alerts join one **attack session** (for example the same IP and account), so an attack is one entry and not fifty.
5. **Triage.** An analyst moves it through the states below. Every change is stored with who, when and why.

| Status | Meaning |
|---|---|
| Open | New. Nobody has looked at it. |
| Acknowledged | Seen; someone will deal with it. |
| Investigating | Someone is actively looking into it. |
| Resolved | Handled. Only an admin can reopen it. |
| False positive | Looked at; not an attack. Only an admin can reopen it. |

After a triage change the Alerts page offers **Undo** (when your role is allowed to move the alert back).

### The risk score

Each alert gets a score from 0 to 100 that is a plain function of stored facts, so the same alert always scores the same: severity, detector confidence, failure count, number of distinct accounts and services, the source IP's reputation, whether the account is *privileged* (for example `root`), and how sensitive the service is. The alert page shows each factor next to its contribution. Nothing is a black box.

## 4. What makes it different

- **Explainable by design.** Every alert carries its evidence (counts, window, first/last seen) and a sentence in plain words. The ML alerts list the features that stood out. No alert is "because the model said so".
- **Rules and machine learning together.** Six transparent rule detectors catch known attack shapes. A learned detector catches attacks that deliberately stay under every fixed limit (see [section 6](#6-detection-rules-and-machine-learning)). The ML stays quiet for an address a rule detector has already flagged.
- **Free and offline.** No API keys, no cloud, no telemetry, no paid threat-intel feed. The model trains on your own events, in memory.
- **Fail-open ingestion, fail-closed security.** Analysis problems never drop an event. Authentication problems never let anyone in.
- **Tunable at runtime.** Admins change thresholds and windows in Settings. The change is versioned, audited, and applies to the next event without a restart.
- **Immutable audit trail.** Sensitive actions (logins, triage, blocking, configuration, retention) are written to a log that cannot be edited or deleted: the API is read-only, the ORM refuses updates and deletes, and database triggers abort them.
- **Built for operators.** Health probes, Prometheus metrics, log rotation, scripted backups and restore, data retention with a CSV archive, an ingest rate limit, and a CI job that tests the real Docker stack on PostgreSQL.
- **Tested on the real stack.** Unit tests run on SQLite for speed. A separate script builds the production Docker stack and runs every page's API on PostgreSQL, because that found bugs the unit tests could not (a missing migration, an `inet` type error, a connection-pool exhaustion).
- **Considered UX.** Keyboard shortcuts, an in-app Help page, undo, plain-language errors, and a layout that shows only the actions that are valid right now.

## 5. Features

**Detection and analysis**
- 6 rule detectors plus 1 ML detector, with per-service thresholds.
- Attack-session correlation, alert deduplication, confidence escalation.
- Explainable risk scoring, behavioural IP reputation, local indicator store, MITRE ATT&CK mapping.

**Analyst workflow**
- Live dashboard (changes appear within about 5 seconds, no reload), event groups, alert queue with filters, side panel, full alert page, attack-session view, analytics charts.
- Triage with history and undo, IP blocklist/whitelist, CSV export, in-app Help, keyboard shortcuts.

**Access and audit**
- Login with `admin` and `analyst` roles, salted PBKDF2 passwords, revocable sessions, login rate limiting.
- Append-only security audit log, admin-only configuration and user management.

**Operations**
- Webhook (Slack, Discord, Teams, any URL) and SMTP email for new alerts.
- Prometheus `/metrics`, `/health`, `/health/ready`, authenticated `/health/status` and a System Status page.
- Data retention with CSV archive, database backup and restore scripts, ingest rate limit, container log rotation.
- Dependabot, a dependency-audit CI job, and a real-stack CI job.

## 6. Detection: rules and machine learning

### The six rule detectors

Defaults below are for SSH. Thresholds are **per service** (`ssh`, `rdp`, `web`, `api`) and editable in Settings.

| Detector | Fires when | MITRE | Severity |
|---|---|---|---|
| **Single-account brute force** | at least *N* failures from one IP against one account within the window | T1110.001 | high |
| **Password spraying** | one IP fails against at least *M* different accounts (and 2x *N* failures) within the window | T1110.003 | high |
| **Distributed brute force** | one account fails from at least *K* different IPs (and 2x *N* failures) within the window | T1110 | high |
| **Failed then success** | at least 3 failures, then a success, for one IP and account within 5 minutes | T1110 | critical |
| **Credential stuffing** | one IP fails across many accounts at high volume within 10 minutes | T1110.004 | high |
| **Low and slow** | at least 10 failures over an hour, spread over at least 5 different 12-minute slots (a burst does not count) | T1110 | medium |

| Service | Failures *N* | Spray accounts *M* | Distributed IPs *K* | Stuffing accounts / failures |
|---|---|---|---|---|
| ssh, rdp (and unknown) | 5 | 5 | 3 | 10 / 20 |
| web | 10 | 8 | 4 | 15 / 30 |
| api | 20 | 10 | 5 | 20 / 40 |

The window for single-account, spraying and distributed detection is 5 minutes by default. The service is taken from the event's `service` field (`ssh`/`sshd`, `rdp`, `web`/`http`/`https`, `api`/`rest`/`graphql`), and falls back to the port (22, 3389, 80/443).

### The learned (ML) detector

The fixed rules have a weakness: an attacker who knows the limits stays under them. The ML detector has no fixed limit. It learns what *normal* looks like on your site and flags what does not fit.

- **Model:** scikit-learn `IsolationForest`, an unsupervised anomaly detector. It needs no labelled attacks.
- **Training data:** your own stored events from the last 7 days, cut into 10-minute windows per source IP. Addresses that already raised an alert are left out, so the model learns normal behaviour, not attacks.
- **Features per window:** failed logins, share of logins that failed, distinct usernames, distinct services, attempts per minute, timing regularity (machines are very regular), and the share aimed at one username.
- **When it fires:** a failed login arrives, the model scores that IP's last 10 minutes, and the window is clearly unlike training traffic with at least 5 failures and at least half of attempts failing.
- **Explanation:** the alert lists the (up to three) features that deviate most from typical, for example "failed logins: 14 (higher than the typical 1)".
- **Safe by default:** inert until it has 300 windows of history (a fresh install and the demo never trigger it), trains in memory and keeps no model file, retrains every 6 hours, fails open, and is switched off with `ANOMALY_ENABLED=false`. Sensitivity (`ANOMALY_SENSITIVITY`, default 1%) is the share of normal windows it may flag.
- **Honest numbers:** on synthetic traffic it flagged 7 of 3,000 normal windows (0.23%) and caught every synthetic attack, including ones of only 6 to 8 evenly spaced failures that no fixed rule catches. **It has not been validated on real attacks.** Treat those figures as a best case until it has run on your traffic.

## 7. Quick start (5 minutes)

**You need:** Docker with Docker Compose.

```bash
cp .env.example .env
```

Edit `.env` and set at least:

| Variable | Set it to |
|---|---|
| `POSTGRES_PASSWORD` | a strong password, and the same password inside `DATABASE_URL` |
| `AUTH_BOOTSTRAP_ADMIN_PASSWORD` | the password for your first admin login |
| `INGEST_API_TOKENS` | a long random value, for example `openssl rand -hex 32` (required in production mode) |

Then:

```bash
docker compose -f docker-compose.prod.yml up -d --build
```

Open <http://localhost:8080> and sign in as `admin` with the bootstrap password.

> **Check `RETENTION_DAYS` before you rely on old data.** `.env.example` ships with `RETENTION_DAYS=7`: events older than 7 days are archived to CSV and **removed from the application**. Set it to `0` to keep everything. See [data retention](#data-retention).

### Try the demo (about five minutes)

With the stack running and an empty dashboard:

1. **Sign in** at <http://localhost:8080>.
2. **Replay an attack.** This sends three attackers (spraying, brute force, takeover) with a short pause between events:
   ```bash
   python3 scripts/seed_demo.py --base-url http://localhost:8080 --token <your ingest token>
   ```
3. **Watch the dashboard.** New alerts appear within about 5 seconds, without a reload.
4. **Open the critical alert** (`Failed -> Success`, from 203.0.113.30). Click its row for the side panel (explanation, evidence, related events, IP reputation), then **View details** for the risk factors, MITRE technique and attack session.
5. **Triage it.** Click Acknowledge. The change shows in the alert history with your username. Use **Undo** if you slipped.
6. **Block the attacker.** Click "Block Source IP", confirm, and open IP Management to see it listed. The Audit Log records it.

Running the seeder again is safe: repeat detections merge into open alerts. To start from scratch (this **deletes all data**): `docker compose -f docker-compose.prod.yml down -v`.

To check a running stack end to end: `python3 scripts/smoke_stack.py --base-url http://localhost:8080 --password '<admin password>' --ingest-token '<token>'`.

## 8. User guide

### Pages

| Page | What it is for |
|---|---|
| **Dashboard** | Posture at a glance: totals, the last 24 hours of failures and successes, correlated attacks, latest detections, system health. |
| **Events** | Raw login activity grouped by source IP. Expand a group to see its events. Search by IP or username. |
| **Alerts** | The work queue. Filter by severity, type, status. Click a row for the side panel; use the row buttons to triage. Export the filtered list as CSV. |
| **Attack Sessions** | Related alerts grouped into one attack, with severity and timing. |
| **IP Management** | Blocklist and whitelist. Add or remove a rule. Unblocking asks for confirmation. |
| **Analytics** | Activity chart, alerts by severity and type, top attacking IPs, targeted usernames and services. |
| **Audit Log** | The append-only record of sensitive actions. Filter by action, result, actor and date range. |
| **System Status** | Health of each subsystem and operational metrics. |
| **Settings** | Detection thresholds and windows (admin only), grouped by service. |
| **Help** | The same explanations as this guide, inside the app. |

### Working an alert

1. Open **Alerts**. Start with the highest severity and *Open* status.
2. Click the row. Read the one-sentence explanation, the evidence and the source IP's reputation.
3. If it is real, **Acknowledge** it, investigate, then **Resolve**. If it is harmless, mark it a **false positive** and say why in the reason box.
4. To stop an attacker, **Block Source IP**. See the note on enforcement in [section 17](#17-limitations-and-roadmap): the block is recorded and enforced against BruteForceGuard itself, and you enforce it on the system you protect.
5. Made a mistake? Use **Undo** in the message at the top of the Alerts page.

### Roles

| | Analyst | Admin |
|---|---|---|
| View events, alerts, sessions, analytics, blocklist | yes | yes |
| Triage alerts (acknowledge, investigate, resolve, false positive) | yes | yes |
| Reopen a closed alert | no | yes |
| Block or unblock IPs | no | yes |
| Read the audit log | no | yes |
| Edit detection settings | no | yes |
| Create and manage users | no | yes |

Create an analyst account with `POST /api/v1/users/` as an admin (see [section 14](#14-api-overview)).

### Keyboard shortcuts

Press `?` anywhere for the list. They are off while you type in a field.

| Keys | Action |
|---|---|
| `/` | Focus the search box |
| `?` | Show the shortcuts |
| `Esc` | Close a panel or dialog |
| `g` then `d` `e` `a` `s` `i` `n` `u` `h` `c` | Go to Dashboard, Events, Alerts, Sessions, IP Management, Analytics, Audit Log, System Status, Settings |

## 9. Connect a system you want to protect

Any system that can make an HTTPS request can be monitored: a web app, an API, an SSH server, a VPN, a database login, a desktop app. The idea is always the same: **report each login attempt to BruteForceGuard as it happens.**

### Easiest way: register the system in the dashboard
Only an **admin** can connect a system or domain. Analysts see an "Admin access required" message, and the API answers `403`.
1. Sign in as an admin and open **Protected Systems**.
2. Enter a **name** (this is the `source` your events carry), the **domain** or subdomain (for example `shop.example.com`) and the login type. The server rejects URLs, paths, ports and wildcards.
3. Copy the token. It is shown **once**; lose it and you rotate it. Only its hash is stored.
4. Open **Setup steps** for copy-paste commands (curl test, Python client, log agent, firewall feed).

Rules the server enforces:
- A system's token only works for events whose `source` equals that system's name, so one leaked token cannot report as another system.
- Set `PROTECTED_DOMAIN_ALLOWLIST=example.com,corp.example.org` in `.env` so admins can only register those domains and their subdomains. Empty means any domain.
- Once any system is registered, event ingest is never open to anonymous callers again, even if every system is later revoked.
- Registering, rotating and revoking are written to the Audit Log (without the token). **Rotate token** replaces the token and re-activates a revoked system; **Revoke** stops it at once.
- The **Last event** column shows whether events are arriving.

The static `INGEST_API_TOKENS` in the steps below still work, and production mode still requires at least one.

**Log agent.** `collectors/agent/bfg_agent.py` follows `auth.log` (`ssh`) or an nginx/Apache access log (`web --login-path /login`). It uses only the standard library, remembers where it stopped, survives log rotation and retries during outages. A systemd unit is in `collectors/agent/bfg-agent.service`.

**Your own app.** Copy `collectors/agent/bfg_client.py`. `client_ip()` reads `X-Forwarded-For` / `CF-Connecting-IP` only when the direct peer is a proxy you list.

**Enforcing blocks.** `GET /api/v1/feed/blocklist?format=text|json|nginx` returns the blocklist as CIDR, and `GET /api/v1/feed/check?ip=` answers `200` or `403` (usable with nginx `auth_request`). Both accept a system token or a signed-in user. Ranges are converted to CIDR; region entries are skipped.

### Step 1: Prepare three things

1. **The URL** of your BruteForceGuard (for example `https://bfg.example.com`). The system you protect must be able to reach it. See [reaching it](#reaching-bruteforceguard-from-your-system).
2. **An ingest token.** Generate one and put it in `.env` on the BruteForceGuard host, then restart the backend:
   ```bash
   openssl rand -hex 32
   # .env:  INGEST_API_TOKENS=<token>          (several allowed, comma-separated: one per system)
   docker compose -f docker-compose.prod.yml up -d --force-recreate backend
   ```
   Give each monitored system its own token, so you can revoke one without touching the others.
3. **A `service` name** for each kind of login, because thresholds depend on it:

   | Your login is | Use `service` | Failures that trigger single-account alert (default) |
   |---|---|---|
   | SSH | `ssh` | 5 |
   | RDP or Windows logon | `rdp` | 5 |
   | Website login form | `web` | 10 |
   | API / token endpoint | `api` | 20 |
   | Anything else | any text (uses the SSH defaults) | 5 |

### Step 2: Send an event for every login attempt

Send one event for **each** attempt, both failures and successes. Successes matter: the "failed then success" detector (a possible takeover) needs them.

`POST <URL>/api/v1/events/` with header `Authorization: Bearer <token>` and a JSON body:

| Field | Required | Notes |
|---|---|---|
| `timestamp` | yes | When the attempt happened. ISO 8601 with a time zone, for example `2026-12-10T14:05:00Z`. Use UTC. |
| `source` | yes | A label for your system, 1-50 characters (`myapp`, `vpn`, `web01`). |
| `source_ip` | yes | The **client's real** IP address (IPv4 or IPv6). |
| `result` | yes | `success` or `failure`. |
| `username` | no | The account tried, up to 255 characters. Send it even if the account does not exist. |
| `service` | no, but set it | See the table above. |
| `port` | no | 1-65535. |
| `hostname` | no | The host that handled the login. |
| `destination_ip` | no | The server address. |
| `user_agent` | no | Browser or client string. |
| `event_id` | no | Your own reference, up to 100 characters. |
| `raw_event` | no | Any JSON object (for example the original log record). Kept, not analysed. |

Unknown fields are rejected with `422`. **Never send passwords.**

Test it first with curl:

```bash
curl -i -X POST https://bfg.example.com/api/v1/events/ \
  -H "Authorization: Bearer $BFG_INGEST_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"timestamp":"2026-12-10T14:05:00Z","source":"myapp","source_ip":"203.0.113.50",
       "username":"alice","result":"failure","service":"web"}'
```

`200` with the stored event means it worked. It now appears under **Events** in the dashboard.

### Step 3: Add it to your login code

Four rules apply to every integration:

1. **Send in the background with a short timeout and ignore errors.** A monitoring outage must never block your users from logging in.
2. **Send from your server, never from browser JavaScript.** The token would be visible to everyone.
3. **Send the visitor's real IP** (see [the real IP](#get-the-real-client-ip-right)).
4. **Retry later, or drop, on `429`.** One address may send 20 events per second (burst 100, 10 in flight).

#### Python (any framework: Django, Flask, FastAPI, scripts)

```python
import json, os, threading, urllib.request
from datetime import datetime, timezone

BFG_URL = os.environ["BFG_URL"].rstrip("/") + "/api/v1/events/"
BFG_TOKEN = os.environ["BFG_INGEST_TOKEN"]

def report_login(ip, username, ok, service="web"):
    """Tell BruteForceGuard about one login attempt, without ever slowing the login."""
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "myapp",
        "source_ip": ip,
        "username": str(username)[:255],
        "result": "success" if ok else "failure",
        "service": service,
    }

    def send():
        request = urllib.request.Request(
            BFG_URL, data=json.dumps(event).encode(), method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {BFG_TOKEN}"},
        )
        try:
            urllib.request.urlopen(request, timeout=3).read()
        except Exception:
            pass  # monitoring must never break logins

    threading.Thread(target=send, daemon=True).start()
```

Call it where you check the password: `report_login(client_ip, username, password_ok)`.

#### Node.js / Express (Node 18 or newer)

```js
const BFG_URL = process.env.BFG_URL.replace(/\/$/, "") + "/api/v1/events/";
const BFG_TOKEN = process.env.BFG_INGEST_TOKEN;

export function reportLogin({ ip, username, ok, service = "web" }) {
  fetch(BFG_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${BFG_TOKEN}` },
    body: JSON.stringify({
      timestamp: new Date().toISOString(),
      source: "myapp",
      source_ip: ip,
      username: String(username).slice(0, 255),
      result: ok ? "success" : "failure",
      service,
    }),
    signal: AbortSignal.timeout(3000),
  }).catch(() => {}); // monitoring must never break logins
}
```

In Express, call `reportLogin({ ip: req.ip, username: req.body.username, ok })` after the password check, and set `app.set("trust proxy", 1)` if a single reverse proxy sits in front of your app.

#### SSH servers (follow `auth.log`)

This small script follows the SSH log and reports every password or key attempt. It needs only Python 3 and read access to the log (run it as root, or as a user in the `adm` group). On Red Hat-style systems the log is `/var/log/secure`.

```python
#!/usr/bin/env python3
"""Follow sshd's auth log and send each login attempt to BruteForceGuard."""
import json, os, re, subprocess, sys, urllib.request
from datetime import datetime, timezone

URL = os.environ["BFG_URL"].rstrip("/") + "/api/v1/events/"
TOKEN = os.environ["BFG_INGEST_TOKEN"]
LOG = sys.argv[1] if len(sys.argv) > 1 else "/var/log/auth.log"
HOST = os.uname().nodename

LINE = re.compile(
    r"sshd\[\d+\]: (?P<what>Failed|Accepted) "
    r"(?:password|publickey|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+"
)

def parse_line(line):
    match = LINE.search(line)
    if not match:
        return None
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "sshd",
        "source_ip": match["ip"],
        "username": match["user"][:255],
        "result": "failure" if match["what"] == "Failed" else "success",
        "service": "ssh",
        "hostname": HOST,
    }

def send(event):
    request = urllib.request.Request(
        URL, data=json.dumps(event).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"},
    )
    try:
        urllib.request.urlopen(request, timeout=5).read()
    except Exception as exc:
        print("send failed:", exc, file=sys.stderr)

if __name__ == "__main__":
    tail = subprocess.Popen(["tail", "-n0", "-F", LOG], stdout=subprocess.PIPE, text=True)
    for line in tail.stdout:
        event = parse_line(line)
        if event:
            send(event)
```

Save it as `bfg_ssh_tail.py`, then run it as a service (for example a systemd unit) with `BFG_URL` and `BFG_INGEST_TOKEN` in its environment.

#### Any other language, device or log

The contract is just the JSON above. In PHP, Java, Go, C#, Ruby, a shell script or a router that can call a webhook, make the same `POST`. The `collectors/` folder also has parsers for SSH logs (`linux/`), the Windows Security log (`windows/`) and JSON records (`json/`). Treat them as starting points: the bundled `collectors/linux/collect_and_send.py` replays a sample file and is a demo, not a daemon. Set `BFG_API_URL` (the full URL ending in `/api/v1/events/`) and `BFG_INGEST_TOKEN` for them.

### Reaching BruteForceGuard from your system

| Your setup | What to do |
|---|---|
| **Same machine** | Use `http://localhost:8080`. |
| **Same private network** | Use the host's private address. Set `HTTP_BIND=0.0.0.0` in `.env` (the proxy listens on `127.0.0.1` by default) and allow the port in your firewall. |
| **Over the internet** | Put HTTPS in front: a reverse proxy, a load balancer, or a Cloudflare Tunnel (see [section 11](#11-going-to-production)). Never expose the plain HTTP port. |

If the monitored system's own address is on the BruteForceGuard blocklist, its events are refused with `403`.

### Get the real client IP right

Detection and blocking are only as good as `source_ip`. Behind a reverse proxy or CDN, your app sees the proxy's address unless you read the forwarded header. Take the client address from `X-Forwarded-For` (or `CF-Connecting-IP` on Cloudflare) **only when the request came from a proxy you control**. A header from an arbitrary client can be forged. If you cannot get it right, you will see every attacker as one address.

### Step 4: Check it and tune it

1. Send a few failures for one account (more than the threshold for your `service`). An alert should appear within seconds.
2. If nothing appears, you are probably below the threshold, or the `service` or the timestamps are off. See [troubleshooting](#18-troubleshooting-and-faq).
3. Adjust thresholds in **Settings** (admin). Changes apply to the next event.
4. The ML detector needs about 300 ten-minute windows of normal traffic before it switches on, so expect only the rule detectors at first.

### Acting on what it finds

BruteForceGuard **detects, explains and records**. Blocking an address in the dashboard stops that address using BruteForceGuard's own API, and the entry is stored in the blocklist, but it does **not** push a rule to your web server or firewall. To enforce a block on the system you protect, pull the feed (`/api/v1/feed/blocklist?format=nginx`) into your firewall, WAF or reverse proxy. An admin session can read the list:

```bash
TOKEN=$(curl -s -X POST "$BFG_URL/api/v1/auth/login" -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"<password>"}' | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
curl -s -H "Authorization: Bearer $TOKEN" "$BFG_URL/api/v1/blacklist/?list_type=BLOCKLIST"
```

Each entry has `entry_type` (`SINGLE`, `RANGE`, `REGION`), `ip_address` for single entries, and `description`.

## 10. Configuration

Copy `.env.example` to `.env`; it documents every variable. The important ones:

| Variable | Purpose |
|---|---|
| `APP_ENV` | `development` or `production`. Production turns off the API docs and refuses to start with placeholder secrets, an open ingest, a wildcard CORS origin, or a non-PostgreSQL database. |
| `DATABASE_URL`, `POSTGRES_PASSWORD` | PostgreSQL connection. Use the same password in both. |
| `CORS_ALLOWED_ORIGINS` | Your public URL, for example `https://bfg.example.com`. Required in production. |
| `AUTH_BOOTSTRAP_ADMIN_USERNAME`, `AUTH_BOOTSTRAP_ADMIN_PASSWORD` | Creates the first admin on first start. |
| `AUTH_SESSION_TTL_MINUTES` | Login lifetime (default 480). |
| `INGEST_API_TOKENS` | Comma-separated tokens allowed to send events. Required in production. |
| `ALERT_WEBHOOK_URL`, `ALERT_WEBHOOK_MIN_SEVERITY` | Webhook for new alerts (default minimum: critical). Treat the URL as a secret. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `ALERT_EMAIL_FROM`, `ALERT_EMAIL_TO` | Email for new alerts. Off until host, sender and recipient are set. |
| `RETENTION_DAYS`, `ARCHIVE_DIR`, `RETENTION_INTERVAL_MINUTES` | Data retention. `0` days keeps everything. |
| `ANOMALY_ENABLED`, `ANOMALY_SENSITIVITY`, `ANOMALY_MIN_TRAINING_WINDOWS`, `ANOMALY_RETRAIN_MINUTES`, `ANOMALY_TRAINING_DAYS` | The ML detector. |
| `DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_POOL_TIMEOUT_SECONDS`, `DB_FORCE_CUSTOM_PLANS` | Database connections and query planning. |
| `BLOCKLIST_CACHE_SECONDS` | How long the "is this IP blocked?" answer is remembered (default 5, `0` = ask every time). |
| `METRICS_TOKEN` | Optional bearer token for the internal `/metrics` endpoint. |
| `HTTP_PORT`, `HTTP_BIND` | The proxy's port (default 8080) and bind address (default `127.0.0.1`). |
| `RISK_WEIGHTS`, `RISK_LEVEL_BOUNDARIES`, `REPUTATION_LEVEL_BOUNDARIES`, `PRIVILEGED_USERS`, `SERVICE_SENSITIVITY` | Risk-model tuning. |

Detection **thresholds** are not environment variables. They live in the database and are edited in **Settings** or with `PUT /api/v1/config/`.

## 11. Going to production

### Checklist

- `APP_ENV=production` and `CORS_ALLOWED_ORIGINS=https://your-host`.
- Strong, unique values for `POSTGRES_PASSWORD`, `AUTH_BOOTSTRAP_ADMIN_PASSWORD` and `INGEST_API_TOKENS`. In production the app refuses to start if a secret still contains `change-this`, or if no ingest token is set.
- HTTPS in front of the proxy (below).
- For a public demo, treat the admin login as throwaway and give viewers an analyst account.
- Schedule backups and copy them off the machine.
- Keep `.env` out of version control (it is gitignored).

### HTTPS and the real client IP

The bundled Nginx speaks plain HTTP and, by default, listens only on `127.0.0.1:8080`. Terminate TLS in front of it with a load balancer, a reverse proxy, or a Cloudflare Tunnel (`cloudflared tunnel --url http://localhost:8080`; a quick tunnel gets a new URL on every restart, so use a named tunnel for anything lasting).

Behind a tunnel or CDN, Nginx would otherwise see the tunnel's address for every visitor, which breaks the audit log, login limits and IP blocking. `nginx/nginx.conf` trusts the client-address header only from one address (`set_real_ip_from 192.168.65.1`, the Docker Desktop gateway). On other hosts, change it to the address your proxy log shows as `remote=`, rebuild the proxy (`docker compose -f docker-compose.prod.yml up -d --build proxy`), and never trust `0.0.0.0/0`. Set `CORS_ALLOWED_ORIGINS` to the public URL and recreate the backend.

### Data retention

With `RETENTION_DAYS=N`, every hour the backend writes data older than N days to CSV files in `ARCHIVE_DIR` and then deletes it from the database:

- events (`auth_events-<time>.csv`),
- alerts that have been closed for N days, with their history (`alerts-<time>.csv`, `alert_status_history-<time>.csv`).

Open alerts, attack sessions and the audit log are never removed. A row is deleted only after the CSV is written and flushed to disk. If the archive folder cannot be written, nothing is deleted, and the failure is logged and recorded in the audit log (`retention.purge`). Cells starting with `=`, `+`, `-` or `@` are neutralised so a spreadsheet cannot run attacker text as a formula.

`ARCHIVE_DIR` is a folder on the machine running Docker (default `./archive`). The container runs as UID 10001, so make the folder writable by it:

```bash
mkdir -p ~/Downloads/BruteForceGuard-archive
setfacl -m u:10001:rwx -d -m u:10001:rwx ~/Downloads/BruteForceGuard-archive
```

The CSVs are the only copy of deleted data, so keep them.

### Backups

```bash
scripts/backup_db.sh                       # writes backups/bfg-<time>.dump, keeps 14 days
scripts/restore_db.sh backups/<file>.dump  # overwrites current data; stop the backend first
# daily at 02:30:
# 30 2 * * * cd /path/to/BruteForceGuard-main && scripts/backup_db.sh >> backups/backup.log 2>&1
```

Both scripts were tested against the production stack. A backup on the same disk does not survive a disk failure, so copy `backups/` elsewhere. **`docker compose ... down -v` deletes the database volume**; use plain `down` to stop the stack.

### Notifications, metrics and logs

- **Webhook:** set `ALERT_WEBHOOK_URL`. The message carries `text` (Slack, Teams) and `content` (Discord). **Email:** set the `SMTP_*` and `ALERT_EMAIL_*` variables. Both run in the background and can never delay ingestion.
- **Metrics:** `GET /metrics` (Prometheus format) is available to scrapers on the Docker network at `backend:8000`. Nginx answers `404` for it publicly.
- **Logs:** containers rotate their logs (3 files of 10 MB each). For central storage, change the `x-logging` driver in `docker-compose.prod.yml`.

### Updating

```bash
git pull
docker compose -f docker-compose.prod.yml up -d --build
python3 scripts/smoke_stack.py --base-url http://localhost:8080 --password '<admin password>' --ingest-token '<token>'
```

The backend image applies database migrations on start. After redeploying only the backend, restart the proxy.

## 12. Security model

| Area | How it is protected |
|---|---|
| **Passwords** | Salted PBKDF2-HMAC-SHA256 with the iteration count stored in each hash. Never stored or logged in plain text. |
| **Sessions** | The token is shown once at login; only its SHA-256 hash is stored. Sessions are revoked on logout, password change, role change and deactivation. |
| **Roles** | Decided on the server from the credential. A client-supplied header never grants a role. |
| **Login abuse** | App lockout per address and account, plus a proxy limit of 30 requests a minute per address (burst 10). |
| **Event ingest** | Bearer token required in production, checked in constant time. Rate limited per address (20 per second, burst 100, 10 in flight). |
| **Audit log** | Append-only in three layers: read-only API, ORM guards, database triggers. |
| **Secrets** | Redacted before they reach the audit log; kept in `.env`, never in the browser bundle. |
| **Spreadsheet injection** | CSV exports and archives neutralise formula characters. |
| **Notifications** | Attacker-controlled text is flattened to one line so it cannot inject email headers or fake lines. |
| **Supply chain** | Pinned dependencies, Dependabot, and CI runs `pip-audit` and `npm audit`. |
| **Network** | Only the proxy publishes a port, bound to localhost by default. The database and API are internal. |

BruteForceGuard is a defensive tool. Use it only on systems and logs you are authorised to monitor.

## 13. Architecture and repository layout

**Stack:** Python 3.12, FastAPI, SQLAlchemy 2, Alembic, psycopg 3, scikit-learn · PostgreSQL 17 (tests use in-memory SQLite) · React 19, TypeScript, Vite, Tailwind CSS 4, React Router, Recharts · Docker Compose with an Nginx reverse proxy that serves the dashboard and forwards `/api`.

```
backend/
  app/api/            routers (events, alerts, sessions, auth, users, audit, config, live, health, ...)
  app/services/       detection engine and detectors, alert lifecycle, correlation, audit, retention, notifications
  app/intelligence/   risk scoring, reputation, MITRE mapping, ML anomaly detector
  app/models/ schemas/ crud/ db/ core/   data layer, validation, settings
  alembic/versions/   migrations 0001 to 0010
  tests/              713 tests (unit, e2e flows, performance, reliability)
frontend/src/         pages/, components/, api/ (typed clients), hooks/, lib/ (pure helpers)
collectors/           log parsers and sender examples (Linux, Windows, JSON)
scripts/              seed_demo.py, smoke_stack.py, ci_stack_test.sh, backup_db.sh, restore_db.sh
nginx/                Dockerfile and config (security headers, rate limits, real-IP handling)
detection-rules/      the rules in YAML (documentation only; the engine does not read them)
docs/                 phase reports and runbooks
.github/              CI workflow and Dependabot
```

## 14. API overview

Base path `/api/v1`. The interactive docs at `/docs` exist in development only.

| Area | Endpoints | Access |
|---|---|---|
| Events | `POST /events/` (ingest), `GET /events/`, `/events/groups`, `/events/{id}` | ingest token / signed-in |
| Alerts | `GET /alerts/`, `/alerts/stats`, `/alerts/export`, `/alerts/{id}`, `/alerts/{id}/history`, `PATCH /alerts/{id}` | signed-in |
| Sessions | `GET /attack-sessions/`, `/{id}`, `/stats/active`, `POST /{id}/close` | signed-in |
| Blocklist | `GET /blacklist/`, `POST /blacklist/`, `DELETE /blacklist/{id}` | read: signed-in; write: admin |
| Auth | `POST /auth/login`, `POST /auth/logout`, `GET /auth/me` | public / signed-in |
| Users | `GET/POST /users/`, `PATCH /users/{id}` | admin |
| Dashboard | `GET /dashboard/summary`, `/dashboard/analytics` | signed-in |
| Intelligence | `GET /intelligence/ip/{ip}`, `/reputation/{ip}`, `/mitre/{id}` | signed-in |
| Audit | `GET /audit/` | admin |
| Config | `GET/PUT /config/`, `POST /config/reset` | admin |
| Live | `GET /live/updates` (change feed behind the live dashboard) | signed-in |
| Health | `GET /health`, `/health/ready`, `/health/status` | public / public / signed-in |

Create an analyst:

```bash
curl -X POST "$BFG_URL/api/v1/users/" -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"<a strong password>","role":"analyst"}'
```

## 15. Development and testing

```bash
# Backend (Python 3.12 in CI and Docker; also runs on newer versions)
python3 -m venv .venv && source .venv/bin/activate
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
cp .env.example .env     # set DATABASE_URL to a PostgreSQL database for the app
cd backend && alembic upgrade head && uvicorn app.main:app --reload --port 8000

# Frontend (Node 22), in another terminal
cd frontend && npm install && npm run dev        # http://localhost:5173
```

`docker compose up -d --build` starts a minimal stack (database and API) for development.

| Check | Command |
|---|---|
| Backend tests (SQLite, no database needed) | `cd backend && python -m pytest -q` (about 3 to 5 minutes) |
| Frontend tests | `cd frontend && npm run test -- --run --pool=threads` |
| Lint and build | `cd frontend && npm run lint && npm run build` |
| Real stack on PostgreSQL (builds and removes its own throwaway stack) | `scripts/ci_stack_test.sh` |

Run one test file while working, and the full suites before each commit. The real-stack script uses the production compose file's fixed container names, so stop another copy with `docker compose -f docker-compose.prod.yml down` first. CI (`.github/workflows/ci.yml`) runs the backend tests, the frontend lint, tests and build, a dependency audit, and the real-stack script.

Schema changes need a new Alembic migration; never edit an old one. A test fails if a model column has no migration.

## 16. Measured performance

Measured against PostgreSQL 17 with 1.5 million events, where one attacking address owned 300,000 of them:

- One detector query was **299 ms with a reused generic query plan and 11 ms with a plan built for the real values** during an attack. The backend now asks PostgreSQL for custom plans (`DB_FORCE_CUSTOM_PLANS`).
- Source-IP reputation is **one SQL aggregate** and no longer loads every event of the address into memory.
- Detector queries skip the large `raw_event` and `user_agent` columns they never read.
- The per-request blocklist check dropped from **2 database queries to 0** on repeat requests (a 5-second cache that is cleared the moment you block or unblock).
- A flood of 500 ingests from one address, 40 at a time, now returns only `200` and `429`. Before the pool and rate-limit changes the same kind of flood produced `500` and `504` errors.

## 17. Limitations and roadmap

- **Blocking is not enforced on your systems.** It is stored in BruteForceGuard and applied to its own API. Pushing blocks to a firewall, WAF or web server is left to you. The feed and check endpoints are there to pull from, but nothing pushes.
- **The ML detector is unvalidated on real attacks.** Only synthetic results exist.
- **Region blocking is a placeholder.** `REGION` entries exist, but there is no geolocation source behind them. Single addresses and ranges work.
- **No built-in HTTPS.** Terminate TLS in front of it.
- **One backend replica.** There is no horizontal-scaling configuration. The blocklist cache is per process.
- **Detection runs inside the ingest request.** That is simple and fast enough for small teams; a queue would only be worth adding at much higher volume.
- **Offline threat intelligence only.** There is no external feed such as AbuseIPDB, by design. An operator can add indicators locally.
- **No central log storage.** Logs rotate locally.
- **The bundled collectors are examples.** The Linux one replays a sample file; use the SSH tail script in section 9 for a live feed.

Ideas not built yet: a view for the ML "why" details, a local language model to draft alert explanations.

## 18. Troubleshooting and FAQ

| Symptom | Likely cause and fix |
|---|---|
| `401` on `POST /events/` | Missing or wrong token. Check `INGEST_API_TOKENS` and the `Authorization: Bearer ...` header. |
| `403` on any request | The sender's own IP is on the blocklist, or the token is wrong. |
| `422` | The body has an unknown field, a bad IP, a bad `result`, or a timestamp without a valid format. The response names the field. |
| `429` | You exceeded 20 events per second or 10 in flight from one address. Slow down or retry later. |
| The app will not start in production | The log names the setting: a placeholder password, no `INGEST_API_TOKENS`, a wildcard CORS origin, or a non-PostgreSQL database. |
| Events arrive, no alerts | Below the threshold for that `service`. Send more failures for one account, check `service`, and check Settings. |
| Alerts show one IP for everyone | Your app reports the proxy's address. See [the real IP](#get-the-real-client-ip-right). |
| The ML detector never fires | It needs 300 windows of normal history first, and it ignores addresses another detector already flagged. |
| Data disappeared after a week | Retention (`RETENTION_DAYS=7`). The CSVs are in `ARCHIVE_DIR`. |
| Retention logs an error and deletes nothing | `ARCHIVE_DIR` is not writable by UID 10001. See the `setfacl` command in section 11. |
| The dashboard shows an old version | Hard-refresh the browser (Ctrl+Shift+R) after rebuilding. |
| Login fails after a tunnel restart | The tunnel URL changed. Update `CORS_ALLOWED_ORIGINS` and recreate the backend. |

**Can it block attackers automatically?** Not on your systems yet. See [section 17](#17-limitations-and-roadmap).
**Does it send my data anywhere?** No. It makes no outside calls except the webhook and SMTP server you configure.
**Is it a SIEM?** No. It focuses on one job, authentication attacks, and does it well and simply.
**How much data can it hold?** The queries were measured with 1.5 million events. Use retention to keep the table small.

## 19. More documentation

| Document | Contents |
|---|---|
| [`docs/phase-5-validation.md`](docs/phase-5-validation.md) | End-to-end pipeline validation and detector tests |
| [`docs/phase-7-security-intelligence.md`](docs/phase-7-security-intelligence.md) | Risk scoring, reputation, threat indicators, MITRE |
| [`docs/phase-8-testing-performance-reliability.md`](docs/phase-8-testing-performance-reliability.md) | Regression, performance and reliability testing |
| [`docs/phase-9-deployment-productionization.md`](docs/phase-9-deployment-productionization.md) | Production deployment, runbooks, backup and restore |
| [`BRAIN.md`](BRAIN.md) | Detailed technical reference of the whole codebase (also the context file for AI coding agents) |
| [`.kiro/steering/design.md`](.kiro/steering/design.md) | UI design rules and the usability principles applied |
| [`.env.example`](.env.example) | Every setting, with comments |

## License

Released under the [MIT License](LICENSE). It is provided as is, without warranty.

---

*BruteForceGuard is a defensive security tool. Use it only on systems and logs you are authorised to monitor.*
