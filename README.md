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

BruteForceGuard watches **login attempts**. Your web app, API, SSH server or any other system tells it about each attempt (who tried, from which IP address, success or failure). It does the rest: detection, risk score, alerts. You do not install anything inside BruteForceGuard, and it never needs your passwords or your users' data.

```
 your system ──(1) one small HTTPS request per login attempt──▶ BruteForceGuard ──▶ alerts, risk score
 (web app, SSH, API...)                                              │
        ▲                                                            │
        └────────(2) optional: pull the list of blocked IPs ◀────────┘
```

**Time needed:** about 10 minutes for the first system, 5 minutes for each one after that.

### The short version

1. Sign in as an admin and open **Protected Systems**. Add the system and **copy the token** (shown once).
2. Pick one way to send events: the **log agent** (SSH servers, website logs), the **client file** or a **code snippet** (your own app).
3. Set three values on the monitored system: `BFG_URL`, `BFG_TOKEN`, `BFG_SOURCE`.
4. Trigger a failed login. The **Last event** column on Protected Systems changes from "Nothing received yet" to a time.
5. Optional: pull the blocklist into your firewall or nginx so blocks are enforced.

The rest of this section explains each step.

### Before you start

| You need | Why |
|---|---|
| A BruteForceGuard that is running (section 7) | It receives the events. |
| An **admin** account | Only admins can connect systems. Analysts see "Admin access required" and the API answers `403`. This stops an ordinary user from pointing BruteForceGuard at systems or domains they do not own. |
| The system's **public address** (for example `shop.example.com`) and what kind of login it has | You enter them in step 1. |
| Network access from the system to BruteForceGuard | See [reaching BruteForceGuard](#reaching-bruteforceguard-from-your-system). |
| Permission to change the monitored system | You will add an agent or a few lines of code. |

### Step 1: Register the system

1. Sign in as an admin and open **Protected Systems** in the sidebar (or press `g` then `p`).
2. Fill in the form:

   | Field | What to enter | Rules |
   |---|---|---|
   | **Name** | A short label, for example `shop` or `web01`. This is the `source` of every event the system sends. | 1-50 characters: letters, digits, `.`, `_`, `-`. Must be unique. |
   | **Domain** | The domain, subdomain or host name you protect, for example `shop.example.com`. | Host name only. No `https://`, path, port or `*` wildcard. Saved in lower case. Must be unique. |
   | **Login type** | `web` (login form), `api` (token endpoint), `ssh`, `rdp` or `other`. | Decides the detection thresholds, see below. |

3. Click **Add system**. The page shows the **token** (it starts with `bfg_`).
4. **Copy the token now and store it in your password manager.** It is shown only once. BruteForceGuard keeps only a hash, so nobody (including you) can read it again. If you lose it, use **Rotate token**.
5. Click **Setup steps** next to the system any time to get copy-paste commands with your address and name filled in.

**Pick the login type carefully.** Detection thresholds depend on it:

| Your login is | Login type | Failures that trigger the single-account alert (default) |
|---|---|---|
| SSH | `ssh` | 5 |
| RDP or Windows logon | `rdp` | 5 |
| Website login form | `web` | 10 |
| API / token endpoint | `api` | 20 |
| Anything else | `other` (uses the SSH defaults) | 5 |

An admin can change the numbers in **Settings**.

**What the server enforces for you:**

- Only admins can add, rotate or revoke a system.
- **One token per system, tied to its name.** A token is accepted only for events whose `source` equals that system's name. If a token leaks, it cannot be used to report as another system.
- **Allowed domains.** Set `PROTECTED_DOMAIN_ALLOWLIST=example.com,corp.example.org` in `.env` and admins can only register those domains and their subdomains (`app.example.com` is allowed, `badexample.com` is not). Leave it empty to allow any domain. Set it in production, so an admin can only onboard domains your organization owns.
- **Ingest is never open again.** As soon as one system is registered, events from callers without a valid token are refused, even if every system is revoked later.
- Adding, rotating and revoking are written to the **Audit Log** (never the token).
- If an event leaves out `service` or `hostname`, the system's login type and domain are filled in.

**Scripting it instead of clicking:**

```bash
BFG_URL=https://bfg.example.com
TOKEN=$(curl -s -X POST "$BFG_URL/api/v1/auth/login" -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"<password>"}' | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")
curl -s -X POST "$BFG_URL/api/v1/systems/" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"shop","domain":"shop.example.com","service":"web"}'
# The response contains "token": "bfg_..." (shown once)
```

### Step 2: Choose how to send events

| Your system | Best method | Section |
|---|---|---|
| **Linux server with SSH** | Log agent, `ssh` mode | [A](#a-ssh-server-log-agent) |
| **Website behind nginx or Apache** where you cannot change the code | Log agent, `web` mode | [B](#b-website-log-agent-nginx-or-apache) |
| **Your own app in Python** (Django, Flask, FastAPI, scripts) | Client file | [C](#c-your-own-app-in-python) |
| **Your own app in Node.js** (Express and others) | Code snippet | [D](#d-your-own-app-in-nodejs) |
| **PHP or WordPress** | Code snippet | [E](#e-php-and-wordpress) |
| **Anything else** (Java, Go, C#, Ruby, a router, Windows/RDP, a shell script) | Plain HTTP request | [F](#f-any-other-language-device-or-windows) |

Reporting **from your app's login code** (C, D, E) gives the best detection, because the app knows the username and whether the password was right. A log agent (A, B) is the fastest to set up and needs no code change.

All methods use the same three settings:

| Setting | Value |
|---|---|
| `BFG_URL` | The address of BruteForceGuard, for example `https://bfg.example.com` |
| `BFG_TOKEN` | The token from step 1 |
| `BFG_SOURCE` | The **name** you gave the system in step 1 (exactly) |

Keep the token in an environment variable or a root-only file. Never put it in source code, a Git repository, or browser JavaScript.

#### A. SSH server (log agent)

The agent `collectors/agent/bfg_agent.py` follows the SSH log and reports every password and key attempt. It needs only Python 3 (tested with 3.14), has no dependencies, remembers where it stopped, survives log rotation, and retries while BruteForceGuard is unreachable. On the first run it starts at the **end** of the log, so old history is not replayed.

On the SSH server (Debian or Ubuntu; log file `/var/log/auth.log`):

```bash
# 1. Get the files from this repository
sudo mkdir -p /opt/bfg
sudo cp collectors/agent/bfg_agent.py /opt/bfg/
sudo cp collectors/agent/bfg-agent.service /etc/systemd/system/

# 2. Put the three settings in a file only root can read
sudo tee /etc/bfg-agent.env > /dev/null <<'EOF'
BFG_URL=https://bfg.example.com
BFG_TOKEN=bfg_paste_your_token_here
BFG_SOURCE=web01
EOF
sudo chmod 600 /etc/bfg-agent.env

# 3. Start it
sudo systemctl daemon-reload
sudo systemctl enable --now bfg-agent
sudo journalctl -u bfg-agent -f      # should say: following /var/log/auth.log as 'web01'
```

The service runs as `nobody` in the `adm` group, which can read `/var/log/auth.log` on Debian and Ubuntu. **On Red Hat, Rocky, Alma or Fedora** the log is `/var/log/secure`, which only root can read: edit `/etc/systemd/system/bfg-agent.service`, change the log path in `ExecStart`, and set `User=root` and remove the `Group=adm` line.

Without systemd (for a quick test), run it in the foreground:

```bash
export BFG_URL=https://bfg.example.com BFG_TOKEN=bfg_... BFG_SOURCE=web01
python3 /opt/bfg/bfg_agent.py ssh /var/log/auth.log
```

#### B. Website log agent (nginx or Apache)

Use this when you cannot change the application. The same agent reads the web server's access log and treats every `POST` to your login path as a login attempt:

```bash
python3 /opt/bfg/bfg_agent.py web /var/log/nginx/access.log --login-path /login
```

Install it as a service like in A, and change the `ExecStart` line of the unit file. How the agent decides:

| Response to `POST /login` | Reported as |
|---|---|
| `401`, `403`, `422` | failure |
| `200`, when you add `--ok-is-failure` (for apps that show the form again after a wrong password) | failure |
| `2xx` or `3xx` (a redirect after login) | success |
| Other `4xx`, any `5xx`, other paths, other methods | ignored |

Limits you should know:

- Access logs do **not** contain the username, so detections that compare accounts (spraying, distributed, failed-then-success) cannot tell accounts apart. Reporting from your app code (C, D, E) is better when you can.
- The log must be in the standard **combined** format.
- The address in the log is the address the web server saw. If another proxy or CDN sits in front, fix that first, see [the real client IP](#get-the-real-client-ip-right).
- The user running the agent must be able to read the log file (on Debian and Ubuntu, nginx logs are readable by the `adm` group).

#### C. Your own app in Python

Copy `collectors/agent/bfg_client.py` into your project. It uses only the standard library. Set `BFG_URL`, `BFG_TOKEN` and `BFG_SOURCE` in the app's environment, then call it where you check the password. Example for Flask (the same idea works in Django or FastAPI):

```python
import threading
from flask import request
from bfg_client import BFGClient, client_ip

bfg = BFGClient()                      # reads BFG_URL, BFG_TOKEN, BFG_SOURCE
TRUSTED_PROXIES = {"10.0.0.5"}         # your reverse proxy / load balancer; empty set if none

@app.post("/login")
def login():
    username = request.form["username"]
    ok = check_password(username, request.form["password"])
    ip = client_ip(request.remote_addr, request.headers, TRUSTED_PROXIES)
    # Background thread: a slow or unreachable BruteForceGuard never delays the login.
    threading.Thread(
        target=bfg.report,
        kwargs=dict(source_ip=ip, username=username, success=ok,
                    user_agent=request.headers.get("User-Agent")),
        daemon=True,
    ).start()
    ...
```

`report()` never raises. It returns `True` when the event was accepted. Always report **both** failures and successes: the "failed then success" detector (a possible takeover) needs the successes.

#### D. Your own app in Node.js

Node 18 or newer (uses the built-in `fetch`):

```js
const BFG_URL = process.env.BFG_URL.replace(/\/$/, "") + "/api/v1/events/";
const BFG_TOKEN = process.env.BFG_TOKEN;
const BFG_SOURCE = process.env.BFG_SOURCE;

export function reportLogin({ ip, username, ok, service = "web" }) {
  fetch(BFG_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${BFG_TOKEN}` },
    body: JSON.stringify({
      timestamp: new Date().toISOString(),
      source: BFG_SOURCE,
      source_ip: ip,
      username: String(username).slice(0, 255),
      result: ok ? "success" : "failure",
      service,
    }),
    signal: AbortSignal.timeout(3000),
  }).catch(() => {}); // monitoring must never break logins
}
```

In Express, call `reportLogin({ ip: req.ip, username: req.body.username, ok })` right after the password check. If a reverse proxy sits in front of your app, also set `app.set("trust proxy", 1)` (or the exact number of proxies), otherwise `req.ip` is the proxy's address.

#### E. PHP and WordPress

Plain PHP:

```php
function bfg_report(string $ip, string $username, bool $ok): void {
    $context = stream_context_create(['http' => [
        'method'  => 'POST',
        'header'  => "Content-Type: application/json\r\nAuthorization: Bearer " . getenv('BFG_TOKEN') . "\r\n",
        'content' => json_encode([
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
            'source'    => getenv('BFG_SOURCE'),
            'source_ip' => $ip,
            'username'  => substr($username, 0, 255),
            'result'    => $ok ? 'success' : 'failure',
            'service'   => 'web',
        ]),
        'timeout' => 3,
        'ignore_errors' => true,
    ]]);
    @file_get_contents(rtrim(getenv('BFG_URL'), '/') . '/api/v1/events/', false, $context);
}
```

**WordPress.** Add this to a small plugin or your theme's `functions.php`, and define the three values in `wp-config.php` (`define('BFG_URL', '...'); define('BFG_TOKEN', '...'); define('BFG_SOURCE', '...');`):

```php
function bfg_wp_report($username, $ok) {
    wp_remote_post(rtrim(BFG_URL, '/') . '/api/v1/events/', [
        'blocking' => false,            // do not wait for the answer
        'timeout'  => 3,
        'headers'  => ['Content-Type' => 'application/json', 'Authorization' => 'Bearer ' . BFG_TOKEN],
        'body'     => wp_json_encode([
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
            'source'    => BFG_SOURCE,
            'source_ip' => $_SERVER['REMOTE_ADDR'],   // see "the real client IP" if you use a proxy or CDN
            'username'  => substr((string) $username, 0, 255),
            'result'    => $ok ? 'success' : 'failure',
            'service'   => 'web',
        ]),
    ]);
}
add_action('wp_login_failed', function ($username) { bfg_wp_report($username, false); });
add_action('wp_login',        function ($username) { bfg_wp_report($username, true); });
```

#### F. Any other language, device or Windows

The whole contract is one HTTP request, so anything that can send it works:

```bash
curl -i -X POST "$BFG_URL/api/v1/events/" \
  -H "Authorization: Bearer $BFG_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"timestamp":"2026-12-10T14:05:00Z","source":"shop","source_ip":"203.0.113.50",
       "username":"alice","result":"failure","service":"web"}'
```

`200` with the stored event in the answer means it worked.

For Windows or RDP, a PowerShell function you can call from your own scheduled task or script (BruteForceGuard does not ship a Windows event-log reader):

```powershell
function Send-Bfg($ip, $user, $ok) {
  $body = @{
    timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    source    = $env:BFG_SOURCE
    source_ip = $ip
    username  = $user
    result    = $(if ($ok) { "success" } else { "failure" })
    service   = "rdp"
  } | ConvertTo-Json
  Invoke-RestMethod -Method Post -Uri "$($env:BFG_URL.TrimEnd('/'))/api/v1/events/" `
    -Headers @{ Authorization = "Bearer $env:BFG_TOKEN" } `
    -ContentType "application/json" -Body $body -TimeoutSec 5
}
```

**The event, field by field:**

| Field | Required | Notes |
|---|---|---|
| `timestamp` | yes | When the attempt happened. ISO 8601 with a time zone, for example `2026-12-10T14:05:00Z`. Use UTC. |
| `source` | yes | Must equal the **system name** from step 1 when you use that system's token. |
| `source_ip` | yes | The **client's real** IP address (IPv4 or IPv6). |
| `result` | yes | `success` or `failure`. |
| `username` | no | The account tried, up to 255 characters. Send it even if the account does not exist. |
| `service` | no | `web`, `api`, `ssh`, `rdp` or other. Filled in from the system's login type when left out. |
| `port` | no | 1-65535. |
| `hostname` | no | The host that handled the login. Filled in from the system's domain when left out. |
| `destination_ip` | no | The server address. |
| `user_agent` | no | Browser or client string. |
| `event_id` | no | Your own reference, up to 100 characters. |
| `raw_event` | no | Any JSON object (for example the original log record). Kept, not analysed. |

Unknown fields are rejected with `422`. **Never send passwords.**

**Four rules for every integration:**

1. **Send in the background with a short timeout and ignore errors.** A monitoring outage must never stop your users from logging in.
2. **Send from your server, never from browser JavaScript.** The token would be visible to every visitor.
3. **Send the visitor's real IP** (next section).
4. **Retry later, or drop, on `429`.** One address may send 20 events per second (burst 100, 10 in flight).

### Get the real client IP right

Detection and blocking are only as good as `source_ip`. Behind a reverse proxy, load balancer or CDN, your app sees the **proxy's** address unless you read the forwarded header. If you get this wrong, every attacker looks like the same address, and blocking that address blocks everyone.

- Use `X-Forwarded-For` (or `CF-Connecting-IP` on Cloudflare) **only when the request came from a proxy you control**. Anyone can send a fake header to your server directly.
- With `bfg_client.client_ip(remote_addr, headers, trusted_proxies)` you list your proxies once. Headers from anyone else are ignored, and the right-most address that is not one of your proxies is used.
- In Express use `app.set("trust proxy", ...)`. In nginx use the `real_ip` module (`set_real_ip_from` with your proxy's address). In Apache use `mod_remoteip`.
- Check it: log in from your own phone on mobile data and confirm the **Events** page shows that phone's address, not your server's.

### Reaching BruteForceGuard from your system

| Your setup | What to do |
|---|---|
| **Same machine** | Use `http://localhost:8080`. |
| **Same private network** | Use the host's private address. Set `HTTP_BIND=0.0.0.0` in `.env` (the proxy listens on `127.0.0.1` by default) and allow the port in your firewall. |
| **Over the internet** | Put HTTPS in front: a reverse proxy, a load balancer, or a Cloudflare Tunnel (see [section 11](#11-going-to-production)). Never expose the plain HTTP port, because the token travels in every request. |

If the monitored system's own address is on the BruteForceGuard blocklist, its events are refused with `403`.

### Step 3: Check that it works

1. **Send a failed login** from the system (a wrong SSH password, a wrong website password), or run the curl command from section F.
2. Open **Protected Systems**. The **Last event** column should change from "Nothing received yet" to "a few seconds ago", and the **Events** count goes up. The page refreshes by itself.
3. Open **Events**. Your attempt is listed with the source address.
4. **See an alert.** Send more failures for one account from one address than the threshold for your login type (table in step 1). With a `web` system the default is 10 failures within 5 minutes:

   ```bash
   for i in $(seq 1 12); do
     curl -s -o /dev/null -w "%{http_code} " -X POST "$BFG_URL/api/v1/events/" \
       -H "Authorization: Bearer $BFG_TOKEN" -H "Content-Type: application/json" \
       -d '{"timestamp":"'"$(date -u +%FT%TZ)"'","source":"'"$BFG_SOURCE"'","source_ip":"203.0.113.50","username":"alice","result":"failure","service":"web"}'
   done; echo
   ```

   You should see twelve `200`s and, within seconds, a new alert under **Alerts**. These test events stay in your data (until retention removes them), so use a test address like `203.0.113.50`, which is reserved for documentation.
5. The ML detector needs about 300 ten-minute windows of normal traffic before it switches on, so expect only the rule detectors at first.

**If it does not work:**

| You see | Cause and fix |
|---|---|
| `401 Authentication required to submit events` | The token is wrong, was rotated, or the system was revoked. Check that the header is `Authorization: Bearer bfg_...` with no extra spaces or quotes. |
| `403 This token may only send events with source '...'` | `BFG_SOURCE` is not exactly the system name from step 1. |
| `403 Forbidden: Your IP address is blacklisted.` | The monitored system's own address is on the blocklist. Remove it in **IP Management**. |
| `422` | The body has an unknown field, a bad IP, a bad `result`, or a bad timestamp. The answer names the field. |
| `429` | More than 20 events per second or 10 in flight from one address. Slow down. |
| Connection refused, timeout, certificate error | The system cannot reach `BFG_URL`. See [reaching BruteForceGuard](#reaching-bruteforceguard-from-your-system). |
| `200`, but no alert | Below the threshold for that login type. Send more failures for one account, check the login type, and check **Settings**. |
| Agent running, **Last event** stays empty | `sudo journalctl -u bfg-agent -n 50`. Wrong log path, no read permission, or no new login attempts since it started. |
| One IP for all attackers | Your app reports the proxy's address, see [the real client IP](#get-the-real-client-ip-right). |

### Step 4: Enforce blocks on your system (optional)

BruteForceGuard **detects, explains and records**. Blocking an address in the dashboard stops that address using BruteForceGuard's own API, but it does not change your web server or firewall by itself. To enforce it there, **pull the blocklist** from your system. It accepts a system token (or a signed-in user):

| Request | Answer |
|---|---|
| `GET /api/v1/feed/blocklist?format=text` | One address or CIDR range per line. |
| `GET /api/v1/feed/blocklist?format=nginx` | `deny 203.0.113.9/32;` lines, ready for an nginx `include`. |
| `GET /api/v1/feed/blocklist?format=json` | `{"generated_at": "...", "networks": [...]}` |
| `GET /api/v1/feed/check?ip=203.0.113.9` | `200` if allowed, `403` if blocked. |

Active **blocklist** entries are included: single addresses become `/32` (or `/128`) and ranges become CIDR blocks. Expired entries are left out. Region entries are skipped, and whitelist entries are **not** subtracted.

**nginx example.** Create the script `/usr/local/bin/bfg-sync-blocklist.sh` (make it executable, with `BFG_URL` and `BFG_TOKEN` set in its environment or at the top):

```bash
#!/bin/sh
set -e
curl -fsS --max-time 20 -H "Authorization: Bearer $BFG_TOKEN" \
  "$BFG_URL/api/v1/feed/blocklist?format=nginx" -o /etc/nginx/bfg-deny.conf.new
mv /etc/nginx/bfg-deny.conf.new /etc/nginx/bfg-deny.conf   # only reached when the download worked
nginx -t && nginx -s reload
```

Run it once by hand, then every minute from cron (`* * * * * root /usr/local/bin/bfg-sync-blocklist.sh`). In your nginx `server { }` block add:

```nginx
allow 198.51.100.10;                 # your own admin address, so you can never lock yourself out
include /etc/nginx/bfg-deny.conf;    # create it empty first: touch /etc/nginx/bfg-deny.conf
```

If BruteForceGuard is down, the download fails and your last good list stays in place. nginx must see the real client address for this to work (see [the real client IP](#get-the-real-client-ip-right)). For other firewalls, use `format=text` and load the list with your tool of choice.

You can also call `/api/v1/feed/check` for each request, but then every page view depends on BruteForceGuard being up, so the pull method above is the safer choice.

### Managing connected systems

All of this is on the **Protected Systems** page and needs the admin role.

| Task | How |
|---|---|
| **Lost or leaked token** | Click **Rotate token**. The old token stops working at once. Put the new token into the system's `BFG_TOKEN` and restart the agent or app (`sudo systemctl restart bfg-agent`). |
| **Stop a system** (decommissioned, compromised) | Click **Revoke** and confirm. Its token is refused immediately. Its history stays. |
| **Start a revoked system again** | **Rotate token** issues a new token and re-activates it. |
| **See who did what** | **Audit Log**: `System added`, `System token rotated`, `System revoked`, with the admin's name. |
| **Several systems** | Add each one separately, with its own name and token. One leaked token then affects one system only. |
| **Delete a system** | Not possible, only revoke. This keeps the audit trail and the event history intact. |

**Good habits:** one token per system, set `PROTECTED_DOMAIN_ALLOWLIST` in production, rotate tokens when someone who knew them leaves, and look at **Last event** now and then. A system that was busy and has gone quiet is a sign the agent stopped.

### Older method: shared ingest tokens

The shared tokens in `INGEST_API_TOKENS` (`.env`) still work for existing collectors and scripts, and production mode still requires at least one. They are not tied to a system or a source name, and changing them means editing `.env` and recreating the backend, so prefer registered systems for anything new:

```bash
openssl rand -hex 32
# .env:  INGEST_API_TOKENS=<token>          (several allowed, comma-separated)
docker compose -f docker-compose.prod.yml up -d --force-recreate backend
```

The old collectors in `collectors/` (SSH parser, Windows parser, JSON parser, `collect_and_send.py` demo) read `BFG_API_URL` (the full URL ending in `/api/v1/events/`) and `BFG_INGEST_TOKEN`. They are examples and building blocks, not daemons. Note that the Windows parser always sets `source` to `windows`, so with a registered system you would have to name the system `windows`.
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
- **The bundled collectors are examples.** The Linux one replays a sample file; use the log agent in section 9 (`collectors/agent/bfg_agent.py`) for a live feed.

Ideas not built yet: a view for the ML "why" details, a local language model to draft alert explanations.

## 18. Troubleshooting and FAQ

| Symptom | Likely cause and fix |
|---|---|
| `401` on `POST /events/` | Missing, wrong, rotated or revoked token. Check the system on **Protected Systems** and the `Authorization: Bearer ...` header. See section 9, step 3. |
| `403` on `POST /events/` | Either `source` is not the system's name (the message says which name the token allows), or the sender's own IP is on the blocklist. |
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

**Can it block attackers automatically?** It decides and lists them. Your firewall or nginx pulls that list ([section 9, step 4](#step-4-enforce-blocks-on-your-system-optional)), but nothing pushes it. See [section 17](#17-limitations-and-roadmap).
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
