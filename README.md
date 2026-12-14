# BruteForceGuard

**The idea.** BruteForceGuard is a self-hosted tool that watches login events (SSH, RDP, web) and detects brute-force attacks in real time. It is built for small teams and sysadmins who cannot afford a SIEM.

## Run it

```bash
cp .env.example .env
# edit .env: set POSTGRES_PASSWORD (and the same password inside DATABASE_URL)
#            and AUTH_BOOTSTRAP_ADMIN_PASSWORD (the first admin login)
docker compose -f docker-compose.prod.yml up -d --build
# open http://localhost:8080 and sign in as "admin"
```

Development setup, tests and configuration are described further down.

### Before you expose it to others (hosted demo)

- Set `APP_ENV=production` and `CORS_ALLOWED_ORIGINS=https://your-host` in `.env` (production mode turns off the
  API docs and enforces the checks below).
- Set strong values in `.env`: `POSTGRES_PASSWORD` (and the same one inside `DATABASE_URL`) and
  `AUTH_BOOTSTRAP_ADMIN_PASSWORD`. With `APP_ENV=production` the app refuses to start if either
  still contains the `change-this` placeholder.
- Set `INGEST_API_TOKENS` to a long random value, and give the same value to collectors and
  `scripts/seed_demo.py` as `BFG_INGEST_TOKEN`. With `APP_ENV=production` the app refuses to start
  without it, because otherwise anyone who can reach the URL can inject fake events.
- For a public demo, treat the admin login as throwaway: an admin can block IPs and read the audit log. Give
  viewers an `analyst` account (`POST /api/v1/users/`) and reset the demo with `docker compose -f docker-compose.prod.yml down -v`.
- Put TLS in front (load balancer or CDN). Behind a CDN, restore the real client address in Nginx
  first, or the audit log, login limits and IP blocking will see the CDN.
- Alerts can also go to email: set `SMTP_HOST`, `ALERT_EMAIL_FROM` and `ALERT_EMAIL_TO` in `.env` (see
  `.env.example`). It sends the same new alerts as the webhook, never delays ingestion, and never logs the password.
- **Learned anomaly detection.** A scikit-learn IsolationForest learns this site's normal login behaviour (10-minute
  windows per source address, from stored events; addresses that already alerted are left out) and raises an
  `Anomalous Behavior (ML)` alert, with the features that stand out, when an address's failures look unlike it.
  It catches attacks that stay under the fixed rule limits and stays quiet for an address another detector has
  already flagged. It is inert until it has `ANOMALY_MIN_TRAINING_WINDOWS` windows of history (a fresh install
  or the demo seeder never triggers it), keeps no model file, and can be turned off with `ANOMALY_ENABLED=false`.
  Quality was measured on synthetic traffic only, so treat the numbers as a best case until it has run on real data.
- **Data retention.** With `RETENTION_DAYS=7` (the `.env.example` default; `0` turns it off), every hour the backend
  writes events older than 7 days, and alerts closed for 7 days with their history, to CSV files in `ARCHIVE_DIR`
  (`auth_events-<time>.csv`, `alerts-<time>.csv`, `alert_status_history-<time>.csv`), then deletes them from the database.
  Open alerts, attack sessions and the audit log are never removed. Rows are deleted only after the CSV is written and
  flushed; if the folder is not writable nothing is deleted and the failure is logged and audited (`retention.purge`).
  `ARCHIVE_DIR` is a folder on the machine running Docker (point it at your Downloads folder on a laptop; on a remote
  server the files stay on that server). The container user (UID 10001) needs write access:
  `mkdir -p ~/Downloads/BruteForceGuard-archive && setfacl -m u:10001:rwx -d -m u:10001:rwx ~/Downloads/BruteForceGuard-archive`.
  Deleted data can only be recovered from these CSVs, so keep them.
- Event ingest is limited per client address at the proxy: 10 requests in flight and 20 per second (burst 100); more
  gets HTTP 429. Collectors should retry on 429.
- Container logs rotate (3 x 10 MB per service). For central log storage, change the `x-logging` driver in
  `docker-compose.prod.yml` or run a log collector against the containers.
- Back up the database: `scripts/backup_db.sh` writes a compressed dump to `backups/` and removes dumps older
  than 14 days. Run it daily with cron: `30 2 * * * cd /path/to/BruteForceGuard-main && scripts/backup_db.sh >> backups/backup.log 2>&1`.
  Restore with `scripts/restore_db.sh backups/<file>.dump` (stop the backend first; it overwrites current data).
  Copy dumps off the host, since a backup on the same disk does not survive a disk failure.
- After redeploying only the backend, restart the proxy: `docker compose -f docker-compose.prod.yml restart proxy`.
- Check the live stack: `python scripts/smoke_stack.py --base-url <url> --password <admin password> --ingest-token <token>`.

## Demo script

About five minutes. Start with the stack running and an empty dashboard.

1. **Sign in** at http://localhost:8080 as `admin` with your bootstrap password.
2. **Replay an attack** in a terminal. It sends 3 attackers (password spraying, brute force, account takeover) with a short pause between events:
   ```bash
   python scripts/seed_demo.py --base-url http://localhost:8080   # add --token <ingest token> (required in production mode)
   ```
3. **Watch the Dashboard.** New alerts appear within about 5 seconds, no reload.
4. **Open the critical alert** (`failed_then_success`, from 203.0.113.30). Click its row for the quick panel (explanation, evidence, related events, IP reputation), then **View details** for the full page: risk score and factors, MITRE ATT&CK technique, and the linked attack session.
5. **Triage it.** In the panel, click Acknowledge. The change is stored with your username and shows in the alert history.
6. **Block the attacker.** Click "Block Source IP" in the panel and confirm, then open IP Management to show the entry. The Audit Log records it.

Running the seeder again is safe: repeat detections merge into open alerts (an acknowledged alert gets a new one). To start clean, run `docker compose -f docker-compose.prod.yml down -v`.

---


**Authentication threat detection & brute-force monitoring platform.**

BruteForceGuard ingests authentication events (SSH, RDP, web logins, …) from
Linux, Windows, or JSON log sources, detects brute-force and credential abuse
in real time, correlates related events into attack sessions, and presents the
results in an analyst dashboard with risk scoring, MITRE ATT&CK mapping,
RBAC, and a full security audit trail — all self-hosted, with no external
threat-intelligence dependency.

> Version **0.5.0** · Phases 1–9 complete · Backend **643 tests** ✅ ·
> Frontend **220 tests** ✅

---

## Table of contents

1. [Features](#features)
2. [Architecture](#architecture)
3. [Detection rules](#detection-rules)
4. [Tech stack](#tech-stack)
5. [Repository layout](#repository-layout)
6. [Quick start](#quick-start)
7. [Configuration](#configuration)
8. [API overview](#api-overview)
9. [Collectors](#collectors)
10. [Testing](#testing)
11. [Documentation](#documentation)
12. [Known limitations & roadmap](#known-limitations--roadmap)

---

## Features

- **6 detection rules** with service-specific thresholds and confidence
  ladders: single-account brute force, password spraying, distributed brute
  force, failed-then-success, credential stuffing, and low-and-slow attacks.
- **Attack-session correlation** — related detections are grouped into
  sessions (create / update / auto-close / expire) with per-type correlation
  keys and evidence.
- **Security intelligence (offline-first)** — deterministic, explainable risk
  scoring; behavioral source reputation from observed history; an
  operator-managed local IOC store; static MITRE ATT&CK mappings. Detection
  keeps working if enrichment fails or is disabled.
- **Alert lifecycle** — dedup/merge, confidence escalation, human-readable
  explanations, triage states (with history), and IP history.
- **Runtime configuration** — engine thresholds/tuning are editable at
  runtime through an admin-only, audited, versioned `PUT /api/v1/config/`
  endpoint with optimistic locking; changes apply to the live engine
  immediately and are re-applied on restart.
- **RBAC & authentication** — interactive login with `admin` / `analyst`
  roles; salted PBKDF2 password hashes; session tokens stored only as
  SHA-256 hashes and revoked on logout / password change / role change /
  deactivation.
- **Security audit log** — every sensitive action is recorded and queryable.
- **IP management** — blocklist/whitelist with HTTP-middleware enforcement.
- **System status page** — a dedicated `/status` view shows per-subsystem
  tri-state health (HEALTHY / DEGRADED / UNAVAILABLE) and operational
  metrics (last event, events processed, events/s, alerts, processing
  errors, queue depth) from the authenticated `GET /health/status`
  surface; liveness (`GET /health`) and readiness (`GET /health/ready`)
  are reported as distinct probes.
- **Alert notifications** — optional webhook (Slack, Discord, Teams or any URL) for new
  critical alerts, set with `ALERT_WEBHOOK_URL`; plus CSV export of any filtered alert list.
- **Prometheus metrics** — `GET /metrics` (events, alerts, sessions, blocklist, database up),
  internal only: scrape `backend:8000` from inside the Docker network. Nginx returns 404.
- **Health & readiness probes**, graceful shutdown, Alembic migrations,
  structured logging, CORS hardening, and a production Docker Compose stack
  behind an Nginx reverse proxy.

## Architecture

```
 collectors (linux / windows / json)          manual / test clients
        │                                              │
        └──────────────┬───────────────────────────────┘
                       ▼
            POST /api/v1/events/          (strict Pydantic validation)
                       │
                       ▼
              PostgreSQL 17  (auth_events)
                       │
                       ▼
        Detection engine (rule registry, 6 detectors,
        runtime-tunable thresholds & windows)
                       │
                       ▼
        Alert engine — dedup/merge, confidence ladders, evidence
                       │
                       ▼
        Correlation → attack sessions (create/update/close/expire)
                       │
                       ▼
        Intelligence enrichment (best-effort):
        reputation + local TI + MITRE + deterministic risk score
                       │
                       ▼
        REST API ──► React dashboard (RBAC-guarded, audited)
```

## Detection rules

| Rule | Default trigger | MITRE | Severity |
|------|-----------------|-------|----------|
| `single_account_bruteforce` | ≥ 5 failures, same IP + user, 300 s | T1110.001 | high |
| `password_spraying` | ≥ 5 users & ≥ 10 failures from one IP, 600 s | T1110.003 | high |
| `distributed_bruteforce` | ≥ 3 IPs & ≥ 10 failures on one user, 600 s | T1110 | high |
| `failed_then_success` | ≥ 3 failures strictly before a success, 300 s | T1110 | critical |
| `credential_stuffing` | ≥ 10 users & ≥ 20 failures from one IP, 600 s | T1110.004 | high |
| `low_and_slow` | ≥ 10 failures, same IP + user, 3600 s, ≥ 5 active intervals | T1110 | medium |

Thresholds are **per-service** (ssh, rdp, web, …), configurable at runtime
via the config API, and mirrored as documentation in
[`detection-rules/`](detection-rules/).

## Tech stack

| Layer | Technology |
|-------|------------|
| Backend | Python 3.12 · FastAPI · SQLAlchemy 2 · Alembic · psycopg 3 · pydantic-settings |
| Database | PostgreSQL 17 (production) · in-memory SQLite (test suite) |
| Frontend | React 19 · TypeScript · Vite · Tailwind CSS 4 · React Router 7 · Recharts |
| Tests | pytest (backend) · Vitest + Testing Library (frontend) |
| Deploy | Docker Compose · Nginx reverse proxy (serves SPA, proxies `/api`) |

## Repository layout

```
BruteForceGuard/
├── backend/                  FastAPI application
│   ├── app/
│   │   ├── api/              routers: events, alerts, attack_sessions, auth,
│   │   │                     users, dashboard, health, intelligence, audit,
│   │   │                     config, live, deps (+ v1/endpoints/blacklist)
│   │   ├── core/             Settings, detection tuning, security, logging
│   │   ├── services/         detection engine, correlation, alert lifecycle,
│   │   │                     explanation, config service, audit, auth
│   │   ├── intelligence/     risk scoring, reputation, local TI, MITRE
│   │   ├── models/           SQLAlchemy models (AuthEvent, Alert,
│   │   │                     AttackSession, User, SecurityAuditLog, …)
│   │   └── schemas/          Pydantic request/response models
│   ├── alembic/versions/     migrations 0001 → 0009
│   └── tests/                553 tests (incl. performance/ & reliability/)
├── frontend/src/
│   ├── pages/                Dashboard, Events, Alerts, Sessions, Analytics,
│   │                         IP Management, Audit Log, Settings
│   ├── components/           alert table & detail panel, session views,
│   │                         intelligence (risk/reputation/MITRE), layout, ui
│   └── api/                  typed API clients
├── collectors/               linux (auth.log), windows (Security log), json
├── detection-rules/          rule YAMLs (documentation source)
├── docs/                     phase 5/7/8/9 reference documents
├── nginx/                    reverse-proxy Dockerfile + config
└── docker-compose[.prod].yml dev / production stacks
```

## Quick start

### Prerequisites

- Docker + Docker Compose **(production / full stack)**, **or**
- Python 3.12, Node.js 20+, and PostgreSQL 17 (local development)

### Development

```powershell
# 1. Environment
cp .env.example .env        # then edit secrets

# 2. Backend
cd backend
..\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
alembic upgrade head        # or: set CREATE_ALL_ON_STARTUP=true (dev only)
uvicorn app.main:app --reload --port 8000

# 3. Frontend (new terminal)
cd frontend
npm install
npm run dev                 # http://localhost:5173
```

Bootstrap the first administrator by setting `AUTH_BOOTSTRAP_ADMIN_USERNAME`
and `AUTH_BOOTSTRAP_ADMIN_PASSWORD` in `.env`; the account is created on the
first API startup.

Minimal stack (database + API) with Docker:

```bash
docker compose up -d --build
```

### Production (Docker Compose)

```bash
cp .env.example .env        # APP_ENV=production, real secrets, INGEST_API_TOKENS, CORS origins
docker compose -f docker-compose.prod.yml up -d --build
```

- Only the **Nginx proxy** publishes a port (`HTTP_PORT`, default `8080`), bound to `127.0.0.1` so only a
  local tunnel or reverse proxy can reach it. Set `HTTP_BIND=0.0.0.0` only if clients connect to the port directly;
  then also review the `set_real_ip_from` trust in `nginx/nginx.conf`;
  PostgreSQL and the backend are reachable only on the internal network.
- The backend image runs `alembic upgrade head` before starting the API.
- Health: `GET /health` (liveness), `GET /health/ready` (readiness — config
  + database), `GET /health/status` (authenticated subsystem status +
  operational metrics behind the System Status page).

Full runbooks, backup/restore, migration, and security validation procedures
are in [`docs/phase-9-deployment-productionization.md`](docs/phase-9-deployment-productionization.md).

## Configuration

```bash
cp .env.example .env
```

Key variables (see `.env.example` for the complete reference):

| Variable | Purpose |
|----------|---------|
| `DATABASE_URL`, `POSTGRES_PASSWORD` | PostgreSQL connection (PostgreSQL required in production) |
| `APP_ENV` | `development` / `test` / `staging` / `production` — production enforces strict validation |
| `CORS_ALLOWED_ORIGINS` | Explicit origins required in production (wildcard rejected) |
| `AUTH_BOOTSTRAP_ADMIN_*` | First-run administrator |
| `AUTH_SESSION_TTL_MINUTES` | Login session lifetime (default 480 = 8 h) |
| `ALERT_TRIAGE_API_TOKENS` | Role-bound tokens for alert triage + audit access (fail-closed when unset) |
| `IP_MANAGEMENT_API_TOKENS` | Tokens for blocklist/whitelist writes |
| `RISK_WEIGHTS`, `RISK_LEVEL_BOUNDARIES`, `REPUTATION_LEVEL_BOUNDARIES` | Intelligence tuning |
| `PRIVILEGED_USERS`, `SERVICE_SENSITIVITY` | Risk-model inputs |
| `LOG_LEVEL`, `CREATE_ALL_ON_STARTUP` | Logging / legacy schema bootstrap (rejected in production) |

Detection thresholds themselves live in the database (`system_config`) and
are edited through **Settings → runtime configuration** or
`PUT /api/v1/config/` — not through environment variables.

## API overview

Base path `/api/v1` (interactive docs at `/docs` in development only):

| Area | Endpoints |
|------|-----------|
| Events | `POST/GET /events/`, `GET /events/groups`, `GET /events/{id}` |
| Alerts | `GET /alerts/`, `/stats`, `/{id}`, `/{id}/history`, `PATCH /{id}` |
| Sessions | `GET /attack-sessions/`, `/{id}`, `/stats/active`, `POST /{id}/close` |
| Auth | `POST /auth/login`, `POST /auth/logout`, `GET /auth/me` |
| Users (admin) | `GET/POST /users/`, `PATCH /users/{id}` |
| Dashboard | `GET /dashboard/summary`, `GET /dashboard/analytics` |
| Intelligence | `GET /intelligence/ip/{ip}`, `/reputation/{ip}`, `/mitre/{id}`, `/indicators` |
| Audit | `GET /audit/` |
| Config (admin) | `GET/PUT /config/`, `POST /config/reset` |
| Health | `GET /health` (liveness), `GET /health/ready` (readiness), `GET /health/status` (authenticated status + metrics) |

## Collectors

Shippers under [`collectors/`](collectors/) share common models/runner/sender:

- **Linux** — parses `auth.log` SSH failures/successes and forwards them.
- **Windows** — parses Security event log authentication entries.
- **JSON** — tails a JSON-lines log file.

Each targets `POST /api/v1/events/` (endpoint + token in `collectors/.env`).

## Testing

```powershell
# Backend — 643 tests, in-memory SQLite (no database needed)
cd backend
..\.venv\Scripts\python.exe -m pytest -q

# Frontend — 220 tests
cd frontend
npm run test -- --run

# Lint + production build
npm run lint
npm run build
```

## Documentation

| Document | Contents |
|----------|----------|
| [`docs/phase-5-validation.md`](docs/phase-5-validation.md) | End-to-end pipeline validation, thresholds, detector tests |
| [`docs/phase-7-security-intelligence.md`](docs/phase-7-security-intelligence.md) | Risk scoring, reputation, TI, MITRE architecture |
| [`docs/phase-8-testing-performance-reliability.md`](docs/phase-8-testing-performance-reliability.md) | Regression, performance benchmarks, reliability |
| [`docs/phase-9-deployment-productionization.md`](docs/phase-9-deployment-productionization.md) | Production deployment, runbooks, backup/restore, acceptance |

## Known limitations & roadmap

Documented in Phase 9; tracked as Phase 10 candidates:

- No CI pipeline yet (tests are run manually — commands above)
- Backups are scripted (`scripts/backup_db.sh`, `scripts/restore_db.sh`) but scheduling is yours: add the cron line below
- No TLS termination in-repo (terminate at a load balancer / CDN)
- No dependency vulnerability scanning wired into a pipeline
- No centralized log aggregation (stdout/stderr only)
- Single backend replica (no horizontal-scaling config), no proxy-level
  rate limiting
- **Phase 10 ideas:** Prometheus metrics, alerting integrations
  (webhook/email)

---

*BruteForceGuard is a defensive security tool. Use it only on systems and
logs you are authorized to monitor.*



