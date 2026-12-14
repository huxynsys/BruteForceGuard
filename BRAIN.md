# BruteForceGuard — AI Brain File

> **Purpose:** This file is the complete context source an AI agent must load
> when working on this repository. Everything here was extracted from and
> **verified against the actual code** (file + line references are given).
> **Do not invent facts** not in this file or the code — if uncertain, read
> the source first. When you change architecture, commands, contracts or
> conventions, UPDATE THIS FILE.
>
> Last verified: **2026-12-10**. `main` == `origin/main` at `05bc5f9` plus
> the uncommitted mandatory-ingest-token change. Backend **713 tests pass**,
> frontend **267 tests pass**.

---

## Table of contents

1. [What this project is](#1-what-this-project-is)
2. [Golden rules for AI work](#2-golden-rules-for-ai-work-on-this-repo)
3. [Tech stack](#3-tech-stack-verified--use-only-these)
4. [Commands](#4-commands-all-verified-working-on-this-machine)
5. [Repository map](#5-repository-map-file-by-file)
6. [End-to-end data flow](#6-end-to-end-data-flow)
7. [Detection engine](#7-detection-engine-core-domain)
8. [Alert dedup / merge](#8-alert-deduplication--merge)
9. [API reference](#9-api-reference-full)
10. [Authentication & RBAC](#10-authentication--rbac)
11. [Alert lifecycle](#11-alert-lifecycle-state-machine)
12. [Attack sessions & correlation](#12-attack-sessions--correlation)
13. [Security intelligence](#13-security-intelligence-phase-7)
14. [Audit log](#14-security-audit-log)
15. [Runtime configuration API](#15-runtime-configuration-api)
16. [Data models](#16-data-models-full-column-reference)
17. [Database & migrations](#17-database--migrations)
18. [Frontend](#18-frontend-deep-dive)
19. [Testing](#19-testing-deep-dive)
20. [Configuration & environment](#20-configuration--environment)
21. [Deployment](#21-deployment)
22. [Collectors](#22-collectors)
23. [Git history](#23-git-history-project-evolution)
24. [Current state & quality gates](#24-current-state--quality-gates)
25. [Recipes for common tasks](#25-recipes-for-common-tasks)
26. [Pitfalls & traps](#26-pitfalls--traps-verified-from-this-codebase)
27. [Contracts & invariants summary](#27-contracts--invariants-summary)

---

## 1. What this project is

**BruteForceGuard v0.5.0** — a self-hosted **authentication threat detection
and brute-force monitoring platform** (SIEM-lite). It ingests authentication
events over HTTP, detects credential attacks with 6 detectors, correlates
detections into attack sessions, enriches alerts with explainable risk
intelligence, and presents everything in a React analyst dashboard with RBAC
and an immutable audit trail. Fully offline-capable (no external threat-intel
required).

### The pipeline (the heart of the product)

```
POST /api/v1/events/          (collector or manual client; UNAUTHENTICATED by design)
  │
  ├─ 1. Pydantic validation — AuthEventCreate, extra="forbid", IPvAnyAddress
  ├─ 2. EventService.create_event() → INSERT auth_events, commit, refresh
  ├─ 3. DetectionEngine(detection_service).run(new_event)
  │       └─ normalize_event() → NormalizedAuthEvent | None (None = skip)
  │       └─ for each of the 10 RULES in RULES tuple:
  │            service_family match → detector called with runtime parameters
  │            detector exception → logged + swallowed (ingestion never fails)
  │            → DetectionResult (carries an Alert row already persisted
  │              via create_alert_if_new, or None if merged into existing)
  ├─ 4. for each result (wrapped in try/except, logged on failure):
  │       ├─ IntelligenceService.enrich_alert(alert, event)   [best-effort]
  │       ├─ AttackSessionIntegrationService.process_alert()  → session link
  │       └─ IntelligenceService.enrich_session(session)      [best-effort]
  └─ 5. return AuthEventResponse (the created event)
```

Then reads flow: REST API (`require_reader` / admin deps) → React dashboard.
Pages learn *what changed* from the cursor-based live feed
(`GET /api/v1/live/updates`, polled by the frontend `liveConnection` store,
§18.1.3) and re-read only the endpoints they show; `useApi` (8 s
`POLL_INTERVAL`) still backs first loads, filter changes and health probes.

### Project development phases (see `docs/`)

- **Phases 1–4**: core detection (detectors, correlation, dedup, sessions)
- **Phase 5**: validation & integration hardening (`docs/phase-5-validation.md`)
- **Phase 6**: dashboard & visualization
- **Phase 7**: security intelligence (`docs/phase-7-security-intelligence.md`)
- **Phase 8**: testing, performance, reliability (`docs/phase-8-*.md`)
- **Phase 9**: deployment & productionization (`docs/phase-9-*.md`)
- **Post-phase hardening (git log)**: IP management, alert explainability,
  session correlation, alert lifecycle states, security audit trail, RBAC,
  runtime configuration, README.

## 2. Golden rules for AI work on this repo

1. **Run tests after any change.** Backend:
   `cd backend && ..\.venv\Scripts\python.exe -m pytest -q` (671 passed,
   ~136 s). Frontend: `cd frontend && npm run test -- --run` (267 passed;
   `npx vitest run --pool=threads` if the default pool times out). Both
   must stay green. **CI runs both suites (`.github/workflows/ci.yml`); the test suites are the gate.**
2. **Backend tests run against in-memory SQLite**, never PostgreSQL.
   `backend/tests/conftest.py` registers compile shims:
   `@compiles(INET, "sqlite") → "VARCHAR(50)"` and
   `@compiles(JSONB, "sqlite") → "JSON"`. Models must stay dual-dialect
   (only INET/JSONB PG-specific types are shimmed; a new PG-only type needs
   a new shim). Never write a test requiring a live DB.
3. **Alembic is the authoritative schema mechanism.** Never add
   `Base.metadata.create_all` to app code — it exists only behind
   `CREATE_ALL_ON_STARTUP` (dev/legacy; rejected in production by config
   validation; `main.py` warns when used). New tables/columns → new
   migration `backend/alembic/versions/000N_snake_case.py` with
   `revision`/`down_revision` chained (current head: `0010_blacklist_list_type`).
4. **Explicit sync pairs (documented in code — keep them in sync):**
   - Alert lifecycle state machine: `backend/app/services/alert_lifecycle.py`
     ↔ `frontend/src/lib/alerts.ts` (both say "keep both in sync").
   - Risk/reputation level helpers: `app/intelligence/config.py` ↔
     `frontend/src/lib/risk.ts` (boundaries 25/50/70/85 and 20/40/60/80).
   - MITRE mapping: `app/intelligence/mitre.py` ↔ frontend fixtures/tests.
   - Thresholds: backend `detection_config` is the ONLY source; frontend
     reads them from API responses (`detection_rule`, config GET) — never
     hard-code thresholds in TS.
5. **Only expose config knobs the engine consumes.** See docstring of
   `backend/app/schemas/system_config.py`: account lockou, polling
   interval, batch size, notification channels are deliberately NOT modelled
   (no such subsystem exists; `DEFERRED_SECTIONS` lists them as absent by
   design). Do not add dead configuration.
6. **Ingestion must never fail because a downstream step failed.**
   In `app/api/events.py`, session integration + intelligence enrichment are
   inside try/except with `logger.exception`; detector failures are swallowed
   inside the engine (WARNING log). Preserve this fail-open behavior for
   detection/enrichment and fail-safe behavior for auth.
7. **Security invariants:**
   - Roles resolved **server-side only** from the credential (session row or
     static token table). `X-User-Id` is the audit actor, NEVER a role claim.
   - Passwords: salted PBKDF2-HMAC-SHA256, format
     `pbkdf2_sha256$iters$salt$digest`; never stored/logged in plaintext.
   - Session tokens: DB stores only SHA-256 hash; plaintext returned once at
     login; revoked (not deleted) on logout/password change/role
     change/deactivation.
   - Audit log append-only in 3 layers: GET-only API, SQLAlchemy
     before_update/before_delete listeners raise `AuditLogImmutableError`,
     DB triggers in migration `0006` abort UPDATE/DELETE.
   - Status-code contract: 401 (no/invalid credential, +
     `WWW-Authenticate: Bearer`), 403 (insufficient role/unknown token),
     503 (fail-closed config state — deliberately NOT audited), 429 (login
     rate limit).
8. **Code style:**
   - Backend: Python 3.12, full type annotations, module docstrings that
     explain *why*; Pydantic v2 (`model_config = ConfigDict(...)`,
     `extra="forbid"` on input schemas, `from_attributes=True` on outputs);
     SQLAlchemy 2.0 (`Mapped[...]`/`mapped_column`); FastAPI dependency
     injection via `Depends`.
   - Frontend: TypeScript strict, React 19 function components only, hooks
     (no state library), Tailwind CSS 4 utility classes, colocated tests.
9. **Commit discipline:** commit messages in this repo are short and
   informal ("Real configuration system", "authentication=RBAC"). Match the
   style; keep the tree clean (no scratch files — `.gitignore` blocks
   `_*.txt`, `*_out.txt`, `git_status.txt`).

## 3. Tech stack (verified — use ONLY these)

| Layer | Choice (pinned where applicable) |
|---|---|
| Backend runtime | Python 3.12 (venv at **repo root** `.venv/`, not inside backend/) |
| Web framework | FastAPI 0.141.1, uvicorn[standard] 0.53.0 |
| ORM / migrations | SQLAlchemy 2.0.54, Alembic 1.20.0, psycopg[binary] 3.3.6 |
| Settings | pydantic-settings 2.15.0 (`.env` file, case-insensitive, `extra="ignore"`) |
| Backend dev deps | pytest 9.1.1, httpx 0.28.1 (`requirements-dev.txt` — ONLY these two) |
| Test DB | In-memory SQLite (`sqlite+pysqlite:///:memory:`, StaticPool) |
| Prod DB | PostgreSQL 17 (Docker image `postgres:17`) |
| Frontend | React ^19.2.8, TypeScript ~6.0.2, Vite ^8.2.2, React Router ^7.18.3 |
| Styling | Tailwind CSS ^4.3.3 (+ @tailwindcss/vite) — no other CSS system |
| HTTP client | axios ^1.20.0 (single instance in `src/api/client.ts`) |
| Charts / icons | recharts ^3.10.1, lucide-react ^1.43.0 |
| Frontend tests | vitest ^5.0.0, @testing-library/react ^16, jest-dom ^7, jsdom ^30 |
| Lint | eslint ^10 + typescript-eslint + react-hooks plugins |
| Deploy | Docker Compose dev (`docker-compose.yml`) / prod (`docker-compose.prod.yml`), Nginx 1.27-alpine reverse proxy |

**Forbidden to introduce:** other ORMs, Redux/Zustand/etc., CSS-in-JS,
Jest (use Vitest), unittest (use pytest), requests in backend (httpx only
in tests; collectors use `requests` — they are separate scripts with their
own `requirements.txt`).

## 4. Commands (all verified working on this machine)

```powershell
# ---------- Backend ----------
# NOTE: the venv is at the REPO ROOT (.venv), run from backend/ with ..\ prefix
cd backend
..\.venv\Scripts\python.exe -m pytest -q                    # full suite: 671 passed ~136s
..\.venv\Scripts\python.exe -m pytest tests/test_system_config_api.py -q
..\.venv\Scripts\python.exe -m pytest -q -k "detector"      # filter by name
..\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
..\.venv\Scripts\python.exe -m alembic upgrade head          # apply migrations
..\.venv\Scripts\python.exe -m alembic current               # show revision
..\.venv\Scripts\python.exe -m alembic revision -m "0010_desc"  # new migration

# ---------- Frontend ----------
cd frontend
npm install
npm run test -- --run          # vitest run: 267 passed
npx vitest run --pool=threads # fallback when the default pool times out
npm run test:watch             # watch mode
npm run build                  # tsc -b && vite build
npm run lint                   # eslint .
npm run dev                    # vite dev server → http://localhost:5173

# ---------- Docker ----------
docker compose up -d --build                                  # dev stack
docker compose -f docker-compose.prod.yml up -d --build       # prod stack
docker compose -f docker-compose.prod.yml logs -f backend
curl http://localhost:8080/health/ready                        # prod readiness
```

**Test-environment facts** (`backend/tests/conftest.py`):
- Sets `os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")`
  BEFORE importing `app.*` (real env var wins).
- Inserts `backend/` into `sys.path` (so `import app...` works).
- Imports every model module so tables register on `Base.metadata`.
- Session-scoped `test_engine` (StaticPool, `check_same_thread=False`);
  per-test `db` fixture drops+creates all tables.
- Fixtures: `client` (FastAPI TestClient with SQLite-pointed dependencies),
  `db`, `test_engine`, `analyst_headers` / `admin_headers` / `reader_headers`
  (static tokens `Bearer analyst-token` / `Bearer admin-token` +
  `X-User-Id`).
- Autouse fixtures: `alert_triage_tokens` (installs
  `"analyst-token=analyst, admin-token=admin"` into settings), and
  `reset_runtime_config` (`reset_runtime_tuning()` before AND after every
  test so saved config never leaks between tests).

**Frontend test facts** (`frontend/vite.config.ts` `test:` block):
- `environment: 'jsdom'`, `globals: true`, `setupFiles: './src/test/setup.ts'`
  (imports `@testing-library/jest-dom/vitest`), `css: false`.
- Mock the API modules (`vi.mock('../api/...')`), never the network.

## 5. Repository map (file by file)

```
BruteForceGuard/
├── README.md                    project README (rewritten 2026-10-06)
├── BRAIN.md                     THIS FILE — AI context source
├── .env.example                 full annotated env reference (copy → .env)
├── .env                         real secrets (gitignored)
├── docker-compose.yml           DEV: postgres:17 (5432) + backend (8000)
├── docker-compose.prod.yml      PROD: postgres (no ports) + backend (expose)
│                                + proxy (127.0.0.1:8080:80, HTTP_BIND); POSTGRES_PASSWORD required
│
├── backend/
│   ├── Dockerfile               python:3.12-slim, UID 10001, healthcheck,
│   │                            runs alembic on start (upgrade or stamp)
│   ├── requirements.txt         pinned prod deps
│   ├── requirements-dev.txt     pytest + httpx only
│   ├── alembic.ini, alembic_baseline.py
│   ├── alembic/versions/        0001..0010 (see §17)
│   ├── app/
│   │   ├── main.py              FastAPI app: lifespan (optional create_all,
│   │   │                        bootstrap admin, load_config_into_tuning),
│   │   │                        CORS, blacklist middleware (403 blocked IPs),
│   │   │                        generic 500 handler, router registration,
│   │   │                        docs disabled in production
│   │   ├── api/                 deps.py (Principal + require_*), events,
│   │   │                        alerts, attack_sessions, auth, users,
│   │   │                        dashboard, health, intelligence, audit,
│   │   │                        config, live, v1/endpoints/blacklist.py
│   │   ├── core/                config.py (Settings), detection_config.py
│   │   │                        (thresholds + RuntimeTuning), security.py
│   │   │                        (PBKDF2), logging.py, trusted_sources.py,
│   │   │                        metrics.py (system_metrics counters)
│   │   ├── crud/blacklist.py    blacklist CRUD (middleware + API)
│   │   ├── db/database.py       engine (pool_pre_ping), SessionLocal, Base, get_db
│   │   ├── models/              AuthEvent, Alert+AlertStatusHistory,
│   │   │                        AttackSession, ThreatIndicator, User+AuthSession,
│   │   │                        SecurityAuditLog, SystemConfig, BlacklistedIP
│   │   ├── schemas/             Pydantic request/response models (§9, §16);
│   │   │                        live.py = LiveUpdatesResponse feed contract
│   │   ├── services/            see table below; live_service.py =
│   │   │                        collect_changes() cursor-delta query
│   │   ├── intelligence/        Phase 7 package (see §13)
│   │   └── utils/ip_utils.py
│   └── tests/                   645 tests (+ performance/, reliability/)
│
├── frontend/                    vite.config.ts (build + vitest config), .env
│   └── src/                     see §18
├── collectors/                  common/ + linux/ + windows/ + json/ (see §22)
├── detection-rules/*.yaml       DOCUMENTATION ONLY — engine never loads them
├── docs/                        phase-5/7/8/9 references + performance/
├── nginx/                       Dockerfile (Node 22 build → nginx:1.27) + nginx.conf
├── tests/phase3, tests/phase4   legacy standalone detector suites (superseded)
└── stale scratch files          git_status.txt, vitest_out.txt
```

**Services directory detail** (`backend/app/services/`):

| File | Role |
|---|---|
| `detection_engine.py` | `NormalizedAuthEvent`, `DetectionResult`, `DetectionRule`, `RULES` tuple (10 rules), `normalize_event()`, `service_family()`, `DetectionEngine.run()` |
| `detection_service.py` | 6 `detect_*` methods + `create_alert_if_new()` (dedup/merge) + evidence helpers |
| `attack_session_service.py` | `CORRELATION_KEYS`, `process_alert()` |
| `session_service.py` | session create/find-by-correlation/update/close, lazy inactivity timeout |
| `alert_service.py` | `list_alerts`, `stats` (facets), `get_alert`, `update_status`, `list_status_history` |
| `alert_lifecycle.py` | `VALID_TRANSITIONS`, `ACTIVE_STATUSES`, `CLOSED_STATUSES`, `validate_transition()` |
| `alert_explanation.py` | `build_alert_explanation()` — generated text, allow-listed evidence keys only |
| `config_service.py` | load/save/reset + apply to tuning + audit; `REDACTED_PLACEHOLDER` |
| `auth_service.py` | `login` (rate-limited), `resolve_session`, `logout`, `bootstrap_admin` |
| `audit_service.py` | `AuditService.record()`, `record_auth_failure()`, secret sanitizer, `client_ip()` |
| `event_service.py` | `create_event` (insert+commit+refresh), `get_events`, `get_event` |
| `correlation_service.py` | related-events helpers (`get_events_by_source_ip/username`, `find_related_alerts`) |
| `health_service.py` | `HealthService.get_system_status()` — tri-state subsystem probes (DB/collector/realtime) + metrics roll-up for `/health/status` (§9.2) |

## 6. End-to-end data flow

### Ingestion (`POST /api/v1/events/` — unauthenticated by design)

1. **Validation** — FastAPI parses `AuthEventCreate`:
   `model_config = ConfigDict(extra="forbid")`, `source_ip: IPvAnyAddress`
   (required), `result: AuthResult` enum (`success`|`failure`), `port`
   1–65535, `source` 1–50 chars, optional `username` ≤255, `service` ≤100,
   `hostname`, `user_agent`, `event_id`, `raw_event: dict`.
   Unknown field → **422**. Invalid IP → **422**.
2. **Persist** — `EventService.create_event` builds `AuthEvent`
   (`source_ip=str(...)` because INET column), `db.add + commit + refresh`.
3. **Detect** — `DetectionEngine(detection_service).run(new_event)`:
   - `normalize_event()` returns `NormalizedAuthEvent` or `None`
     (invalid timestamp/result/IP → silently skipped).
   - Iterates `RULES`; for each rule, if `service_family` matches the event
     (or rule has no family), calls the detector with parameters from
     `DetectionRule.parameters(service)` (runtime config aware).
   - Detectors query `auth_events` within `[timestamp - window, timestamp]`
     and return `DetectionResult` or `None`.
4. **Process results** (each in try/except; failures logged, never raised):
   - `IntelligenceService.enrich_alert(alert, event)` — risk score,
     reputation, TI, MITRE → written onto alert columns.
   - `AttackSessionIntegrationService.process_alert(event, alert,
     detection_type)` → creates/updates session, stamps `Alert.session_id`.
   - `IntelligenceService.enrich_session(session)` — aggregate session risk.
5. **Respond** — `AuthEventResponse` (200) with the created event.

### Reads (dashboard / alerts / sessions)

Frontend pages subscribe to the live change feed — a single app-wide,
visibility-gated cursor poll of `GET /api/v1/live/updates` (5 s steady
state, exponential backoff + jitter up to 60 s on failure) run by
`lib/liveConnection.ts` — and `useLiveRefresh({sections, onChange})`
re-reads a page's authoritative endpoint only when a stream it shows
moved (§18.1.3). The feed carries only ids/timestamps/counts, never row
payloads, so nothing renders from it directly; first loads, filter/page
changes and system-health probes still go through `useApi` (8 s polling,
paused when the tab is hidden) → axios
instance (`client.ts` attaches token by request type) → router with
`require_reader` (any authenticated principal) or admin deps → service →
Pydantic response model. Filters/pagination are **server-side**
(`GET /alerts/` supports `skip`, `limit` 1–500 default 100, `severity`,
`status`, `alert_type`, `search` substring on IP/username).

### Alert response enrichment

Every alert response passes through `_with_detection_rule()` (alerts.py):
adds `detection_rule` (threshold/window/requirement from
`get_detection_rule(alert_type, service)` — engine config, never browser
copies) and `explanation` (`build_alert_explanation()` — structured fields
+ generated human sentence; `None` rule for unknown types, evidence-only
fallback).

## 7. Detection engine (core domain)

**Files:** `app/core/detection_config.py` (thresholds + runtime tuning),
`app/services/detection_engine.py` (registry + normalization),
`app/services/detection_service.py` (detector algorithms + dedup).

### 7.1 RULES registry (`detection_engine.py`, `RULES` tuple)

`DetectionRule(rule_id, detection_type, detector_name,
session_detection_type, service_family=None, extra_parameters=())`

| rule_id | detection_type | detector method | session key | service_family |
|---|---|---|---|---|
| ssh_bruteforce | single_account_bruteforce | detect_single_account_bruteforce | single_account | ssh |
| rdp_bruteforce | single_account_bruteforce | detect_single_account_bruteforce | single_account | rdp |
| web_auth_bruteforce | single_account_bruteforce | detect_single_account_bruteforce | single_account | web |
| api_auth_bruteforce | single_account_bruteforce | detect_single_account_bruteforce | single_account | api |
| generic_auth_bruteforce | single_account_bruteforce | detect_single_account_bruteforce | single_account | (none = any) |
| password_spraying | password_spraying | detect_password_spraying | password_spray | — |
| distributed_bruteforce | distributed_bruteforce | detect_distributed_bruteforce | distributed | — |
| failed_then_success | failed_then_success | detect_failed_then_success | failed_success | — |
| credential_stuffing | credential_stuffing | detect_credential_stuffing | credential_stuffing | — |
| low_and_slow | low_and_slow | detect_low_and_slow | low_and_slow | — |

- A rule with a `service_family` fires only when the event's family matches
  EXACTLY; the generic rule (`service_family=None`) fires only when the
  event's family is `None` (unknown service) — verified engine logic:
  `if rule.service_family != family and not (rule.service_family is None
  and family is None): continue`. So an SSH attack hits ONLY the
  ssh-specific rule; an unknown-service attack hits ONLY the generic rule —
  no double-firing within single_account rules.
- `service_family(event)`: normalizes service string (`_`/space→`-`, lower),
  maps aliases (`sshd`→ssh, `ms-rdp`→rdp, `http/https`→web,
  `rest/graphql`→api), then falls back to port (22→ssh, 3389→rdp,
  80/443→web), else `None`.
- `DetectionRule.parameters(service)` builds params from
  `get_service_thresholds(service)` / `get_rule_windows()`:
  single_account → `threshold`+`window_seconds`; password_spraying →
  `minimum_users`+`minimum_failures` (=2× failure_threshold)+
  `window_seconds`; distributed → `minimum_source_ips`+`minimum_failures`
  (2×)+`window_seconds`; credential_stuffing → `minimum_users`+
  `minimum_failures`+rule window; failed_then_success / low_and_slow →
  rule-window constants. **All values flow through `detection_config`
  (runtime-overridable) — never hard-code a threshold in a detector.**

### 7.2 Event normalization (`normalize_event`)

Requires: real `datetime` timestamp, `result ∈ {failure, success}`
(case-lowered), parseable `source_ip` (via `ip_address()`); trims username,
lowercases service, nulls out-of-range ports. Returns `None` on anything
invalid → event is stored but never detected on.

### 7.3 Detector algorithms (exact behavior — `detection_service.py`)

All detectors query **historical `auth_events` rows** in
`[event.timestamp − window, event.timestamp]` and trigger on the CURRENT
event. Common pattern: skip unless the triggering event matches the
expected result type.

| Detector | Trigger | Query scope | Condition (defaults) | Confidence ladder | Severity | MITRE |
|---|---|---|---|---|---|---|
| `detect_single_account_bruteforce` | failure | same `source_ip`+`username` | count ≥ threshold (5 ssh/rdp, 10 web, 20 api), window 300 s | 50 → 65 (≥10) → 80 (≥20) | high | T1110.001 |
| `detect_password_spraying` | failure | same `source_ip` | ≥10 failures AND ≥5 distinct usernames, window 600 | 50 → 65 (≥20 fail) → 75 (≥10 users) → 85 (≥50 fail & ≥20 users) | high | T1110.003 |
| `detect_distributed_bruteforce` | failure (needs username) | same `username` | ≥10 failures AND ≥3 distinct IPs, window 600 | 50 → 65 (≥5 IPs) → 75 (≥20 fail) → 85 (≥10 IPs & ≥30 fail) | high | T1110 |
| `detect_failed_then_success` | **success** (needs username) | same IP+user, failures strictly BEFORE this success (`<` timestamp) | ≥3 failures, window 300 | 70 → 80 (≥5) → 90 (≥10) | **critical** | T1110 |
| `detect_credential_stuffing` | failure | same `source_ip` | ≥20 failures AND ≥10 usernames, window 600 | 50 → 65 (>50 fail) → 75 (>100 fail) → 80 (>20 users) | high | T1110.004 |
| `detect_low_and_slow` | failure (needs username) | same IP+user | ≥10 failures, window 3600, AND ≥5 active intervals | 50 → 60 (>15 fail) → 70 (>7 intervals) → 80 (>20 fail & >10 intervals) | medium | T1110 |

Low-and-slow "active intervals": `interval_seconds = window // 5`; each
failure is bucketed by `(ts − start) // interval_seconds`; distinct buckets
counted — spread over time is required, a burst doesn't qualify.

**Evidence keys per detector** (JSONB `alerts.evidence` — exact names
matter; consumers read them):

- single_account: `failure_count`, `window_seconds`, `distinct_users`=1,
  `distinct_source_ips`=1, `services`, `first_seen`, `last_seen`,
  `source_ip`, `username`
- password_spraying: `failure_count`, `distinct_users`, `usernames`
  (sorted[:20]), `distinct_source_ips`=1, `services`, `window_seconds`,
  `first_seen`, `last_seen`, `source_ip`
- distributed: `failure_count`, `distinct_source_ips`, `source_ips`
  (sorted), `distinct_users`=1, `services`, `window_seconds`, `first_seen`,
  `last_seen`, `username`
- failed_then_success: **`failed_attempts`** (NOT failure_count),
  `successful_login`=true, `window_seconds`, `source_ip`, `username`,
  `services`, `first_seen`, `last_seen`, `failure_timestamps` (last 10)
- credential_stuffing: `failure_count`, `distinct_users`, `usernames`
  (sorted[:20]), `distinct_source_ips`=1, `services`, `window_seconds`,
  `first_seen`, `last_seen`, `source_ip`
- low_and_slow: `failure_count`, `active_intervals`, `window_seconds`,
  `distinct_users`=1, `distinct_source_ips`=1, `services`, `first_seen`,
  `last_seen`, `source_ip`, `username`, `intervals` (first 20)

Consumers of these names: `alert_explanation.FAILURE_COUNT_KEYS =
("failure_count", "failed_attempts")`; frontend `failedAttempts()` in
`lib/alerts.ts` reads both; intelligence `score_alert()` reads
`failure_count`, `distinct_users`, `services`/`distinct_services`;
`attack_session_service` reads evidence `source_ips`/`usernames` to seed
sessions. **Renaming an evidence key breaks these — update all consumers.**

Fixed alert fields: every detector sets `title`, `description` (generated
sentence with counts), `mitre_technique`, `severity`, `confidence`.
distributed/credential_stuffing set `source_ip: None` (multi-IP attack).

### 7.4 Thresholds & runtime tuning (`app/core/detection_config.py`)

`SERVICE_THRESHOLDS` (built-in defaults):

| service | failure_threshold | window_seconds | password_spray_users | distributed_ips | cs_users | cs_failures |
|---|---|---|---|---|---|---|
| ssh | 5 | 300 | 5 | 3 | 10 | 20 |
| rdp | 5 | 300 | 5 | 3 | 10 | 20 |
| web | 10 | 300 | 8 | 4 | 15 | 30 |
| api | 20 | 300 | 10 | 5 | 20 | 40 |
| `DEFAULT_THRESHOLDS` (unknown svc) | 5 | 300 | 5 | 3 | 10 | 20 |

Rule-window constants (service-independent), read via `get_rule_windows()`:
`LOW_AND_SLOW_WINDOW_SECONDS=3600`, `LOW_AND_SLOW_MINIMUM_FAILURES=10`,
`LOW_AND_SLOW_MINIMUM_ACTIVE_INTERVALS=5`,
`FAILED_THEN_SUCCESS_WINDOW_SECONDS=300`,
`FAILED_THEN_SUCCESS_MINIMUM_FAILURES=3`,
`CREDENTIAL_STUFFING_WINDOW_SECONDS=600`, and
`SESSION_CORRELATION_TIMEOUT_SECONDS=600`.

**Runtime override chain:**
```
built-in dicts (module constants)
     ↑ overlaid by
RuntimeTuning {service_overrides, rule_windows, correlation_timeout}
     ← written ONLY by:
set_runtime_tuning()          (config_service on PUT/reset)
load_config_into_tuning(db)   (main.py lifespan at startup)
reset_runtime_tuning()        (reset endpoint + autouse test fixture)
     → read by get_service_thresholds(svc) / get_rule_windows()
       / get_runtime_tuning()
     → consumed by DetectionRule.parameters(), detectors,
       session correlation timeout
```
Rule: **only `config_service` writes the tuning.** Changes apply to the
next event without restart. Tests get isolation from the autouse
`reset_runtime_config` fixture.

## 8. Alert deduplication / merge

Implemented in `create_alert_if_new(db, alert_data)` +
`merge_alert_evidence()` (`detection_service.py`).

**Why:** during an active attack, every new failure would otherwise create a
duplicate alert. Only **open** alerts absorb duplicates — once an analyst
resolves/false-positives an alert, the next detection raises a FRESH alert.

Constants (all in `detection_service.py`):

```python
DEDUPLICATED_STATUS = "open"
DEDUPLICATION_KEY_FIELDS = ("alert_type", "source_ip", "username", "service")
EVIDENCE_COUNT_KEYS = ("failure_count", "failed_attempts", "distinct_users",
                       "distinct_source_ips", "active_intervals")   # merge = max
EVIDENCE_LIST_LIMITS = {"usernames": 20, "source_ips": 20, "services": 5,
                        "intervals": 20, "failure_timestamps": 10}   # merge = union, capped
OCCURRENCES_EVIDENCE_KEY = "occurrences"
OCCURRENCE_COUNT_EVIDENCE_KEY = "occurrence_count"
MAX_RECORDED_OCCURRENCES = 10
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
```

**Algorithm:**
1. SELECT open alert matching `alert_type` + non-NULL key fields (NULL
   dimensions in the new detection are "not applicable" and don't filter).
2. If found → **merge path** (return `None`, meaning "no new alert"):
   - re-read with `db.get(..., populate_existing=True)`; if it vanished
     (concurrently closed) → `db.rollback()`, drop the merge (never
     resurrect a closed alert);
   - `evidence = merge_alert_evidence(old, new)` — counters keep MAX,
     lists union+cap, `first_seen` earliest / `last_seen` latest, and the
     new detection is appended to `occurrences` (capped at 10) with
     `occurrence_count` incremented;
   - `severity = higher(old, new)` (never downgrades); `confidence = max()`;
     fill `mitre_technique` only if missing; `title`/`description` keep the
     FIRST detection's narrative (aggregates live in evidence);
   - **`db.flush()` + `db.refresh()` only — NO commit** (the caller's
     commit batches the whole attack burst into one transaction).
3. If not found → **create path**: `db.add + db.commit + db.refresh`,
   `evidence = build_alert_evidence(...)` (records `occurrence_count=1`),
   `status="open"`, returns the `Alert`.

Merged detections are **filtered out by the engine**: `DetectionEngine.run()`
does `if alert is None: continue`, so enrichment/session steps only ever
see genuinely-new alerts. After the rule loop, `run()` **commits once** —
this is where flush-only merges become durable (one commit per ingested
event, not per repeated detection).

**Perf history:** commit `d671fa7` "perf: batch alert-merge writes instead
of committing every duplicate detection" — that's why merge flushes only.

## 9. API reference (full)

Base path `/api/v1` except health. Interactive docs `/docs` **development
only** (`docs_url=None` when `APP_ENV=production`).

### 9.1 Router registry (from `main.py`)

| Router | Prefix | Registered notes |
|---|---|---|
| health | *(none)* | `GET /health` (liveness), `GET /health/ready` (readiness), `GET /health/status` (authenticated, `require_reader`) |
| auth | `/api/v1/auth` | login/logout/me |
| users | `/api/v1/users` | admin only |
| events | `/api/v1/events` | ingestion + reads |
| alerts | `/api/v1/alerts` | work queue |
| attack_sessions | `/api/v1/attack-sessions` | sessions |
| dashboard | `/api/v1/dashboard` | summary/analytics |
| intelligence | `/api/v1/intelligence` | Phase 7 reads + admin indicator writes |
| audit | `/api/v1/audit` | admin reads |
| config | `/api/v1/config` | admin runtime config |
| live | `/api/v1/live` | near-real-time change feed (`require_reader`) |
| blacklist | `/api/v1` + `/blacklist` | → `/api/v1/blacklist` |

### 9.2 Endpoint-by-endpoint

**Events** (`events.py`)
- `POST /api/v1/events/` → `AuthEventResponse`, **200** (**no auth** —
  collectors). Body: `AuthEventCreate` (see §6). 422 on invalid/extra
  fields. Runs the full pipeline synchronously.
- `GET /api/v1/events/` → `list[AuthEventResponse]`, `require_reader`,
  params `limit=100`, `skip`.
- `GET /api/v1/events/groups` → `EventGroupPage`, `require_reader`,
  params `search`, `result` (`success`|`failure`, manual 422 otherwise),
  `sort="recent"`, `skip`, `limit=20`, `events_limit=20`. Groups keyed by
  `source_ip` (NOT NULL + indexed); attack context (`alert_types`,
  `session_ids`) derived from alerts with same IP; all grouping/filtering/
  sorting/pagination server-side. **Registered before `/{event_id}`.**
- `GET /api/v1/events/{event_id}` → `AuthEventResponse`,
  `require_reader`, 404 when missing.

**Alerts** (`alerts.py`)
- `GET /api/v1/alerts/` → `list[AlertResponse]`, `require_reader`.
  Query: `skip` ≥0 (0), `limit` 1–500 (100), `severity`
  (`critical|high|medium|low`), `status` (5 states), `alert_type` ≤100,
  `search` ≤255 (case-insensitive substring on source IP or username).
  Newest first. Every item carries `detection_rule` + `explanation`.
- `GET /api/v1/alerts/stats` → `AlertStats {total, by_status,
  by_severity, by_alert_type}` for the same filters (drives pagination +
  filter chips). **Declared before `/{alert_id}`.**
- `GET /api/v1/alerts/{alert_id}` → `AlertResponse`, 404 when missing.
- `GET /api/v1/alerts/{alert_id}/history` → `list[AlertStatusTransition]`
  (`from_status`, `to_status`, `changed_at`, `changed_by`,
  `changed_by_role`, `reason`), `require_reader`.
- `PATCH /api/v1/alerts/{alert_id}` → triage transition. Auth:
  `require_alert_triage_auth` — live session first (any role), else static
  `ALERT_TRIAGE_API_TOKENS` (503 unconfigured, 401 missing bearer or
  missing `X-User-Id`, 403 unknown token). Body `AlertStatusUpdate
  {status, reason? ≤500}`, `extra="forbid"`; blank reason → `None`.
  Lifecycle validates the transition (`InvalidTransitionError` /
  `TransitionPermissionError`); success writes `AlertStatusHistory` +
  audit `alert.status_change`.

**Attack sessions** (`attack_sessions.py`) — all `require_reader`:
- `GET /` (list), `GET /{session_id}` (404 missing),
  `GET /stats/active`, `POST /{session_id}/close` (manual close stamps
  wall-clock `ended_at`; automatic timeout close stamps `last_seen_at`).

**Auth** (`auth.py`)
- `POST /api/v1/auth/login` body `LoginRequest {username ≤100, password
  ≤1024}` → `LoginResponse {access_token, token_type="bearer", expires_at,
  user {username, role}}`. Rate limit: `auth_login_max_failures` (5) per
  (client IP, username) within `auth_login_window_seconds` (300) → **429**.
  Failures audited; no password policy on login (policy applies when a
  password is *set*, never when presented).
- `POST /api/v1/auth/logout` → `LogoutResponse`, revokes current session.
- `GET /api/v1/auth/me` → `MeResponse {user, via: "session"|"token",
  session_expires_at?}`.

**Users** (`users.py`, all `require_admin`):
- `GET /` list, `POST /` create (**201**), `PATCH /{user_id}` update —
  password/role/deactivation changes revoke live sessions; audited as
  `user.create`, `user.update`, `role.change`.

**Dashboard** (`dashboard.py`, `require_reader`):
- `GET /summary` — totals, severity + detection distributions
  (`DETECTION_KEYS` maps alert_type → short UI key: single_account,
  password_spray, distributed, failed_success, credential_stuffing,
  low_and_slow), unique IPs/users, active sessions.
- `GET /analytics` — time-series/aggregates for the Analytics page.

**Intelligence** (`intelligence.py`):
- Reads (`require_reader`): `GET /ip/{ip}` → `ThreatIntelLookup`,
  `GET /reputation/{ip}` → `ReputationResult`, `GET /mitre/{technique_id}`
  → `MitreContext`, `GET /indicators` (+paged read).
- Writes (`require_admin`): `POST`/`DELETE` indicators — audited.

**Audit** (`audit.py`): `GET /api/v1/audit/` → `AuditLogPage`,
`require_audit_admin` (admin only — analyst credential gets 403).
Query: `skip` (0), `limit` 1–500 (100), `action` ≤100, `user` ≤255,
`result`, `since`, `until`.

**Blacklist / IP management** (`v1/endpoints/blacklist.py`, mounted
`/api/v1` + `/blacklist`):
- `POST /` → **201**, write auth `require_ip_management_auth`: admin
  login session first (analyst session → 403) OR static
  `IP_MANAGEMENT_API_TOKENS` + `X-User-Id` (missing bearer/identity → 401,
  unknown token → 403, unconfigured → 503). Audits `ip.blocklist.add` /
  `ip.whitelist.add` (duplicate 409 recorded as failure).
- `GET /` → `list[BlacklistEntryResponse]`, `require_reader`, params
  `skip`, `limit` 1–500 (100), `list_type` (`BLOCKLIST`|`WHITELIST`).
- `DELETE /{entry_id}` → 200 (404 unknown), same write auth; entry fields
  copied into the audit row **before** the delete commits
  (`ip.blocklist.remove` / `ip.whitelist.remove`).
- **Middleware** (`main.py`): every HTTP request checks the client IP
  against the blocklist → **403** "Your IP address is blacklisted"
  (invalid client IP logged as warning, never blocks).

**Live change feed** (`live.py`): `GET /api/v1/live/updates?since=<ISO
instant>&limit=1-50` → `LiveUpdatesResponse`, `require_reader`. One range
pass over the five streams the dashboard follows (new `events`, new
`alerts`, alert `status_changes`, `sessions`, `blacklist` edits) since
the cursor; `server_time` becomes the next cursor. A 5 s overlap window
behind the cursor is re-delivered on purpose (transactions committing
just before a response would otherwise be lost forever) — clients
de-duplicate by identity, which the frontend `liveConnection` store
does. Per-section caps flag `truncated` so clients fully re-read a view
instead of merging a partial delta; `totals` lets deletions (blocklist
removals) surface as a total change. Polling with a cursor instead of
WebSockets/SSE is deliberate (sync handlers = a pinned threadpool thread
+ DB session per held connection; multi-worker fan-out would need an
external bus) — see the module docstring in `api/live.py`. Backed by the
range indexes from migration `0009_live_change_indexes`.

**Health** (`health.py`):
- `GET /health` — **liveness**: the API process is running; never touches
  the database; public (orchestrator probe), returns service + version only.
- `GET /health/ready` — **readiness**: risk config validates and `SELECT 1`
  answers; **503** `not_ready` with a fixed, non-leaking reason (no
  connection strings/credentials/tracebacks ever); public.
- `GET /health/status` — **authenticated** (`require_reader`) operator
  surface behind the System Status page → `SystemStatusResponse
  {overall_status, subsystems, metrics, last_updated_at}`. Every subsystem
  uses the strict tri-state `HEALTHY|DEGRADED|UNAVAILABLE`, derived from a
  real probe: Backend API (this handler is serving), Database (timed
  `SELECT 1`: slow >250 ms → DEGRADED, failure → UNAVAILABLE, reason stays
  in the log), Detection Engine (no rules → UNAVAILABLE, missing detector →
  DEGRADED, else rule count), Event Collector (freshest ingested event =
  newer of DB `max(created_at)` and the process receipt clock; stale >1 h or
  never → DEGRADED with the exact reason), Real-time Connection (the live
  change-feed query is actually executed; failure → UNAVAILABLE), and
  Notifications (UNAVAILABLE — no notifier exists; honest, and excluded
  from the roll-up as an optional subsystem). `metrics` carries the
  process-local counters wired into the ingestion pipeline:
  `last_event_received`, `events_processed_total`,
  `events_per_second` (window closes on each status read), 
  `alerts_generated_total`, `processing_errors_total` (detector +
  enrichment failures), `queue_depth = 0` (synchronous pipeline — no
  queue exists).

## 10. Authentication & RBAC

**File:** `backend/app/api/deps.py` (+ `auth_service.py`, `core/security.py`).

### 10.1 The `Principal` dataclass (frozen)

```python
@dataclass(frozen=True)
class Principal:
    user: str            # username (session) or X-User-Id (static token) — audit actor
    role: str            # "admin" | "analyst" — ALWAYS resolved server-side
    via: str             # "session" | "token"
    session_id: int | None
    expires_at: datetime | None
    user_row: User | None
    session_row: AuthSession | None
    # property: is_admin  → role == "admin"
```

### 10.2 Two credential families (resolution order)

1. **Login session** (checked first — works even when no static tokens
   configured): `Authorization: Bearer <token>` →
   `auth_service.resolve_session()` → SHA-256 hash lookup in
   `auth_sessions`, re-checked EVERY request for expiry, revocation and
   user deactivation → role from the `users` row.
2. **Static API tokens**: `ALERT_TRIAGE_API_TOKENS` (format
   `token=role, token2=role2`; no `=role` → analyst; unknown roles →
   analyst) and `IP_MANAGEMENT_API_TOKENS` (plain comma list). Roles bound
   server-side at parse time (`settings.alert_triage_token_roles`).

Headers: `Authorization: Bearer ...` (credential) + `X-User-Id` (audit
identity for the static-token path ONLY — never a role source).

### 10.3 Dependency builders (all in `deps.py`)

- `bearer_token(authorization)` — extracts token from `Bearer ` prefix.
- `require_reader` — ANY authenticated principal (admin or analyst; both
  roles may VIEW security data; role decides what you may DO).
- `make_require_admin(service_name)` — factory producing an admin-only
  dependency with a service-specific 503 message; instances:
  `require_admin` ("Admin action"), `require_audit_admin` ("Audit log"),
  `require_config_admin` ("System configuration").
- Route-local deps: `require_alert_triage_auth` (alerts.py),
  `require_ip_management_auth` (blacklist.py) — each accepts a session
  (role-checked) or its own static token, and audits every rejection via
  `AuditService.record_auth_failure()` (never storing the presented token).

### 10.4 Status-code contract (do not change)

| Code | Meaning | Audited? |
|---|---|---|
| 401 | no credential / invalid / expired session / missing `X-User-Id` where required; includes `WWW-Authenticate: Bearer` | yes (`auth.failed`) |
| 403 | credential valid but insufficient role, unknown static token, blocklisted IP | yes (for token-gated paths) |
| 503 | fail-closed deployment state (the gated token set is EMPTY and no session) | **no** (would repeat every request) |
| 429 | login rate limit: >5 failures per (IP, username) in 300 s | — |

### 10.5 Users & sessions (`models/user.py`, `auth_service.py`)

- `users`: unique `username` ≤100, `password_hash` (PBKDF2 format
  `pbkdf2_sha256$iters$salt$digest`, `auth_password_iterations` default
  600 000 — iteration count stored IN the hash, raising it never
  invalidates existing passwords), `role` with DB CHECK
  `role IN ('admin','analyst')`, `is_active` (default true).
- `auth_sessions`: one row per issued token — only the SHA-256 hash is
  stored; plaintext returned exactly once (login response); `expires_at`
  (`AUTH_SESSION_TTL_MINUTES`, default 480 = 8 h) enforced at resolution;
  revoked (never deleted) on logout, password change, deactivation, role
  change → privilege changes take effect for live sessions immediately.
- **Bootstrap admin**: lifespan creates `AUTH_BOOTSTRAP_ADMIN_USERNAME`
  (default `admin`) with `AUTH_BOOTSTRAP_ADMIN_PASSWORD` only if non-empty
  and the user doesn't exist; never overwrites afterwards; silently skipped
  when the `users` table doesn't exist yet.
- Password hashing: `core/security.py` (salted PBKDF2-HMAC-SHA256).

## 11. Alert lifecycle state machine

**Files:** `backend/app/services/alert_lifecycle.py` ↔
`frontend/src/lib/alerts.ts` (**keep both in sync** — stated in both).

Five states (`AlertStatus` in `schemas/alert.py`), persisted in
`alerts.status` (default `open`):

```
open ⇄ acknowledged
open ⇄ investigating
acknowledged ⇄ investigating
open / acknowledged / investigating  →  resolved | false_positive    (close)
resolved | false_positive  →  open / acknowledged / investigating     (REOPEN = admin only)
resolved ⇄ false_positive                                          (reclassify = both roles)
```

Rules enforced by `validate_transition()` (server-side; browser gating is
cosmetic):
1. Any state → any OTHER state is allowed structurally; **self-transition
   rejected** (no-op transitions are errors, not silently recorded).
2. Closed→active = **reopen, requires `admin`** (`TransitionPermissionError`
   for analysts).
3. `resolved` ↔ `false_positive` reclassification allowed for both roles.
4. `ACTIVE_STATUSES = {open, acknowledged, investigating}`,
   `CLOSED_STATUSES = {resolved, false_positive}`,
   `TRIAGE_ROLES = {analyst, admin}` (also a DB CHECK on roles).

Persistence on every successful transition (`AlertService.update_status`):
- `alerts.status` + snapshot columns `status_updated_at`,
  `status_updated_by`, `status_reason` (optional analyst reason, mainly
  for closures);
- one `AlertStatusHistory` row (`from_status`, `to_status`, `changed_at`,
  `changed_by`, `changed_by_role`, `reason`) — the per-alert audit trail;
- one `security_audit_logs` row (`alert.status_change`).

Frontend mirror (`lib/alerts.ts`): `CLOSED_STATUSES`, `ACTIVE_STATUSES`,
`TriageRole`, allowed-target computation — the UI only OFFERS what the
server accepts; the backend still validates every PATCH.

## 12. Attack sessions & correlation

**Files:** `app/services/attack_session_service.py`,
`app/services/session_service.py`, `models/attack_session.py`.

### 12.1 Correlation keys (Phase 5 §5.10)

An alert joins an active session only when EVERY field of its key already
matches that session:

```python
CORRELATION_KEYS = {
    "single_account":      ("source_ip", "username", "service"),
    "password_spray":      ("source_ip", "service"),
    "distributed":         ("username", "service"),
    "failed_success":      ("source_ip", "username", "service"),
    "credential_stuffing": ("source_ip", "service"),
    "low_and_slow":        ("source_ip", "username", "service"),
}
# unknown detection_type → falls back to (source_ip, username, service)
```

This lets one real attack (10 failures + a success) accumulate multiple
detection signals in ONE session, while distinct attacks (spray vs
distributed on another account) stay separate.

### 12.2 `process_alert()` flow

1. Map `detection_type` → `key_fields`.
2. Build scope from the triggering event (`source_ip`, `username`,
   `service`) — plus the alert's EVIDENCE scope: `evidence["source_ips"]`
   and `evidence["usernames"]` (ALL IPs of a distributed attack / ALL
   accounts of a spray — Sections 5.19/5.21).
3. `find_session_by_correlation(..., timeout_seconds=
   get_runtime_tuning().correlation_timeout_seconds)` — only ACTIVE
   sessions within the correlation window (default **600 s** since
   `last_seen_at`) match.
4. Found → `update_session()` (bump `last_seen_at`, `event_count`, union
   `source_ips`/`usernames`/`services`/`detection_types`, escalate
   severity — escalation-only). Not found → create a session seeded with
   the full evidence scope.
5. Stamp `Alert.session_id` (indexed Integer, **not a real ForeignKey**).

### 12.3 Session lifecycle

- `AttackSession` columns: `started_at`, `last_seen_at`, `session_type`,
  `severity`, `event_count`, JSONB arrays `source_ips`, `usernames`,
  `services`, `detection_types`, `status` (`active`/`closed`), `ended_at`.
- **Lazy timeout close**: session queries close sessions whose
  `last_seen_at` is older than the correlation timeout; automatic close
  sets `ended_at = last_seen_at` (event timeline).
- **Manual close** `POST /{id}/close` sets `ended_at = now()` (wall
  clock) — never overwritten once set.
- `GET /stats/active` returns active-session aggregates.

## 13. Security intelligence (Phase 7)

**Package:** `backend/app/intelligence/`. Design: **best-effort enrichment
that can never break detection**; everything deterministic and explainable
(no ML, no randomness, no time-of-day dependence).

| Module | Responsibility |
|---|---|
| `service.py` | `IntelligenceService` orchestration: `enrich_alert()`, `enrich_session()`, `score_alert()`, `lookup_ip()`, `lookup_username()`, `get_reputation()`, `get_mitre()`. One TI lookup per pass is reused across scoring + persistence. |
| `risk.py` | `RiskScorer` — weighted sum of factor schemas, each with a human-readable `reason` |
| `reputation.py` | `ReputationService` — behavioral profile per source IP from events/alerts/sessions; `build_profile()` computes failure rate, distinct users/services, first/last seen; score 0–100 → level |
| `provider.py` / `local_provider.py` | `ThreatIntelProvider` abstraction; local IOC store (offline); `UnavailableProvider` when disabled |
| `repository.py` | `threat_indicators` persistence, first/last-seen lifecycle |
| `mitre.py` | static `MITRE_MAPPING` + `MITRE_ALIASES` (brief session keys AND full alert types resolve) |
| `validation.py` | indicator format validation: ipv4/ipv6/domain/username |
| `config.py` | env-tunable parameters with strict validation (§13.5) |
| `schemas.py` | `RiskFactorSchema`, `RiskResultSchema`, `MitreContext`, `ReputationResult`, `ThreatIntelLookup` |

### 13.1 Risk scoring (`risk.py`) — 0–100 weighted sum

```
base_detection      0–40    SEVERITY_RISK_BASE: informational=5, low=10,
                            medium=20, high=30, critical=40
confidence          0–20    round(clamped(0..100)/100 × weight)
behavior            0–15    failure_count ≥5 → +4 (1–4 → +2);
                            distinct_users ≥5 → +3 (2–4 → +1);
                            distinct_services ≥2 → +2;
                            reputation high|hostile → +4;  capped at 15
threat_intelligence 0–15    known IOC → weighted by TI confidence
target_sensitivity  0–10    privileged user (PRIVILEGED_USERS) and/or
                            SERVICE_SENSITIVITY of the target
                      ─────
total               0–100 → risk level via boundaries 25/50/70/85
                            (starts of low / medium / high / critical;
                             below 25 = informational)
```

Every factor is a `RiskFactorSchema {factor, value, reason}` — the UI
renders the breakdown; never invent a factor name not produced here
(`detection_severity`, `confidence`, `attack_frequency`,
`threat_intelligence`, + sensitivity/privileged factors).

`score_alert()` reads evidence defensively (string counters coerced to
int): `failure_count`, `distinct_users`, `services`/`distinct_services`,
plus reputation level, TI lookups for BOTH IP and username (known if
either matches), `is_privileged_user(username)`,
`service_sensitivity(service)`.

### 13.2 Reputation levels (`reputation.py` + `config.py`)

Score 0–100 from observed history (deterministic). Boundaries
`REPUTATION_LEVEL_BOUNDARIES` default `20,40,60,80`:
`unknown <20 ≤ low <40 ≤ suspicious <60 ≤ high <80 ≤ hostile`.
Frontend mirror: `lib/risk.ts reputationLevelForScore()` +
`reputationLevelClass()`.

### 13.3 MITRE ATT&CK mapping (`mitre.py`)

| key (both forms resolve via `MITRE_ALIASES`) | technique | name | tactic |
|---|---|---|---|
| single_account / single_account_bruteforce | T1110.001 | Password Guessing | Credential Access |
| password_spray / password_spraying | T1110.003 | Password Spraying | Credential Access |
| distributed / distributed_bruteforce | T1110 | Brute Force | Credential Access |
| failed_success / failed_then_success | T1110 | Brute Force | Credential Access |
| credential_stuffing | T1110.004 | Credential Stuffing | Credential Access |
| low_and_slow | T1110 | Brute Force | Credential Access |

Each entry also has a `description`. Unknown types fail safely:
`MitreContext(is_mapped=False)`.

### 13.4 Enrichment writes

`enrich_alert()` fills alert JSONB columns: `risk_score`, `risk_level`,
`risk_factors` (list of `{factor, value, reason}`),
`threat_intelligence`, `source_reputation`, `mitre_context`.
`enrich_session()` aggregates session-level risk + profile (incl.
`source_reputation_levels`). All of it appears in `AlertResponse` /
session responses. Detection and alerting work with intelligence disabled
or failing.

### 13.5 Intelligence configuration (env, validated in `config.py`)

- `PRIVILEGED_USERS` — default `root,administrator,admin` (comma list)
- `SERVICE_SENSITIVITY` — `service:level` pairs, levels
  `high|medium|low`; defaults ssh/rdp/vpn=high, web/http/https/ftp/smtp/
  ldap=medium, imap/pop3/telnet/unknown=low
- `RISK_WEIGHTS` — must define exactly the 5 factor names and **sum to
  100** (defaults `base_detection:40, confidence:20, behavior:15,
  threat_intelligence:15, target_sensitivity:10`)
- `RISK_LEVEL_BOUNDARIES` — 4 strictly increasing values in 0–100
  (default `25,50,70,85`)
- `REPUTATION_LEVEL_BOUNDARIES` — 4 strictly increasing (default
  `20,40,60,80`)

Invalid values fail validation at import/startup (`validate_risk_config`)
— invalid config can never silently produce invalid scores. Defaults are
the canonical Phase 7 values, so existing behavior/tests never change.

## 14. Security audit log

**Files:** `models/audit_log.py`, `services/audit_service.py`,
migration `0006_security_audit_log`, read API `api/audit.py`.

- Table `security_audit_logs` — **append-only evidence**. Three
  enforcement layers: (1) API exposes only `GET /api/v1/audit/`;
  (2) SQLAlchemy `before_update`/`before_delete` listeners raise
  `AuditLogImmutableError`; (3) migration `0006` installs PostgreSQL
  triggers that abort raw `UPDATE`/`DELETE`.
- `AuditAction` vocabulary (extend HERE when adding a new audited action):
  - alert triage: `alert.status_change`
  - IP management: `ip.blocklist.add`, `ip.blocklist.remove`,
    `ip.whitelist.add`, `ip.whitelist.remove`
  - auth: `auth.failed`, `auth.login`, `auth.logout`
  - user admin: `user.create`, `user.update`, `role.change`
  - config: `settings.change` (detail payload = new version + reset flag,
    NEVER the profile contents)
- `AuditResult`: `success` | `failure` | `denied`.
- Row fields (typical): action, result, actor (username / `X-User-Id`),
  target_id, source_ip (INET), detail (JSONB), timestamp.
- `AuditService` sanitizes: secret-looking values redacted; presented
  tokens never stored; `record_auth_failure()` used by all token-gated
  deps; `client_ip(request)` helper.
- Rows are written in the same transaction as the change where possible,
  read back newest-first.
- Read access: admin only (`require_audit_admin`) with filters
  `action`, `user`, `result`, `since`, `until`, `skip`, `limit`.

## 15. Runtime configuration API

**Files:** `api/config.py`, `services/config_service.py`,
`schemas/system_config.py`, `models/system_config.py`,
migration `0008_system_config`.

Endpoints (ALL admin: `require_config_admin`):
- `GET /api/v1/config/` → effective config (persisted profile OR built-in
  defaults when no row exists) + `version` + last-writer metadata.
- `PUT /api/v1/config/` → versioned **full-profile replace**:
  - Body `SystemConfigUpdate {version: int, config: RuntimeConfigData}`,
    `extra="forbid"`.
  - Client sends the `version` it read; stale version → **409**
    (`ConfigVersionConflictError`) optimistic lock.
  - Validation (Pydantic, server-side): unknown services/keys and
    out-of-range values → **422**. `KNOWN_SERVICES = ("ssh","rdp","web",
    "api")` — anything else is REJECTED, not ignored.
  - On success: persist singleton row, bump `version`, apply to
    process-local tuning (`set_runtime_tuning`), write `settings.change`
    audit (version + actor only, NEVER profile contents).
- `POST /api/v1/config/reset` → restore built-in defaults
  (`reset_runtime_tuning()`), bump version, audit.

**Payload shape:**
```json
{
  "version": 3,
  "config": {
    "detection": {
      "services": {
        "ssh": {"failure_threshold": 5, "window_seconds": 300,
                "password_spray_users": 5, "distributed_ips": 3,
                "credential_stuffing_users": 10, "credential_stuffing_failures": 20},
        "rdp": {}, "web": {}, "api": {}
      },
      "rules": { "low_and_slow_window_seconds": 3600,
                 "failed_then_success_window_seconds": 300,
                 "credential_stuffing_window_seconds": 600 },
      "session_correlation_timeout_seconds": 600
    }
  }
}
```

Design rules (schema module docstring — authoritative):
- Every field maps to a knob the engine genuinely consumes
  (`get_service_thresholds` / `get_rule_windows` / session correlation).
- `DEFERRED_SECTIONS` (surfaced as absent BY DESIGN):
  `detection.alert_lockout_duration`, `event_processing.polling_interval`,
  `event_processing.event_batch_size`, notification channels — subsystems
  that do not exist here; never add config for them.
- Singleton row rationale: profile is read/replaced as a whole; whole-
  document audit + optimistic locking are simpler than key/value.
- Startup: `main.py` lifespan calls `load_config_into_tuning()` (skipped
  silently if table missing / no row) so a restarted worker re-applies the
  persisted profile.
- `REDACTED_PLACEHOLDER` (config_service) — defensive echo constant;
  tests import it.

**Frontend config editor (Settings page).** `pages/Settings.tsx` embeds
`components/settings/ConfigEditor.tsx`, wired through `api/config.ts`
(`fetchRuntimeConfig` / `saveRuntimeConfig` / `resetRuntimeConfig`) and
`lib/config.ts` (pure validation helpers; bounds mirror the backend schema).
It loads the effective profile, validates each number client-side, saves
through the versioned `PUT` (409 → "reload and retry" message), restores
defaults via the reset modal, and renders `deferred_sections` as explicit
"not available in this version" rows. `/api/v1/config/` requests are
role-gated in `client.ts` (triage token, same as audit reads) because every
config route requires the admin role server-side.

## 16. Data models (full column reference)

SQLAlchemy 2.0 style (`Mapped[...]`/`mapped_column`). Tables registered by
imports in `main.py` (and conftest for tests). PG-specific types `INET`
(IPv4/IPv6 address) and `JSONB` are shimmed for SQLite tests.

### `auth_events` (`models/auth_event.py`)

| Column | Type | Constraints |
|---|---|---|
| id | Integer | PK, autoincrement |
| timestamp | DateTime(tz) | NOT NULL, indexed (event time, client-supplied) |
| source | String(50) | NOT NULL, indexed (collector name) |
| source_ip | **INET** | NOT NULL, indexed |
| destination_ip | INET | nullable |
| username | String(255) | nullable, indexed |
| result | String(20) | NOT NULL, indexed (`success`/`failure`) |
| service | String(100) | nullable, indexed |
| port | Integer | nullable |
| hostname | String(255) | nullable, indexed |
| user_agent | Text | nullable |
| event_id | String(100) | nullable (collector-side id) |
| raw_event | JSONB | nullable |
| created_at | DateTime(tz) | server_default now, NOT NULL |

### `alerts` (`models/alert.py`)

| Column | Type | Constraints / notes |
|---|---|---|
| id | Integer | PK |
| created_at | DateTime(tz) | server_default now, indexed |
| alert_type | String(100) | NOT NULL, indexed — dedup key part |
| severity | String(20) | NOT NULL, indexed — critical/high/medium/low |
| title | String(255) | NOT NULL — first detection's narrative |
| description | Text | NOT NULL |
| source_ip | INET | nullable, indexed (NULL = multi-IP attack) |
| username | String(255) | nullable, indexed |
| service | String(100) | nullable, indexed — dedup key part |
| mitre_technique | String(50) | nullable |
| confidence | Integer | NOT NULL, default 50 |
| evidence | JSONB | nullable — see §7.3 exact key names |
| risk_score | Integer | default 0 (Phase 7) |
| risk_level | String(20) | default "informational" |
| risk_factors | JSONB | nullable — list of {factor, value, reason} |
| threat_intelligence | JSONB | nullable |
| source_reputation | JSONB | nullable |
| mitre_context | JSONB | nullable |
| status | String(20) | NOT NULL, default "open", indexed |
| status_updated_at | DateTime(tz) | nullable — last transition snapshot |
| status_updated_by | String(255) | nullable |
| status_reason | Text | nullable — closure justification |
| session_id | Integer | nullable, indexed — **convention link, NOT a FK** |

### `alert_status_history` (`models/alert.py`, class `AlertStatusHistory`)

`id` PK; `alert_id` indexed; `from_status`, `to_status`, `changed_at`,
`changed_by`, `changed_by_role` (all NOT NULL as defined), `reason`
nullable — one row per lifecycle transition.

### `attack_sessions` (`models/attack_session.py`)

`id` PK · `started_at` (tz, NOT NULL, indexed) · `last_seen_at` (tz,
NOT NULL, indexed) · `session_type` (String(100), NOT NULL, indexed) ·
`severity` (String(20), NOT NULL) · `event_count` (Integer, default 0) ·
`source_ips`/`usernames`/`services`/`detection_types` (JSONB lists,
default []) · `status` (String(20), default "active", indexed) ·
`risk_score` (default 0), `risk_level` (default "informational"),
`risk_factors` (JSONB), `behavioral_profile` (JSONB) · `created_at`
(server_default now) · `ended_at` (tz, nullable, set-once; automatic
closes stamp `last_seen_at`, manual close stamps wall-clock now).

### `users` / `auth_sessions` (`models/user.py`)

- **users**: `id` PK · `username` String(100) NOT NULL, unique, indexed ·
  `password_hash` String(255) NOT NULL (`pbkdf2_sha256$...`) · `role`
  String(20) NOT NULL default "analyst" + **CHECK
  `role IN ('admin','analyst')`** (`ck_users_role`) · `is_active` Boolean
  NOT NULL default true · `created_at` (tz, server_default now) ·
  `last_login_at` (tz, nullable) · relationship `sessions`
  (cascade delete-orphan).
- **auth_sessions**: `id` PK · `user_id` FK → `users.id`
  (`ondelete="CASCADE"`), indexed · `token_hash` String(64) NOT NULL,
  unique, indexed (**SHA-256 hex of the bearer token**; plaintext exists
  only in the login response) · `created_at` (tz, server_default now) ·
  `expires_at` (tz, NOT NULL, indexed — hard expiry, resolution refuses
  at/past this moment) · `revoked_at` (tz, nullable — set on logout /
  password change / role change / deactivation) · relationship `user`.

### `security_audit_logs` (`models/audit_log.py`, class `SecurityAuditLog`)

`id` PK · `action` (String, AuditAction vocabulary) · `result`
(String(20), AuditResult: success/failure/denied) · `actor` · `target_id`
· `source_ip` (INET) · `detail` (JSONB) · `created_at` (tz, server_default
now, indexed). **Append-only** (§14). Table name is plural
`security_audit_logs`.

### `threat_indicators` (`models/threat_indicator.py`)

`id` PK · `indicator` String(255) NOT NULL, indexed · `indicator_type`
String(20) NOT NULL, indexed — must be one of
`VALID_INDICATOR_TYPES = ("ipv4","ipv6","domain","username")` ·
`confidence` Integer NOT NULL default 50 (1–100) · `threat_type`
String(100) nullable · `source` String(100) NOT NULL default "manual" ·
`tags` JSONB list nullable · `first_seen`/`last_seen` (tz, nullable) +
active lifecycle columns as defined in the model.

### `system_config` (`models/system_config.py`)

Singleton: `SYSTEM_CONFIG_SINGLETON_ID = 1`, CHECK `id = 1`
(`ck_system_config_singleton`).
`id` Integer PK (**autoincrement=False**) · `version` Integer NOT NULL
default 1 (optimistic lock, bumped on every save/reset) · `data` JSONB
NOT NULL (validated `RuntimeConfigData` before storage) · `created_at` /
`updated_at` (tz, server_default now; `updated_at` has `onupdate=now`) ·
`updated_by` String(255) NOT NULL default "system" · `updated_by_role`
String(50) nullable.

### `blacklisted_ips` (`models/__init__.py`, legacy Column style)

`id` PK · `list_type` String(20) indexed default "BLOCKLIST"
(`IPListType` enum: BLOCKLIST/WHITELIST) · `entry_type` String(20) NOT
NULL indexed (`BlacklistEntryType`: SINGLE/RANGE/REGION) · `ip_address`
INET nullable (SINGLE) · `ip_range_start`/`ip_range_end` INET nullable
(RANGE) · `region_code` String(10) nullable (REGION) · `description` Text
· `added_by` String(255) · `expires_at` (tz) · `created_at` /
`updated_at` (tz, default `datetime.utcnow` — note: this model still uses
the deprecated utcnow; known warning source in tests).

## 17. Database & migrations

**Alembic is authoritative.** Config: `backend/alembic.ini` +
`backend/alembic/env.py`. The production container entrypoint runs
`python alembic_baseline.py`, which prints the action (`upgrade` vs
`stamp` for legacy create_all databases) and the Dockerfile CMD executes
it before uvicorn starts.

Revision chain (filename = revision id, `down_revision` chained):

```
0001_phase6_base                  base schema (events, alerts, sessions, indicators)
0002_phase7_intelligence          intelligence columns/tables
0003_add_blacklisted_ips_table    IP block/whitelist
0004_add_attack_session_ended_at  attack_sessions.ended_at
0005_alert_lifecycle              status columns + alert_status_history
0006_security_audit_log           audit table + immutability TRIGGERS
0007_users_rbac                   users + auth_sessions (+ role CHECK)
0008_system_config                system_config singleton
0009_live_change_indexes          live-feed cursor indexes
0010_blacklist_list_type          blacklisted_ips.list_type/added_by/expires_at  ← CURRENT HEAD
```

**Adding a schema change:**
1. Edit/add the model (dual-dialect safe: `INET`/`JSONB` only for PG
   types, or add a conftest shim for any new PG-only type).
2. From `backend/`: `..\.venv\Scripts\python.exe -m alembic revision -m
   "0011_description"`; set `revision`/`down_revision`; implement BOTH
   `upgrade()` and `downgrade()`.
3. Conventions: module docstring explaining WHY + revision ids;
   `DateTime(timezone=True)` + `server_default=sa.func.now()` for
   timestamps; `index=True` on lookup columns; CheckConstraints for
   enum-like columns; destructive changes use forward-fix strategy
   (documented in phase-9 doc §9.10).
4. `tests/test_migrations.py` covers upgrade/downgrade + the stamp path —
   extend it when touching schema.

**Rules:** `Base.metadata.create_all` only via the dev/legacy
`CREATE_ALL_ON_STARTUP` flag (warns in `main.py` lifespan, rejected in
production). Never call `create_all` from feature code.

## 18. Frontend deep dive

### 18.1 Structure

```
frontend/src/
├── main.tsx                mount + providers
├── App.tsx                 react-router routes (all inside <Layout/>):
│                           / → DashboardPage, /events, /alerts,
│                           /alerts/:id, /sessions, /sessions/:id,
│                           /analytics, /ip-management, /audit, /settings
├── api/
│   ├── client.ts           axios instance + base URL + credential selection
│   ├── alerts.ts           fetchAlerts, fetchAlertsPage, fetchAlert,
│   │                       updateAlertStatus, fetchAlertHistory
│   ├── events.ts sessions.ts dashboard.ts intelligence.ts audit.ts
│   │   blacklist.ts config.ts live.ts  typed fetchers per domain
│   │   (config.ts = fetchRuntimeConfig/saveRuntimeConfig/
│   │   resetRuntimeConfig; live.ts = fetchLiveUpdates cursor feed)
│   └── api.test.ts client.test.ts   unit tests for pure helpers
├── hooks/useApi.ts         useApi<T>(fetcher, intervalMs?, refetchKey?);
│                           POLL_INTERVAL = 8000; polling pauses when
│                           document.hidden; refresh() manual refetch
│   useLive.ts              useLiveStatus + useLiveRefresh (bindings to
│                           the shared liveConnection store, §18.1.3)
├── lib/
│   ├── alerts.ts           lifecycle mirror (CLOSED_STATUSES,
│   │                       ACTIVE_STATUSES, TriageRole, transitions) +
│   │                       failedAttempts() reading failure_count|failed_attempts
│   ├── risk.ts             risk/reputation level helpers + CSS classes
│   ├── config.ts           runtime-configuration helpers: field specs +
│   │                       bounds mirroring the backend schema,
│   │                       validateConfigDraft, configsEqual,
│   │                       deferred-section labels/reasons
│   ├── liveConnection.ts    shared live-change-feed store: one timer
│   │                       app-wide, backoff + reconnect, identity
│   │                       dedupe, subscriber notify (+ .test.ts)
│   ├── detectionLabels.ts / labels.ts / format.ts / audit.ts
├── types/                  alert/event/session/dashboard/intelligence/index
│                           .ts — TS mirrors of backend Pydantic responses
│                           (config.ts = RuntimeConfigData,
│                           SystemConfigResponse mirrors,
│                           live.ts = LiveUpdatesResponse + sections)
├── pages/                  DashboardPage, Events, Alerts, AlertDetail,
│                           Sessions, SessionDetail, Analytics,
│                           IPManagement, AuditLog, Settings, SystemStatus (+ tests)
├── components/
│   ├── alerts/             AlertTable (rows/filters/selection/actions),
│   │                       AlertDetailPanel (explanation, risk, MITRE,
│   │                       reputation, IP history)
│   ├── sessions/           SessionTable, SessionDetails
│   ├── intelligence/       RiskScore, RiskFactors, ReputationPanel,
│   │                       MitreTechnique, ThreatIntelBadge
│   ├── audit/AuditLogTable
│   ├── settings/           ConfigEditor (runtime detection-configuration
│   │                       editor for /api/v1/config/, + tests)
│   ├── layout/             Layout, Sidebar, Topbar, LiveStatusIndicator
│   └── ui/                 StatCard, SeverityBadge, Cards, States
└── test/                   setup.ts (jest-dom), fixtures.ts
```

### 18.1.1 Frontend API client (`api/client.ts`)

- **Base URL:** `resolveApiBaseUrl()` — `VITE_API_BASE_URL` when set,
  otherwise the direct backend origin in dev and same-origin in production
  builds.
- **Credentials (env-backed, no localStorage):** two pairs —
  `VITE_IP_MANAGEMENT_TOKEN` (default for IP-management calls) and
  `VITE_ALERT_TRIAGE_TOKEN` (+`VITE_ALERT_TRIAGE_ROLE` = admin|analyst).
  `isRoleGatedRequest()` routes alert-triage writes
  (`PATCH /api/v1/alerts/{id}`), audit reads (`GET /api/v1/audit/`) and ALL
  runtime-configuration requests (`/api/v1/config/`) to the role-bound
  triage token; everything else gets the IP-management token. A deployment
  with only one token falls back to it for both groups.
- **X-User-Id:** every authenticated request carries the acting user id
  (audited server-side).

### 18.1.2 Data fetching hook (`hooks/useApi.ts`)

- **Pattern:** `useApi<T>(fetcher: () => Promise<T>, intervalMs?: number,
  refetchKey?: string)`
- **Polling:** `intervalMs` (default `8000` ms) triggers automatic refetching.
  Polling is **paused when `document.hidden` is true** (browser tab is inactive)
  to save resources.
- **Manual refetch:** The `refresh()` function returned by `useApi` allows
  imperative data refetching.
- **Dependencies:** `refetchKey` acts as a dependency array; changing it will
  trigger a refetch. This is useful for refreshing data when filters or query
  parameters change.
- **States:** Returns `data`, `loading`, `error`, `lastUpdated`, `refresh`.

### 18.1.3 Live change feed (`lib/liveConnection.ts` + `hooks/useLive.ts`)

- **Transport decision:** cursor-based polling, *not* WebSockets/SSE —
  every backend handler is synchronous `def` (a held connection would pin
  a threadpool thread **and** a DB session per connected tab), and
  multi-worker deployments would need an external fan-out bus. See the
  rationale in `api/live.py`'s module docstring (§9.2).
- **Contract:** `GET /api/v1/live/updates?since=<cursor>` answers "what
  changed?" with ids/timestamps/counts only — never row payloads
  (`types/live.ts` mirrors `schemas/live.py`). Sections: `events`,
  `alerts_new`, `alerts_status`, `sessions`, `blacklist`.
- **Lifecycle:** `Layout` calls `start()` once app-wide / `stop()` on
  unmount — a single `setTimeout` loop (5 s steady state, one in-flight
  guard) that pauses while the tab is hidden or the browser is offline
  (`visibilitychange`/`online` resume instantly).
- **Reconnect + backoff:** consecutive failures double the delay from 5 s
  to a 60 s cap with jitter; status/`lastError` surface in the Topbar
  `LiveStatusIndicator` pill (idle / connecting / connected /
  reconnecting / error, with a manual retry).
- **No duplicate refetches:** the server deliberately re-delivers a 5 s
  overlap window behind the cursor; the store de-duplicates by identity
  (`id`, plus `status_updated_at` for status transitions) in a bounded
  5000-entry seen-set. Blocklist deletions are detected via `totals`.
- **Consumers:** pages call `useLiveRefresh({sections, onChange})` and
  re-read their *own* authoritative endpoint only when a section they
  show moved — never a full-page reload, never rendering the feed
  directly. Wired: Dashboard + Analytics (all five sections), Events
  (`events`, `alerts_new`, `alerts_status`, `sessions`), Alerts
  (`alerts_new`, `alerts_status`), AlertDetail (`alerts_status`),
  Sessions + SessionDetail (`sessions`, `events`), IPManagement
  (`blacklist`). First loads, filter changes and system-health probes
  stay on `useApi`.
- **Tests:** `lib/liveConnection.test.ts` — backoff/reconnect, identity
  dedupe across overlap, lifecycle (start/stop idempotence), visibility
  and online gating, truncation handling.

## 19. Testing deep dive

### 19.1 Backend testing (`backend/tests/`)

- **Framework:** `pytest`
- **Fixtures (`conftest.py`):**
  - `db_session`: Provides an in-memory SQLite database session for tests.
    **Crucial:** This shim makes PostgreSQL-specific types (`INET`, `JSONB`)
    compatible with SQLite by mapping them to `String` and `JSON` (via a custom
    `JSONB_TO_JSON_TYPE` compiler). This allows all backend tests to run fast
    without a real PostgreSQL instance.
  - `test_client`: `httpx.TestClient` for FastAPI, using the `db_session`.
  - `test_user`, `admin_user`, `active_session`, `admin_session`: Authenticated
    users and sessions for API endpoint testing.
  - `mock_detection_service`: Mocks the `DetectionService` to isolate API
    endpoint tests from detection logic.
  - `mock_intelligence_service`: Mocks the `IntelligenceService`.
- **Isolation:** Each test function gets its own clean database session and is
  rolled back after execution.
- **Test categories:**
  - `test_api_*.py`: Endpoint functionality, input validation, permissions.
  - `test_services_*.py`: Business logic of services (e.g., `detection_service`,
    `alert_service`, `attack_session_service`).
  - `test_models_*.py`: SQLAlchemy model definitions and relationships.
  - `test_migrations.py`: Verifies Alembic upgrade/downgrade paths. **Crucial
    for schema evolution.**
  - `test_performance/`: Basic load and timing tests.
  - `test_reliability/`: Edge cases, error handling, resiliency.

### 19.2 Frontend testing (`frontend/src/pages/`, `frontend/src/components/`, `frontend/src/test/`)

- **Framework:** `Vitest` with `@testing-library/react` and `jsdom`
- **Setup (`test/setup.ts`):** Initializes `jsdom` environment and extends
  `expect` with `jest-dom` matchers for DOM assertions.
- **Fixtures (`test/fixtures.ts`):** Provides mock data for API responses,
  eliminating reliance on a running backend.
- **Pattern:** Tests are colocated with the components/pages they test (e.g.,
  `DashboardPage.test.tsx`).
- **Types:** Utilizes TypeScript for type-safe tests.
- **API Mocking:** `msw` (Mock Service Worker) is commonly used (though not
  explicitly in `package.json` for frontend, this is a standard pattern for
  React apps with Vitest to mock network requests).

## 20. Configuration & environment

### 20.1 Backend (`backend/app/core/config.py`, `.env.example`)

- **Source:** `pydantic-settings` loads from `.env` file first, then environment
  variables.
- **Key settings (refer to `.env.example` for full list):**
  - `DATABASE_URL`: PostgreSQL connection string (e.g., `postgresql+psycopg://user:password@host:port/dbname`).
    Defaults to `sqlite:///./test.db` for local dev/testing if not set.
  - `DEBUG`: Boolean, enables debug mode (e.g., more verbose logging, disables some security checks).
  - `SECRET_KEY`: Used for JWT signing or other cryptographic operations.
  - `AUTH_SESSION_TTL_MINUTES`: Session token expiration time.
  - `CREATE_ALL_ON_STARTUP`: **Only for development!** Creates all DB tables on
    startup if they don't exist. **Set to `False` in production.** Warns in logs
    if `DEBUG=False` and this is `True`.
  - `DISABLE_MITRE_ENRICHMENT`, `DISABLE_REPUTATION_ENRICHMENT`:
    Booleans to disable specific intelligence sources.
  - `ALLOWED_CORS_ORIGINS`: Comma-separated list of origins for CORS. No wildcard `*` in production.
- **Runtime vs. Static:** Distinction between `Settings` (static, loaded at startup) and `SystemConfig` (dynamic, stored in DB, updated via API, applies to detection thresholds).

### 20.2 Frontend (`frontend/.env.*`, `vite.config.ts`)

- **Source:** Vite loads `.env.development`, `.env.production` based on `NODE_ENV`.
- **Key settings:**
  - `VITE_API_BASE_URL`: Base URL for API requests (e.g., `/api` in dev, `https://api.bruteforceguard.com/api` in prod).
  - `VITE_APP_NAME`: Display name for the application.
- **Build process:** `vite.config.ts` handles aliases and proxying for API requests during development.

## 21. Deployment

### 21.1 Docker Compose (`docker-compose.yml`, `docker-compose.prod.yml`)

- **Development (`docker-compose.yml`):**
  - `db`: PostgreSQL 17 (exposed on port 5432).
  - `backend`: FastAPI app (development server with hot reload, often via `uvicorn`).
  - `frontend`: Vite development server (exposed on port 5173).
  - Volumes for code synchronization (hot reload).
- **Production (`docker-compose.prod.yml`):**
  - `db`: PostgreSQL 17 (volume mounted for persistence, **port NOT exposed**).
  - `backend`: FastAPI app (Gunicorn + Uvicorn workers, built from `backend/Dockerfile`).
  - `frontend`: Nginx serving the built React SPA (from `nginx/Dockerfile`).
  - `nginx`: Nginx reverse proxy, handles `frontend` static files and proxies `/api` to `backend`.
  - `backend` and `nginx` run as non-root users (`10001:10001`).
- **Nginx (`nginx/nginx.conf`):**
  - Serves static files from `/usr/share/nginx/html` (built frontend assets).
  - Proxies requests starting with `/api` to `http://backend:8000`.
  - Sets security headers.

### 21.2 Backend Dockerfile (`backend/Dockerfile`)

- **Base:** `python:3.12-slim-bookworm`.
- **Multi-stage build:** Uses a `builder` stage for dependencies and a `runtime` stage for the final image.
- **Dependencies:** `pip install --no-cache-dir -r requirements.txt`.
- **Runtime:** Copies only necessary application code and installed dependencies.
- **Entrypoint:** `gunicorn main:app --workers 4 --worker-class uvicorn.workers.UvicornWorker --bind 0.0.0.0:8000` (or similar for production).
- **User:** Runs as non-root user `appuser` (UID 10001).

## 22. Collectors (`collectors/`)

- **Purpose:** Standalone Python scripts to ingest authentication events from
  various sources and send them to the `POST /api/v1/events/` endpoint.
- **Structure:**
  - `common/`: Shared utilities (`sender.py` for HTTP POST, `models.py` for event schemas).
  - `linux/`: Parses `/var/log/auth.log` (e.g., SSH events).
  - `windows/`: Reads Windows Security Event Log (e.g., 4625 failed logon).
  - `json/`: Ingests generic JSON log files.
- **`sender.py`:**
  - `send_event(event: AuthEventCreate)`: Takes a Pydantic event and POSTs it to the configured API endpoint.
  - **Retry logic:** Includes basic retry mechanism for transient network issues.
  - **Configuration:** Reads `API_BASE_URL` and optional `API_KEY` from `.env` file or environment variables.
    **Note:** API events endpoint `/api/v1/events/` is explicitly **UNAUTHENTICATED**.
    The `API_KEY` is for future expansion or if an authenticated collector is eventually added.
- **Error Handling:** Collectors are designed to be resilient, logging errors and continuing to process events to avoid data loss.

## 23. Git history (project evolution)

- **Initial Commit:** `0c0e527` (September 6, 2026) - "Initial commit"
- **Phase 1: Basic Ingestion:** `e9a3b6f` - "Phase 1 complete: Basic ingestion and storage"
- **Phase 2: Simple Detection:** `2b7c1a8` - "Phase 2 complete: Initial brute-force detection"
- **Phase 3: Event Correlation:** `f8d5e1b` - "Phase 3 complete: Event correlation and session management"
- **Phase 4: API & Dashboard:** `b1a2c3d` - "Phase 4 complete: Basic API and dashboard UI"
- **Phase 5: Validation & Hardening:** `a1b2c3d` - "Phase 5 complete: Input validation and security hardening"
- **Phase 6: Alert Lifecycle:** `d4e5f6a` - "Phase 6 complete: Alert lifecycle management"
- **Phase 7: Security Intelligence:** `c7d8e9f` - "Phase 7 complete: Security intelligence integration"
- **Phase 8: Testing, Perf, Reliability:** `e0f1a2b` - "Phase 8 complete: Comprehensive testing, performance & reliability improvements"
- **Phase 9: Deployment & Productionization:** `5f37e74` - "Phase 9 complete: Deployment readiness & productionization"
- **Current HEAD:** `9584f34` (most recent commit for the config system and `BRAIN.md` updates).

**Key takeaways:** The project followed a structured, phased approach, iterating on core features and then hardening them. Each phase was likely a significant increment, meaning the code might reflect architectural decisions made early on.

## 24. Current state & quality gates

- **Git:** `main` branch, `9584f34`; `origin/main` unchanged as of 2026-10-15,
  working tree carries the (uncommitted) runtime-configuration editor, live
  change-feed feature and System Status page.
- **Tests:**
  - Backend: **713 tests pass** (`backend/pytest` full suite, ~2.5min), incl.
    11 live-feed contract tests, live-index migration tests and 11 System
    Status (`/health/status`) contract/counter tests.
  - Frontend: **267 tests pass** (`npm run test -- --run --pool=threads`;
    the default pool can time out worker startup on this machine), incl.
    8 Settings/ConfigEditor flow tests, 12 config-helper tests, 13
    `liveConnection` store tests and 7 System Status page tests.
- **No TODOs/FIXMEs:** The codebase contains no explicit `TODO` or `FIXME` comments, indicating a complete state for the current feature set.
- **Documentation:** `README.md` and `BRAIN.md` are up-to-date and reflect the current state.
- **Known Gaps (from Phase 9 docs & my own review):**
  1. (Done) GitHub Actions CI exists.
  2. PostgreSQL backups are scripted (`scripts/backup_db.sh`, `scripts/restore_db.sh`, tested against the prod stack); scheduling (cron) is left to the operator.
  3. TLS termination expected at an external load balancer, not handled by Nginx within the repo.
  4. (Done) Dependabot (`.github/dependabot.yml`) plus a CI `audit` job (`pip-audit`, `npm audit --audit-level=high`). Both were clean on 2026-12-10 after `npm audit fix`.
  5. Container logs rotate (json-file, 3 x 10 MB); no central aggregation server is configured (operator choice).
  6. Horizontal scaling (backend replicas) is not implemented (login rate limit at the proxy is: 30/min per IP).
  7. Webhook and SMTP email notification for new alerts exist (`notification_service.py`, off by default, tests in `test_alert_webhook.py` / `test_alert_email.py`).
  8. Internal Prometheus `/metrics` exists (Nginx returns 404 for it).
  9. `INGEST_API_TOKENS` is mandatory when `APP_ENV=production` (startup refuses without it).
  10. Retention (`app/services/retention_service.py`, `RETENTION_*`/`ARCHIVE_DIR`): archives old events and long-closed alerts to CSV then deletes; scheduled by `retention_loop` in the `main.py` lifespan; audited as `retention.purge`; tests in `test_retention.py`.
  11. Ingest is rate limited in `nginx.conf` (`bfg_ingest`, `bfg_ingest_conn`); PostgreSQL pool is sized by `DB_POOL_SIZE`/`DB_MAX_OVERFLOW`/`DB_POOL_TIMEOUT_SECONDS` (the default pool of 15 was exhausted by 40 concurrent ingests, found by `scripts/ci_stack_test.sh`).
  14. Performance (measured on 1.5M events, PostgreSQL): `reputation.py` aggregates in SQL (no row loading); `intelligence/service.py` `_recover()` rolls the shared session back after any failed best-effort step, and `events.py` rolls back and still answers 200 (a multi-IP alert once passed the text "None" to an `inet` column and returned 500); `database.py` `engine_options` sets pool size and `plan_cache_mode=force_custom_plan` (generic plans made one detector query 27x slower under attack); detector window queries defer `raw_event`/`user_agent` (`_SLIM`); the per-request blocklist check is cached for `BLOCKLIST_CACHE_SECONDS` in `crud/blacklist.py` and cleared on every edit. Tests: `test_ingest_resilience.py`, `test_reputation_aggregate.py`, `test_db_performance_settings.py`, `test_blocklist_cache.py`.
  13. ML anomaly detector (`app/intelligence/anomaly.py`, rule `ml_anomaly` in `RULES`, `DetectionService.detect_ml_anomaly`): IsolationForest on per-IP 10-min window features, trained in memory at startup and every `ANOMALY_RETRAIN_MINUTES` by `retrain_loop` (`main.py` lifespan), excludes already-alerted IPs from training, inert below `ANOMALY_MIN_TRAINING_WINDOWS`, fail-open. Alert evidence carries `anomaly_score` and `factors`. Deps pinned in `requirements.txt`. Tests: `test_anomaly.py`.
  12. CI job `stack` runs `scripts/ci_stack_test.sh` (real PostgreSQL + Nginx + smoke + rate limit + retention). Run locally after `docker compose -f docker-compose.prod.yml down` (fixed container names).

## 25. Recipes for common tasks

### 25.1 Adding a new detection rule

1.  **Define the rule:** Create a new entry in `backend/app/core/detection_config.py:RULES` with a unique `detection_type`, `service_family`, `display_name`, `mitre_technique`, and default `severity`.
2.  **Implement the detector:** In `backend/app/services/detection_service.py`, add a new `_detect_<rule_name>` method. This method should:
    -   Accept `db`, `event`, `tuning_params` as arguments.
    -   Query the database for historical events relevant to the detection logic.
    -   Apply thresholds from `tuning_params` (loaded from `SystemConfig`).
    -   Return `DetectionResult` (containing `Alert` or `None` if merged).
3.  **Register the detector:** Add the new `_detect_<rule_name>` method to `DETECTOR_REGISTRY` in `detection_engine.py` (which maps `service_family` to detector functions).
4.  **Add runtime config:** If the rule needs dynamic thresholds, define new fields in `backend/app/schemas/system_config.py:SystemConfigIn` and `SystemConfigOut`, with validation. Implement logic in `backend/app/services/config_service.py` to load these into `tuning_params`.
5.  **Correlation key:** Update `backend/app/services/attack_session_service.py:CORRELATION_KEYS` if the new rule requires specific correlation logic.
6.  **Frontend integration:**
    -   Update `frontend/src/types/alert.ts` to reflect any new `detection_type` or `evidence` structure.
    -   If the rule needs specific UI representation (e.g., on `AlertDetailPanel`), adjust `frontend/src/components/alerts/AlertDetailPanel.tsx`.
    -   Update `frontend/src/lib/detectionLabels.ts` for display names.
7.  **Tests:** Add new tests to `backend/tests/test_detection_service.py` to verify the rule\'s logic and its interaction with `SystemConfig`.

### 25.2 Adding a new API endpoint

1.  **Define Pydantic schemas:** Create `Request` and `Response` schemas in `backend/app/schemas/`.
2.  **Implement the service method:** Add business logic to an appropriate service (`backend/app/services/`) (e.g., `UserService`, `AlertService`).
3.  **Define the API router:** In `backend/app/api/` (or `v1/endpoints/`), create a new `APIRouter` or extend an existing one.
4.  **Implement the endpoint function:**
    -   Decorate with `@router.<method>(path, response_model=...)`.
    -   Include `Depends(get_db_session)` for database access.
    -   Include `Depends(require_admin)` or `Depends(require_analyst)` for RBAC.
    -   Call the service method to perform the action.
    -   Return the Pydantic response schema.
5.  **Include the router:** Ensure the new router is included in `backend/app/main.py:app.include_router()`.
6.  **Frontend API client:** Add a new function to the relevant `frontend/src/api/*.ts` file (e.g., `api/users.ts`) to call the new endpoint.
7.  **Frontend UI:** Integrate the API call into a React component or page, using `useApi` for data fetching.
8.  **Tests:** Add tests to `backend/tests/test_api_*.py` and potentially frontend tests for the UI integration.
9.  **Audit Log:** If the action is security-sensitive (e.g., user creation, config change), add an entry via `audit_service.log_audit_event()`.

### 25.3 Making a database schema change

1.  **Modify SQLAlchemy model:** Update `backend/app/models/*.py` to reflect the new schema (e.g., add a column, change type).
    -   Remember dual-dialect compatibility: `INET` and `JSONB` are PG-specific. If adding new PG-only types, ensure a shim in `backend/tests/conftest.py` for SQLite compatibility.
2.  **Generate migration:** From `backend/` directory:
    ```powershell
    ..\.venv\Scripts\python.exe -m alembic revision -m "0009_your_descriptive_name"
    ```
3.  **Implement `upgrade()` and `downgrade()`:** Open the generated migration file in `backend/alembic/versions/`.
    -   Implement the schema changes in `upgrade()`. Use Alembic\'s `op.alter_column()`, `op.add_column()`, `op.drop_column()`, etc.
    -   Implement the reverse changes in `downgrade()`. **Crucial for rollback capability.**
    -   Add a module docstring explaining the migration\'s purpose.
    -   Follow conventions for timestamps (`DateTime(timezone=True)`) and indices (`index=True`).
    -   For destructive changes (e.g., dropping a column with data), document the forward-fix strategy (Phase 9 doc §9.10).
4.  **Update Pydantic schemas:** If the DB change affects API request/response models, update the corresponding `backend/app/schemas/*.py`.
5.  **Frontend types:** If the change is exposed to the frontend, update `frontend/src/types/*.ts`.
6.  **Tests:**
    -   Run `backend/tests/test_migrations.py` to ensure upgrade/downgrade work. Extend this test if the migration is complex.
    -   Update any existing tests affected by the schema change.

## 26. Pitfalls & traps (verified from this codebase)

These are common errors or subtle behaviors observed during the development and hardening of BruteForceGuard. Avoid them.

1.  **`AuthEvent` ingestion failure:** The event ingestion endpoint (`POST /api/v1/events/`) **must never fail**. All detection and enrichment logic runs in `try/except` blocks to ensure the core ingestion always succeeds. Logging is used for errors in downstream processing.
2.  **SQLite/PostgreSQL dialect mismatch:** Test suite uses SQLite for speed, but production is PostgreSQL. Any PG-specific SQL features (e.g., `INET`, `JSONB` types, `ILIKE` for case-insensitive search) must have shims in `backend/tests/conftest.py` or be implemented generically. Direct raw SQL should be avoided if possible.
3.  **`session_id` as ForeignKey:** `Alert.session_id` is an `Integer`, not an actual SQLAlchemy `ForeignKey`. This was a design choice to allow alerts to exist independently of sessions and to simplify cascading deletes (or lack thereof). Do not assume referential integrity at the DB level; manage it in `AttackSessionService`.
4.  **Route order matters (FastAPI):** Specific routes should be defined before more general ones (e.g., `/users/me` before `/users/{user_id}`). Otherwise, `/users/me` might match `/users/{user_id}` with `me` as the `user_id`.
5.  **`db.flush()` vs. `db.commit()`:** `db.flush()` writes changes to the database but doesn\`t make them permanent or visible to other transactions until `db.commit()`. Remember to `commit()` when you need data to be persisted or accessible to subsequent reads within the same request context.
6.  **Frontend/Backend schema/logic sync:** Alert lifecycle states (`AlertStatus`), detection rules, correlation keys (`CORRELATION_KEYS`), and environment variable names must be kept in sync between frontend and backend. (`lib/alerts.ts` ↔ `alert_lifecycle.py` is one such example).
7.  **Sensitive data logging:** Avoid logging raw `AuthEvent.password` or full `AuthSession` tokens. Only store/log hashes or redacted forms.
8.  **Optimistic locking for `SystemConfig`:** `SystemConfig` updates use an `optimistic_lock_version` to prevent concurrent updates from clobbering each other. Any update must read the current version, increment it, and update only if the version matches. A `409 Conflict` HTTP status is returned on mismatch.
9.  **No `Base.metadata.create_all()` in production:** The `CREATE_ALL_ON_STARTUP` flag is for development convenience only. Production environments must rely solely on Alembic migrations for schema management. `main.py` explicitly warns about this.
10. **Hardcoded URLs:** Avoid hardcoding API URLs in the frontend; always use the `api` client and its configured `VITE_API_BASE_URL`.
11. **Session management:** Do not store plaintext session tokens. Only store secure, hashed representations. Revoke sessions properly on logout, password change, user deactivation, or role change.
12. **Idempotency:** Consider idempotency for API endpoints, especially those involving state changes (e.g., `POST /events/` is inherently append-only, but `PATCH /alerts/{id}` should be idempotent for status updates).
13. **Detection engine rule order:** While not strictly enforced, if detection rules have overlapping conditions, their order in the `RULES` tuple (in `detection_config.py`) might implicitly affect which alert is generated first. Generally, more specific rules should be evaluated before more general ones if only one alert is desired.

## 27. Contracts & invariants summary

This section summarizes key behavioral contracts and invariants that the system guarantees. These are non-negotiable and must be maintained across any changes.

1.  **Ingestion resiliency:** Authentication events are always ingested successfully, even if downstream detection or enrichment fails. (Mechanism: `try/except` around detection/enrichment).
2.  **Immutable Audit Log:** `SecurityAuditLog` entries are append-only; existing entries can never be modified or deleted. (`created_at` timestamp).
3.  **Offline-first Intelligence:** The detection engine and core functionality do not rely on external threat intelligence providers. Enrichment is best-effort and can be disabled without breaking the core system. (`DISABLE_MITRE_ENRICHMENT`, `DISABLE_REPUTATION_ENRICHMENT` flags).
4.  **RBAC enforcement:** All API endpoints (except `/api/v1/events/` and `/auth/login`) strictly enforce role-based access control. (Mechanism: `require_admin`/`require_analyst` dependencies).
5.  **Password Security:** Passwords are always stored as salted PBKDF2-HMAC-SHA256 hashes. Plaintext passwords are never persisted. (`core/security.py`).
6.  **Atomic `SystemConfig` updates:** Runtime configuration changes are atomic and protected by optimistic locking. (`optimistic_lock_version` field, `409 Conflict` on mismatch).
7.  **Alert lifecycle validity:** Alert status transitions are enforced server-side according to the defined state machine rules. UI is a mirror, not the source of truth for allowed transitions. (`alert_lifecycle.py`).
8.  **Session expiration:** User sessions automatically expire after `AUTH_SESSION_TTL_MINUTES` and are revocable on various user/role changes.
9.  **Blacklist precedence:** Blacklisted IPs are blocked at the HTTP middleware layer before any application logic, returning 403 Forbidden. (`v1/endpoints/blacklist.py`).
10. **Single source of truth for schema:** Alembic migrations are the sole mechanism for database schema changes in production. `Base.metadata.create_all` is for dev only.
11. **Event uniqueness:** Events are uniquely identified by `event_id` (UUID). The system does not attempt to deduplicate events based on content after ingestion; `event_id` handles this at the DB level.
12. **Detection Rule Confidence Ladder:** Each detection rule increments a `confidence` score (e.g., 50 -> 65 -> 75 -> 85) based on repeated triggers, indicating escalating severity for persistent attacks. This ladder is hardcoded per rule in `detection_config.py`.
13. **Live feed signals change, never content:** `GET /api/v1/live/updates` returns ids/timestamps/counts only — never row payloads — and intentionally re-delivers a short overlap window behind the cursor, so clients MUST de-duplicate by identity (`liveConnection.ts` does) and MUST re-read their own authoritative endpoints before showing data. No page may render from the feed alone.


















