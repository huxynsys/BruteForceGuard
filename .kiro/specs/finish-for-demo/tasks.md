# Tasks: finish-for-demo

Each task is 10 to 15 minutes. The app runs and tests pass after every task.
Mark done with [x]. Requirement numbers refer to `requirements.md`.

## A. Verify and clean
- [x] 1. Run backend and frontend test suites and the dev stack. Record results and
      confirm each known gap in `requirements.md`. Write findings under "Findings" below.
- [x] 2. Ask the owner, then delete or move the stray files listed in the gaps. Add them to `.gitignore` where needed.
- [x] 3. Run the real stack. Done with `docker-compose.prod.yml` (the dev compose stays db + API only).

## B. Login (req 1 to 3, 10)
- [x] 4. Add `lib/session.ts` with tests (store, read, clear token).
- [x] 5. Add `pages/Login.tsx` with loading and error states, plus component test.
- [x] 6. Add `AuthGate` and the `/login` route. Redirect when no session.
- [x] 7. Add axios request and 401 interceptors in `api/client.ts`, with tests.
- [x] 8. Backend: accept session tokens on triage, audit and IP endpoints. Tests for admin and analyst roles.
- [x] 9. Remove the need for `VITE_*` tokens in the bundle. Update `.env.example` and tests.
- [x] 10. Add login rate limiting with tests.

## C. Seeder and live flow (req 4 to 9)
- [x] 11. Create `scripts/seed_demo.py` with the spray scenario. Test the event builder.
- [x] 12. Add brute-force and failed-then-success scenarios and idempotence test (`--reset` cut).
- [x] 13. Verify alerts appear on the dashboard within 10 seconds. Fix and test if not.
- [x] 14. Verify alert detail shows risk, MITRE, evidence and session. Fix and test gaps.
- [x] 15. Verify triage persists and shows in history. Fix and test gaps.
- [x] 16. Verify IP block listing and enforcement on events. Fix and test gaps.
- [x] 17. Write `test_demo_flow.py` (backend end-to-end) and the frontend flow test.
- [x] 18. Fill in the README "Demo script" with real commands. Run the reviewer agent.

## D. Nice-to-haves (only after C is green)
- [x] 19. DECIDED (owner): keep the light theme. Fixed WCAG AA contrast for muted text and the accent; `design.md` rewritten to match.
- [x] 20. CUT: no restyle (see 19). Login inputs got visible borders.
- [x] 21. CSV export endpoint and button, with tests.
- [x] 22. Webhook notification service and settings field, with tests.
- [x] 23. GitHub Actions CI for backend and frontend tests.
- [x] 24. `/metrics` endpoint (cut first if short on time).

## E. Final (reserve the last 30 minutes)
- [x] 25. Hosted deploy check (from the reviewer; none block the localhost demo):
      DONE: a) ingest token (`INGEST_API_TOKENS`, off = open) b) Nginx overwrites X-Forwarded-For, backend trusts it
      c) placeholder passwords refused in production d) not needed: `.dockerignore` excludes `.env*` e) README note f) smoke script.
      (original notes follow) a) Ingest `POST /events/` has no auth: add an ingest token (seeder `--token`, collectors) or restrict at Nginx.
      b) Backend sees the proxy IP: set nginx `X-Forwarded-For $remote_addr` and uvicorn `FORWARDED_ALLOW_IPS`
         in the prod compose, so login limits and audit use the real client IP. Otherwise a stranger can lock `admin`.
      c) Refuse placeholder `change-this-*` passwords when `APP_ENV=production`.
      d) Guard against `VITE_*` tokens being set in a public build.
      e) After a backend redeploy, restart the proxy (Nginx caches the backend address) or add a resolver.
      f) Before the hosted demo, run `python scripts/smoke_stack.py --base-url <url> --password <admin pw>`.
- [x] 26. Full demo rehearsal from a clean database. Fix only blockers. Run the reviewer agent.

## Findings
Task 1 results:
- Confirmed: the frontend has no login page and no session storage. It sends only
  `VITE_*` tokens (`api/client.ts`).
- Better than expected: the backend already accepts login sessions first, then
  static tokens (`api/deps.py: resolve_principal`). Task 8 shrinks to a test of
  session tokens on triage, audit and IP endpoints. Task 9 stays.
- Risk: `blacklist_middleware` in `main.py` rejects requests by client IP with 403.
  The seeder and the browser must not share the blocked IP. Check in task 16.
- Test results: backend 564 passed (1m53s), frontend 193 passed (README says 212;
  fix the number in task 18), lint clean, build clean. Bundle is light: about 228 KB gzip.
- Run suites one at a time; running both together exhausted the 7 GB of RAM.
- Finding: `POST /events/` has no auth. Fine for the demo, but a public hosted URL lets
  anyone inject events. Decide in task 25 (options: proxy allowlist, or an ingest token).
- Finding: the IP block check uses the TCP client address, not the event `source_ip`. Task 16 fixes it.
- Tasks 13 to 16 verified by code and by `test_demo_flow.py` (live feed polls every 5 s). Blocking
  an IP does not drop its ingested events on purpose: that would delete attack evidence.
- Reviewer run after task 18: fixed the missing alert-page title. Items for task 25 are listed there.
- Test totals now: backend 586, frontend 216.
- REAL STACK RUN (Docker, PostgreSQL 17, Nginx), found by running it, not by the SQLite tests:
  1. No migration created `blacklisted_ips.list_type/added_by/expires_at`: every request returned 500
     on an Alembic-built database. Fixed with migration 0010 plus a model-vs-migration drift test.
  2. Nginx did not proxy `/health/status`: the System Status page got HTML. Fixed in `nginx.conf`.
  3. `/events/groups` returned 500: `ILIKE` on an `inet` column, and `group_key` came back as an
     address object. Fixed in `event_service.py` with a PostgreSQL-dialect test.
  Verified: `scripts/smoke_stack.py` (all endpoints, real DB) and a headless Chrome walk of the UI
  (login redirect, wrong password, sign-in, every page, alert panel, full alert page with risk and
  MITRE, sign out): 19 of 19 pass, no console errors. Recreate-from-scratch also works (`down -v`).
- THEME MISMATCH: the shipped UI is a flat LIGHT theme with a red accent, not dark with a blue accent.
  `:root` in `index.css` holds unused dark tokens; later rules override them. `design.md` was
  written from those tokens. Needs an owner decision before tasks 19 and 20.
- FINAL REHEARSAL (empty DB, `down -v`, real browser, README script step by step): 17 of 17 checks
  pass, 0 browser errors. The critical alert showed on an already-open page 0.3 s after the seeder
  finished (no reload). Tests at the end: backend 643, frontend 220, CI verified on Python 3.12.
- Left open on purpose: TLS and real-client-IP behind a CDN (depends on the host); make
  `INGEST_API_TOKENS` mandatory in production (currently a startup warning).
- Machine has Python 3.14 (project targets 3.12), Node 22, Docker 29. No `.env` yet.
