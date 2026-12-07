# Design: finish-for-demo

## Login (req 1 to 3, 10)
- Backend already issues session tokens (`api/auth.py`, `services/auth_service.py`).
- Frontend: `pages/Login.tsx`, `lib/session.ts` (store token, expose current user),
  an `AuthGate` wrapper in `App.tsx`, and axios interceptors in `api/client.ts`
  that send `Authorization: Bearer <token>` and redirect to `/login` on 401.
- Step 1 checks whether triage and IP-block endpoints accept a session token or only
  the legacy API tokens. If only tokens, extend `api/deps.py` to accept both, so the
  role comes from the logged-in user and no token ships in the bundle.
- Rate limit: small in-memory limiter on `/auth/login` (per IP, 5 attempts per minute).
  Reason: no new dependency, enough for one backend replica.

## Seeder (req 4, 9)
- `scripts/seed_demo.py`: posts events to `POST /api/v1/events/` with `--base-url`,
  `--token` and `--reset` options. Uses only the standard library plus `requests`
  if already in requirements.
- Scenarios use documentation IPs (203.0.113.0/24) so no real addresses appear.
- Event timestamps are generated from "now" so detection windows match.
- `--reset` removes only events tagged with a demo source marker.

## Live alerts and detail (req 5 to 7)
- Existing: `hooks/useLive.ts`, `lib/liveConnection.ts`, `AlertDetailPanel`, triage API.
- Work: verify, fix gaps, and test each step. No new architecture.

## IP block (req 8)
- Existing: `IPManagement.tsx`, `api/blacklist.ts`, middleware enforcement.
- Work: confirm the blocked IP is rejected on `POST /events/` with a clear message.

## End-to-end test (req 11)
- Backend: `backend/tests/test_demo_flow.py` runs seed, detect, alert, triage, block
  against the in-memory app. Frontend: one Vitest flow test with mocked API clients.
  Reason: no browser tooling, so it runs anywhere and fast.

## Look (req 12)
Restyle `index.css` tokens: flat surfaces, 1px borders, 6px radius. Check contrast.

## Extras
CSV export via `GET /alerts/export`, webhook via `services/notify_service.py`
(httpx or urllib, failures never block detection), CI in `.github/workflows/ci.yml`.
