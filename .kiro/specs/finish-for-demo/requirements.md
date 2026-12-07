# Requirements: finish-for-demo

Goal: make the six-step demo flow in `product.md` work end to end, repeatably,
on localhost and on a hosted URL. Only gaps in that flow are in scope.

## Known gaps (from reading the code; step 1 verifies each one)
- The frontend has no login page. It sends `VITE_*` tokens baked into the bundle,
  although the backend already has `POST /api/v1/auth/login` and `GET /auth/me`.
- No demo seeder exists. Sample data is only in `collectors/sample_logs/`.
- `docker-compose.yml` has no frontend or proxy. Only the prod compose file does.
- The UI uses neumorphic shadows and large radii, not the flat SOC style in `design.md`.
- Stray files in the repo: `backend/app/services/detection_service.merged.py`,
  `ersHUXYNDesktopBruteForceGuard`, `backend/pytest_err.txt`, `backend/pytest_run.txt`,
  `backend/perf_detect.txt`, `backend/baseline_perf.txt`.
- No CI. No notifications. No metrics endpoint.

## Requirements (EARS style)
1. WHEN an unauthenticated user opens any page, THE app SHALL show a login page.
2. WHEN valid credentials are submitted, THE app SHALL store the session and open the dashboard.
3. WHEN the session expires or is revoked, THE app SHALL return the user to login.
4. WHEN the seeder runs, THE system SHALL post a scripted attack that produces alerts
   for password spraying, brute force and failed-then-success, and a session.
5. WHEN new alerts are created, THE dashboard SHALL show them within 10 seconds, no reload.
6. WHEN an alert is opened, THE page SHALL show risk score, MITRE technique, evidence and session.
7. WHEN an analyst changes an alert's state, THE change SHALL persist and appear in history.
8. WHEN an analyst blocks an IP, THE IP SHALL appear in the blocklist and be rejected by the API.
9. THE seeder SHALL be safe to run twice (repeat detections merge). Reset = recreate the DB volume; a delete endpoint was cut as not worth the risk.
10. THE login SHALL be rate limited so a public demo cannot be brute-forced itself.
11. THE demo path SHALL have an automated end-to-end test that stays green.

## Nice-to-have requirements (after 1 to 11)
12. Dashboard SHALL follow `design.md` (flat panels, AA contrast, focus rings).
13. Alerts SHALL be exportable as CSV.
14. A critical alert SHALL trigger a configurable webhook.
15. CI SHALL run backend and frontend tests on every push. A `/metrics` endpoint SHALL exist.

## Cut list (what I would drop first)
PDF export (CSV is enough), email notifications (webhook only), Prometheus metrics,
Windows collector polish, Phase 10 ideas, any new detection rule.
