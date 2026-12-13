---
inclusion: always
---
# Product

## Problem
Small businesses and sysadmins cannot afford a SIEM, yet their SSH, RDP and web
logins get brute-forced. BruteForceGuard is a self-hosted, offline detector that
finds these attacks, groups them, and tells an analyst what to do.
Reason: every decision should serve a small team with no security budget.

## Users
Small security teams and sysadmins. One or two people, little time, no SOC.

## Demo flow (must work end to end, in this order)
1. Open the dashboard and log in (admin account).
2. Run the demo seeder: it replays a scripted attack (spray, brute force, success).
3. Alerts appear live on the dashboard without a page reload.
4. Open an alert: show risk score, MITRE technique, evidence and attack session.
5. Triage the alert (change its state).
6. Block the attacking IP in IP Management and show it listed as blocked.

## Must-haves
- The six steps above, repeatable, with no manual database edits.
- A real login screen (the frontend has none today).
- Passing tests for each step, plus one end-to-end check of the whole flow.

## Nice-to-haves (build in this order, only after the must-haves)
1. Demo seeder as one command (also used by step 2).
2. Dashboard polish and CSV/PDF alert export.
3. Webhook or email notification for critical alerts.
4. CI pipeline (GitHub Actions) and a Prometheus metrics endpoint.

## Success criteria (equal weight)
- Technical depth: detection rules, correlation, explainable risk scores.
- Polish: smooth demo, no dead pages, no console errors.
- Real-world use: a small team could deploy it from the README.

## Out of scope
Rewrites, new detection engines, external threat-intel services, a dark mode, restyling the app.
Reason: the engine is done and tested; time goes to the demo path.
