---
inclusion: always
---
# Workflow rules

## Mode: Autopilot
- Work through the tasks in the spec in order without waiting for approval between them.
- Stop and ask only when a decision needs the owner: scope changes, new dependencies,
  anything that contradicts these steering files, or two reasonable options with real trade-offs.
Reason: the owner works solo and wants progress, not a stream of confirmations.

## Terminal
- You may run commands yourself (tests, builds, git status, dev servers, the seeder).
- After running, say in one line what you ran and whether it passed.
- Ask first before: deleting files, installing or upgrading packages, Docker volume
  or image removal, database changes outside tests, migrations on real data, and pushing.
Reason: these are hard to undo, and the repo will be public.

## Explanations
- Give the code and a one-line summary of what changed. No lectures.
- Explain more only when asked or when a decision needs the owner.

## Tests (strict)
- Every new feature gets tests: logic tests for services and helpers, component tests for UI.
- The demo flow has one end-to-end check. Keep it passing at all times.
- Run the affected tests after each task. A task is done only when they pass.
- Do not weaken or delete an existing test to make it pass. Ask instead.
Reason: a passing suite is how we know the demo will not break.

## Keep it light
- Run one heavy command at a time. Reason: the machine has 7 GB RAM and bogs down.
- While working, run only tests for changed files. Run full suites once per milestone.
- Optimize speed and size without removing features. Show a before and after number.

## Git
- Commit each meaningful change (a task or logical fix) with a short imperative message.
- Run the affected tests first. Never commit a red test, `.env`, or scratch output.
- Push to `origin main` after a finished task. Standing permission. Never force push.
- Nothing changed: no empty commit, no push.
Reason: small commits are easy to undo and show the work.

## Hooks and progress notes
- Use hooks only when they are needed. Do not trigger one on every edit or message.
- Update `progress.md` or spec checkboxes only when a task finished or changed.
Reason: needless runs add noise and slow the work.

## Safety for a public repo
- Never commit `.env`, tokens, passwords or real IPs from logs.
- Do not rewrite the app. Follow the other steering files.
- Use the `reviewer` agent after large changes, before calling a milestone done.
