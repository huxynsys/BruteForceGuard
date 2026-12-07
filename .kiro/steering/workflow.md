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
- Explain more only when asked, or when a decision needs the owner's input.

## Tests (strict)
- Every new feature gets tests: logic tests for services and helpers, component tests for UI.
- The demo flow has one end-to-end check. Keep it passing at all times.
- Run the affected tests after each task. A task is done only when they pass.
- Do not weaken or delete an existing test to make it pass. Ask instead.
Reason: a passing suite is how we know the demo will not break.

## Git
- Commit after each meaningful change (one task or one logical fix), not every edit.
- Message: short imperative line, for example `add login page`. One topic per commit.
- Run the affected tests first. Never commit a red test, `.env`, or scratch output.
- Push to `origin main` after a meaningful change (a finished task or group of tasks).
  This is standing permission. Do not force push, and do not rewrite history.
- If nothing changed, do not create an empty commit and do not push.
Reason: a clean history on a public repo shows the work, and small commits are easy to undo.

## Hooks and progress notes
- Use hooks only when they are needed. Do not trigger one on every edit or message.
- Update a progress file (`progress.md` or the spec checkboxes) only when a task
  actually finished or changed. If nothing changed, do not touch it or run it.
Reason: needless runs add noise and slow the work.

## Safety for a public repo
- Never commit `.env`, tokens, passwords or real IPs from logs.
- Do not rewrite the app. Follow product.md, tech.md and structure.md.
- Use the `reviewer` agent after large changes, before calling a milestone done.
