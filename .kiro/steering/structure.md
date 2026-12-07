---
inclusion: always
---
# Structure

## Layout
- `backend/app/api/` routers (one file per area). Keep them thin.
- `backend/app/services/` business logic: detection, correlation, alerts, audit, auth.
- `backend/app/intelligence/` risk scoring, reputation, MITRE.
- `backend/app/models/` SQLAlchemy models. `backend/app/schemas/` Pydantic models.
- `backend/alembic/versions/` migrations. `backend/tests/` backend tests.
- `frontend/src/pages/` one file per route. `components/<area>/` reusable parts.
- `frontend/src/api/` typed API clients. `types/` shared types. `lib/` pure helpers.
- `frontend/src/hooks/` React hooks. `test/` shared fixtures and setup.
- `collectors/` log shippers. `detection-rules/` rule docs. `docs/` long-form docs.
- `scripts/` (new) demo seeder and other one-off tools.
Reason: routers stay readable and logic stays testable without HTTP.

## Where new code goes
- New endpoint: router in `api/`, logic in `services/`, schema in `schemas/`, test in `backend/tests/`.
- Schema change: a new Alembic migration, never an edit to an old one.
- New screen: page in `pages/`, parts in `components/<area>/`, client in `api/`.
- Demo seeder: `scripts/seed_demo.py`, posting to the public events endpoint.

## Naming
- Python: `snake_case` files and functions, `PascalCase` classes.
- React: `PascalCase.tsx` components, `camelCase.ts` helpers and hooks (`useX`).
- Tests sit next to frontend code as `Name.test.tsx`. Backend tests are `test_*.py`.
- Commit messages: short imperative line, for example `add login page`.

## Housekeeping
- Do not create files in the repo root. Do not commit scratch output (`*_out.txt`, `pytest_*.txt`).
- Delete nothing without asking. Stray files are listed in the spec.
