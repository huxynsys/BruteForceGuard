---
inclusion: always
---
# Tech

## Stack (keep it; do not migrate)
- Backend: Python 3.12, FastAPI, SQLAlchemy 2, Alembic, psycopg 3, pydantic-settings.
- Database: PostgreSQL 17. Tests use in-memory SQLite, so no database is needed to test.
- Frontend: React 19, TypeScript ~6.0, Vite 8, Tailwind CSS 4, React Router 7, Recharts, axios, lucide-react.
- Tests: pytest (backend), Vitest + Testing Library (frontend).
- Deploy: Docker Compose, Nginx reverse proxy serving the built SPA.
Reason: it is built and tested; changing it costs days and risks the demo.

## Do not add without asking
- A new web framework, ORM, state library (Redux, Zustand) or UI kit (MUI, Chakra).
- Any paid or external API, cloud SDK, or AI model.
- New runtime dependencies for small jobs. Prefer the standard library.
Reason: each dependency adds install, security and demo risk. Ask first.

## Run (development)
- Setup: `cp .env.example .env`, then set secrets and `AUTH_BOOTSTRAP_ADMIN_*`.
- Backend: `cd backend && pip install -r requirements.txt -r requirements-dev.txt && alembic upgrade head && uvicorn app.main:app --reload --port 8000`
- Frontend: `cd frontend && npm install && npm run dev` (http://localhost:5173).
- Full stack: `docker compose -f docker-compose.prod.yml up -d --build` (port 8080).

## Test and build
- Backend: `cd backend && python -m pytest -q` (about 3 minutes; run one file while working).
- Frontend: `cd frontend && npm run test -- --run --pool=threads`.
- Lint and build: `npm run lint` and `npm run build` in `frontend/`.
- Run the relevant tests after every task. Never leave a task with a red test.

## Secrets
Keep secrets in `.env` only (gitignored). Never put tokens in code, logs or README.
Reason: the repo will be public. `VITE_*` values are visible in the browser bundle.
