"""Live change feed - cursor-based near-real-time updates (poll, not push).

``GET /api/v1/live/updates?since=<ISO instant>&limit=<1-50>`` reports what
changed in the five streams the dashboard follows: new authentication
events, newly generated alerts, alert status transitions, attack sessions
created/touched and IP blocklist/whitelist edits.

Why polling with a cursor instead of WebSockets/SSE (a deliberate
architecture decision, not an omission):

* every backend handler is a synchronous ``def`` served by Starlette's
  threadpool - a held WS/SSE connection would pin one thread and one open
  DB session per connected tab, turning N analysts into a thread-pool
  exhaustion risk with no added correctness;
* multi-worker / multi-replica deployments would need an external fan-out
  bus (Redis/NATS) to deliver events across processes, which is outside
  this project's verified, deliberately queue-free stack;
* the reverse proxy (nginx) would need extra buffering/timeout tuning for
  streaming responses - another operational knob that can fail silently.

A small conditional GET gives second-level freshness with bounded,
self-healing cost: the browser keeps a server-issued cursor, the server
re-delivers a short overlap window and the client deduplicates by identity,
so reconnects never surface duplicate rows.  ``require_reader`` - the feed
carries the same data any authenticated read of the existing pages already
returns, in slim change summaries.

Bootstrap: calling without ``since`` returns empty sections plus the
current ``server_time`` cursor, so a fresh client never receives a
history replay.
"""

from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import Principal, require_reader
from app.db.database import get_db
from app.schemas.live import LiveUpdatesResponse
from app.services import live_service

router = APIRouter(
    prefix="/api/v1/live",
    tags=["live"],
)


@router.get("/updates", response_model=LiveUpdatesResponse)
def get_live_updates(
    db: Session = Depends(get_db),
    _: Principal = Depends(require_reader),
    since: datetime | None = Query(
        default=None,
        description=(
            "Server-issued cursor (the previous response's `server_time`). "
            "Omit on the first call to bootstrap without replaying history."
        ),
    ),
    limit: int = Query(
        default=live_service.LIMIT_DEFAULT,
        ge=1,
        le=live_service.LIMIT_MAX,
        description="Maximum items returned per change section.",
    ),
) -> LiveUpdatesResponse:
    """Return the changes recorded after the caller's cursor."""
    return live_service.collect_changes(db, since=since, limit=limit)
