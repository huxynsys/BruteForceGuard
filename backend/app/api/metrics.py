"""Prometheus scrape endpoint: ``GET /metrics``.

Internal only: the Nginx proxy answers 404 for this path, so it is reachable
just from inside the Docker network (where Prometheus runs). Set
``METRICS_TOKEN`` to also require a bearer token from the scraper.
"""
import hmac
import logging

from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import bearer_token
from app.core.config import settings
from app.core.metrics import system_metrics
from app.db.database import get_db
from app.models import BlacklistedIP
from app.models.alert import Alert
from app.models.attack_session import AttackSession
from app.services.metrics_exposition import Exposition

logger = logging.getLogger(__name__)
router = APIRouter(tags=["System"])

VERSION = "0.5.0"
CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _require_scraper(authorization: str | None = Header(default=None, alias="Authorization")) -> None:
    expected = settings.metrics_token
    if not expected:
        return
    token = bearer_token(authorization) or ""
    if not hmac.compare_digest(token.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"})


@router.get("/metrics", response_class=PlainTextResponse, include_in_schema=False)
def prometheus_metrics(db: Session = Depends(get_db), _: None = Depends(_require_scraper)):
    totals = system_metrics.totals()
    out = Exposition()
    out.metric("info", "gauge", "Build information.", [({"version": VERSION}, 1)])
    out.metric("events_processed_total", "counter", "Authentication events ingested since start.", [(None, totals["events_processed_total"])])
    out.metric("alerts_generated_total", "counter", "Alerts raised since start.", [(None, totals["alerts_generated_total"])])
    out.metric("processing_errors_total", "counter", "Detection pipeline errors since start.", [(None, totals["processing_errors_total"])])
    last = totals["last_event_received"]
    if last is not None:
        out.metric("last_event_timestamp_seconds", "gauge", "Unix time of the last ingested event.", [(None, round(last.timestamp(), 3))])
    try:
        by_status = db.execute(select(Alert.status, func.count()).group_by(Alert.status)).all()
        sessions = db.scalar(select(func.count()).select_from(AttackSession).where(AttackSession.status == "active")) or 0
        blocked = db.scalar(select(func.count()).select_from(BlacklistedIP).where(BlacklistedIP.list_type == "BLOCKLIST")) or 0
        out.metric("alerts", "gauge", "Stored alerts by triage status.", [({"status": str(s)}, n) for s, n in sorted(by_status)])
        out.metric("attack_sessions_active", "gauge", "Attack sessions currently active.", [(None, sessions)])
        out.metric("blocklist_entries", "gauge", "Entries on the IP blocklist.", [(None, blocked)])
        out.metric("database_up", "gauge", "1 when the database answered.", [(None, 1)])
    except Exception:  # noqa: BLE001 - a scrape must still return the counters
        logger.exception("metrics: database queries failed")
        db.rollback()
        out.metric("database_up", "gauge", "1 when the database answered.", [(None, 0)])
    return PlainTextResponse(out.render(), media_type=CONTENT_TYPE, headers={"Cache-Control": "no-store"})
