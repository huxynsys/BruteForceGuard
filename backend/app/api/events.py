import logging

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.services.notification_service import notify_alert
from app.models.protected_system import ProtectedSystem
from app.services import protected_system_service
from app.api.deps import Principal, require_reader, require_ingest
from app.core.metrics import system_metrics
from app.db.database import get_db
from app.schemas.auth_event import (
    AuthEventCreate,
    AuthEventResponse,
    EventGroupPage,
)
from app.services.event_service import EventService

from app.services.detection_service import DetectionService
from app.services.detection_engine import DetectionEngine
from app.services.attack_session_service import (
    AttackSessionIntegrationService,
)
from app.intelligence.service import IntelligenceService  # Phase 7

logger = logging.getLogger(__name__)


router = APIRouter(
    prefix="/api/v1/events",
    tags=["events"],
)


@router.post("/", response_model=AuthEventResponse)
def create_event(
    event_data: AuthEventCreate,
    db: Session = Depends(get_db),
    system: ProtectedSystem | None = Depends(require_ingest),
):
    """Create an authentication event and run detection."""
    if system is not None:
        # A system token may only report for its own system.
        if event_data.source != system.name:
            raise HTTPException(
                status_code=403,
                detail=f"This token may only send events with source '{system.name}'",
            )
        updates = {}
        if not event_data.service:
            updates["service"] = system.service
        if not event_data.hostname:
            updates["hostname"] = system.domain
        if updates:
            event_data = event_data.model_copy(update=updates)

    # 1. Initialize event service
    event_service = EventService(db)

    # 2. Create the authentication event
    new_event = event_service.create_event(event_data)

    # The event is durable — meter it before detection runs, so ingestion is
    # counted even when every detector subsequently fails.
    system_metrics.increment_events_processed()
    if system is not None:
        protected_system_service.record_event(db, system.id)

    logger.info(
        "Authentication event accepted: id=%s result=%s service=%r username=%r source_ip=%s",
        new_event.id,
        new_event.result,
        new_event.service,
        new_event.username,
        new_event.source_ip,
    )

    # 3. Initialize detection service
    detection_service = DetectionService(db)

    session_integration_service = AttackSessionIntegrationService(db)

    # Phase 7: security-intelligence enrichment (best-effort, never fatal)
    intelligence_service = IntelligenceService(db)

    # 4. Run the configured independent rules. Detector failures remain
    # isolated inside the engine and never prevent event ingestion.
    detection_results = DetectionEngine(detection_service).run(new_event)
    for result in detection_results:
        # The detector persisted an alert; count it before best-effort
        # enrichment so a triage-side failure never hides a generated alert.
        system_metrics.increment_alerts_generated()
        try:
            logger.info(
                "Detection triggered: rule_id=%s type=%s event_id=%s",
                result.rule_id,
                result.detection_type,
                new_event.id,
            )

            # Phase 7: enrich alert with risk / intel / MITRE context.
            intelligence_service.enrich_alert(alert=result.alert, event=new_event)

            session = session_integration_service.process_alert(
                event=new_event,
                alert=result.alert,
                detection_type=result.session_detection_type,
            )

            # Phase 7: aggregate intelligence onto the attack session.
            if session is not None:
                intelligence_service.enrich_session(session)
        except Exception:
            system_metrics.increment_processing_errors()
            logger.exception(
                "Detection result processing failed: rule_id=%s event_id=%s",
                result.rule_id,
                new_event.id,
            )
            # A failed query leaves the shared session's transaction aborted. The
            # event is already committed, so clear the session and carry on: the
            # caller still gets 200 and does not retry (which would duplicate it).
            db.rollback()
        # Notify after enrichment so the message carries the risk score.
        notify_alert(result.alert)

    # 6. Return the created authentication event
    return new_event


@router.get("/", response_model=list[AuthEventResponse])
def list_events(
    db: Session = Depends(get_db),
    _: Principal = Depends(require_reader),
    limit: int = 100,
    skip: int = 0,
):
    """List recent authentication events."""

    event_service = EventService(db)

    return event_service.get_events(
        limit=limit,
        skip=skip,
    )


@router.get("/groups", response_model=EventGroupPage)
def list_event_groups(
    db: Session = Depends(get_db),
    _: Principal = Depends(require_reader),
    search: str | None = None,
    result: str | None = None,
    sort: str = "recent",
    skip: int = 0,
    limit: int = 20,
    events_limit: int = 20,
):
    """Group events by their strongest correlation identifier.

    ``AuthEvent`` has no session linkage (sessions are only reachable via
    ``Alert.session_id``), so groups are keyed by ``source_ip`` — NOT NULL and
    indexed on every event.  Attack context per group (``alert_types``,
    ``session_ids``) is derived from alerts sharing the group's source IP.
    Grouping, filtering, sorting and pagination all happen server-side so the
    browser never receives an unbounded raw event list.

    Registered before ``/{event_id}`` so the int path parameter cannot
    shadow this literal route.
    """
    if result is not None and result not in ("success", "failure"):
        raise HTTPException(
            status_code=422,
            detail="result must be 'success' or 'failure'",
        )
    if sort not in ("recent", "events", "ip"):
        raise HTTPException(
            status_code=422,
            detail="sort must be one of 'recent', 'events', 'ip'",
        )

    event_service = EventService(db)

    items, total = event_service.get_event_groups(
        search=search,
        result=result,
        sort=sort,
        skip=skip,
        limit=limit,
        events_limit=events_limit,
    )

    return {"items": items, "total": total}


@router.get("/{event_id}", response_model=AuthEventResponse)
def get_event(
    event_id: int,
    db: Session = Depends(get_db),
    _: Principal = Depends(require_reader),
):
    """Get a specific authentication event by ID."""

    event_service = EventService(db)

    event = event_service.get_event(event_id)

    if not event:
        raise HTTPException(
            status_code=404,
            detail="Event not found",
        )

    return event