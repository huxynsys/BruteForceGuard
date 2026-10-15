"""Aggregates operational health and live metrics for the System Status page.

This is an *authenticated* operator surface (`GET /api/v1/health/status`), kept
separate from the public liveness/readiness probes so it can expose richer
detail (subsystem breakdown, counters) without leaking infrastructure secrets
through the probes.

Everything reported here is derived from a real signal — never a hard-coded
"healthy":

* Database — an actual ``SELECT 1`` round-trip (failure reason stays in the log,
  never in the response).
* Detection engine — the compiled rule set: every rule's detector method must
  resolve on ``DetectionService`` and the rule tuple must be non-empty.
* Backend API — if this code runs, the process is serving traffic.
* Event collectors — collectors are external processes, so their health is
  *inferred* from the recency of the last ingested event; it is reported as
  ``UNKNOWN`` until at least one event has arrived this process lifetime.
* Real-time connection / notifications — reported ``N/A`` because BruteForceGuard
  has no push channel and no notifier; the status is honest, not optimistic.
"""

import datetime

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.metrics import system_metrics
from app.schemas.health import (
    HealthStatus,
    OperationalMetrics,
    SubsystemStatus,
    SystemStatusResponse,
)
from app.services.detection_engine import RULES
from app.services.detection_service import DetectionService

#: An event older than this (seconds) suggests collectors may have stopped.
COLLECTOR_STALE_AFTER_SECONDS = 3600


def _detection_engine_status(now) -> SubsystemStatus:
    """Healthy when every compiled rule maps to a real detector method."""
    missing = [
        rule.detector_name
        for rule in RULES
        if not hasattr(DetectionService, rule.detector_name)
    ]
    if missing:
        return SubsystemStatus(
            name="Detection Engine",
            status="DEGRADED",
            details="Missing detector(s): " + ", ".join(sorted(set(missing))),
            last_checked_at=now,
        )
    if not RULES:
        return SubsystemStatus(
            name="Detection Engine",
            status="DEGRADED",
            details="No detection rules are compiled",
            last_checked_at=now,
        )
    return SubsystemStatus(
        name="Detection Engine",
        status="HEALTHY",
        details=f"{len(RULES)} detection rules compiled",
        last_checked_at=now,
    )


def _collector_status(now) -> SubsystemStatus:
    """Infer collector health from how recently an event was ingested.

    Collectors run as separate processes, so the backend cannot probe them
    directly; the freshest ingested event is the only honest signal available.
    """
    since = system_metrics.seconds_since_last_event()
    if since is None:
        return SubsystemStatus(
            name="Event Collectors",
            status="UNKNOWN",
            details="No events ingested since startup",
            last_checked_at=now,
        )
    if since > COLLECTOR_STALE_AFTER_SECONDS:
        return SubsystemStatus(
            name="Event Collectors",
            status="DEGRADED",
            details=f"No events for {int(since)}s",
            last_checked_at=now,
        )
    return SubsystemStatus(
        name="Event Collectors",
        status="HEALTHY",
        details=f"Last event {int(since)}s ago",
        last_checked_at=now,
    )


class HealthService:
    """Collects subsystem health and operational metrics."""

    @staticmethod
    def get_system_status(db: Session) -> SystemStatusResponse:
        now = datetime.datetime.now(datetime.timezone.utc)

        subsystems = {}

        # --- Database -----------------------------------------------------
        # A failed probe is reported generically; the driver error (which can
        # contain a connection string / credentials) stays in the server log.
        db_status: HealthStatus = "HEALTHY"
        db_details = "Reachable"
        try:
            db.execute(text("SELECT 1")).fetchone()
        except Exception:  # noqa: BLE001 - reported without leaking internals
            db_status = "UNAVAILABLE"
            db_details = "Database probe failed"

        subsystems["database"] = SubsystemStatus(
            name="Database",
            status=db_status,
            details=db_details,
            last_checked_at=now,
        )

        # --- Detection engine ---------------------------------------------
        subsystems["detection_engine"] = _detection_engine_status(now)

        # --- Backend API --------------------------------------------------
        # Reaching this handler means the process is serving requests.
        subsystems["backend_api"] = SubsystemStatus(
            name="Backend API",
            status="HEALTHY",
            details="Serving requests",
            last_checked_at=now,
        )

        # --- Event collectors (inferred) ----------------------------------
        subsystems["event_collector"] = _collector_status(now)

        # --- Real-time connection & notifications -------------------------
        # Honest "N/A": BruteForceGuard has no WebSocket push channel and no
        # notification/alerting integration, so there is nothing to probe.
        subsystems["realtime_connection"] = SubsystemStatus(
            name="Real-time Connection",
            status="N/A",
            details="No push channel in this version (dashboard polls the API)",
            last_checked_at=now,
        )
        subsystems["notifications"] = SubsystemStatus(
            name="Notifications",
            status="N/A",
            details="No notification subsystem configured",
            last_checked_at=now,
        )

        # --- Overall ------------------------------------------------------
        # Only the subsystems the product actually depends on roll up into the
        # overall status; "N/A" features never degrade it.
        critical = [
            subsystems["database"].status,
            subsystems["backend_api"].status,
            subsystems["detection_engine"].status,
        ]
        if "UNAVAILABLE" in critical:
            overall: HealthStatus = "UNAVAILABLE"
        elif "DEGRADED" in critical:
            overall = "DEGRADED"
        else:
            overall = "HEALTHY"

        # --- Operational metrics ------------------------------------------
        data = system_metrics.get_all_metrics()
        metrics = OperationalMetrics(
            last_event_received=data.get("last_event_received"),
            events_processed_total=data["events_processed_total"],
            events_per_second=data["events_per_second"],
            alerts_generated_total=data["alerts_generated_total"],
            processing_errors_total=data["processing_errors_total"],
            queue_depth=0,  # event processing is synchronous — no backlog queue
        )

        return SystemStatusResponse(
            overall_status=overall,
            subsystems=subsystems,
            metrics=metrics,
            last_updated_at=now,
        )
