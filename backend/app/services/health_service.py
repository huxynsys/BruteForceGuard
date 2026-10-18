"""Aggregates operational health and live metrics for the System Status page.

This is an *authenticated* operator surface (`GET /health/status`), kept
separate from the public liveness/readiness probes so it can expose richer
detail (subsystem breakdown, counters) without leaking infrastructure
information through the public probes.

Every reported state derives from a real signal — never a hard-coded
"healthy" — and every subsystem uses the same tri-state vocabulary the UI
renders (HEALTHY / DEGRADED / UNAVAILABLE):

* Backend API — this handler is executing, so the process is serving traffic.
* Database — a timed ``SELECT 1`` round-trip: slow → DEGRADED, failure →
  UNAVAILABLE (the driver error, which can embed the connection string /
  credentials, stays in the server log and never reaches the response).
* Detection engine — the compiled rule set: no rules → UNAVAILABLE, a rule
  whose detector method is missing → DEGRADED, otherwise HEALTHY with the
  rule count.
* Event collectors — inferred from the freshest ingested event (the newer of
  the database's newest ``created_at`` and this process's receipt clock, so
  a restart cannot mask a live collector): fresh → HEALTHY; stale or never
  → DEGRADED with the exact reason (starvation, honestly labelled).
* Real-time connection — the live change-feed query is executed for real;
  failure → UNAVAILABLE.  The browser half of the connection is reported by
  the frontend from its own poll loop.
* Notifications — UNAVAILABLE because no notification subsystem exists in
  this deployment (honest, not optimistic); excluded from the overall
  roll-up because it is optional and not required work.
"""

import datetime
import time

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
from app.services.live_service import collect_changes

#: An event older than this (seconds) suggests collectors may have stopped.
COLLECTOR_STALE_AFTER_SECONDS = 3600

#: A ``SELECT 1`` slower than this (seconds) is reported as DEGRADED.
DB_SLOW_AFTER_SECONDS = 0.25

#: Window (seconds) the live change-feed probe queries — mirrors the feed's
#: own cursor overlap window so the probe exercises the real query path.
FEED_PROBE_WINDOW_SECONDS = 5


def _detection_engine_status(now) -> SubsystemStatus:
    """UNAVAILABLE without compiled rules, DEGRADED when a detector is missing."""
    if not RULES:
        return SubsystemStatus(
            name="Detection Engine",
            status="UNAVAILABLE",
            details="No detection rules are compiled",
            last_checked_at=now,
        )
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
    return SubsystemStatus(
        name="Detection Engine",
        status="HEALTHY",
        details=f"{len(RULES)} detection rules compiled",
        last_checked_at=now,
    )


def _probe_database(db: Session, now) -> SubsystemStatus:
    """Timed ``SELECT 1`` round-trip.

    The driver error (which can embed the connection string / credentials)
    stays in the server log; the response only ever carries a fixed phrase.
    """
    started = time.perf_counter()
    try:
        db.execute(text("SELECT 1")).fetchone()
    except Exception:  # noqa: BLE001 - reported without leaking internals
        return SubsystemStatus(
            name="Database",
            status="UNAVAILABLE",
            details="Database probe failed",
            last_checked_at=now,
        )
    elapsed_ms = int(round((time.perf_counter() - started) * 1000))
    if elapsed_ms > DB_SLOW_AFTER_SECONDS * 1000:
        return SubsystemStatus(
            name="Database",
            status="DEGRADED",
            details=f"Reachable but slow ({elapsed_ms} ms round-trip)",
            last_checked_at=now,
        )
    return SubsystemStatus(
        name="Database",
        status="HEALTHY",
        details=f"Reachable ({elapsed_ms} ms round-trip)",
        last_checked_at=now,
    )


def _as_utc(value: datetime.datetime) -> datetime.datetime:
    """Interpret naive datetimes (SQLite stores UTC) as UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=datetime.timezone.utc)
    return value.astimezone(datetime.timezone.utc)


def _collector_status(db: Session, now) -> SubsystemStatus:
    """Infer collector health from the freshest ingested event.

    Collectors run as separate processes, so the backend cannot probe them
    directly; the newest event is the only honest signal available.  Two
    clocks are combined so a backend restart cannot mask a live collector:
    the database's newest ``created_at`` (durable, restart-safe) and this
    process's receipt clock (fresh even if a write lags).  Never/stale is
    reported as DEGRADED with the exact reason — starvation, not a
    fabricated outage and not an optimistic "healthy".
    """
    candidates: list[datetime.datetime] = []
    try:
        newest = db.execute(
            text("SELECT max(created_at) FROM auth_events")
        ).scalar()
        if newest is not None:
            candidates.append(_as_utc(newest))
    except Exception:  # noqa: BLE001 - fall back to the process-local clock
        pass
    received = system_metrics.last_event_received_at()
    if received is not None:
        candidates.append(_as_utc(received))

    if not candidates:
        return SubsystemStatus(
            name="Event Collector",
            status="DEGRADED",
            details="No events have ever been received - collectors are not delivering",
            last_checked_at=now,
        )
    since = (now - max(candidates)).total_seconds()
    if since > COLLECTOR_STALE_AFTER_SECONDS:
        return SubsystemStatus(
            name="Event Collector",
            status="DEGRADED",
            details=f"No events for {int(since)}s",
            last_checked_at=now,
        )
    return SubsystemStatus(
        name="Event Collector",
        status="HEALTHY",
        details=f"Last event {int(since)}s ago",
        last_checked_at=now,
    )


def _realtime_status(db: Session, now) -> SubsystemStatus:
    """Execute the live change-feed query for real (bounded, indexed).

    The feed is the server half of the real-time connection; the browser
    half is reported by the frontend from its own poll loop.  A failing
    query means the dashboard cannot receive updates, so the subsystem is
    UNAVAILABLE — never optimistically "healthy".
    """
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(
        seconds=FEED_PROBE_WINDOW_SECONDS
    )
    try:
        collect_changes(db, since=cutoff, limit=1)
    except Exception:  # noqa: BLE001 - reported without leaking internals
        return SubsystemStatus(
            name="Real-time Connection",
            status="UNAVAILABLE",
            details="Live change-feed query failed",
            last_checked_at=now,
        )
    return SubsystemStatus(
        name="Real-time Connection",
        status="HEALTHY",
        details="Live change feed responding",
        last_checked_at=now,
    )


class HealthService:
    """Collects subsystem health and operational metrics."""

    @staticmethod
    def get_system_status(db: Session) -> SystemStatusResponse:
        now = datetime.datetime.now(datetime.timezone.utc)

        subsystems = {}

        # --- Backend API --------------------------------------------------
        # Reaching this handler means the process is serving requests.
        subsystems["backend_api"] = SubsystemStatus(
            name="Backend API",
            status="HEALTHY",
            details="Serving requests",
            last_checked_at=now,
        )

        # --- Database (timed probe; failure reason stays in the log) ------
        subsystems["database"] = _probe_database(db, now)

        # --- Detection engine ---------------------------------------------
        subsystems["detection_engine"] = _detection_engine_status(now)

        # --- Event collectors (inferred from ingestion recency) -----------
        subsystems["event_collector"] = _collector_status(db, now)

        # --- Real-time connection (the live feed query, executed) ---------
        subsystems["realtime_connection"] = _realtime_status(db, now)

        # --- Notifications -------------------------------------------------
        # No notifier exists in this deployment, so the honest answer is
        # UNAVAILABLE with the reason spelled out — never a fabricated
        # "healthy".  The subsystem is optional, so it never degrades the
        # overall roll-up below.
        subsystems["notifications"] = SubsystemStatus(
            name="Notifications",
            status="UNAVAILABLE",
            details="No notification subsystem is present in this deployment",
            last_checked_at=now,
        )

        # --- Overall ------------------------------------------------------
        # Worst state across the subsystems the product depends on; the
        # optional (absent) notification subsystem is excluded.
        severity = {"HEALTHY": 0, "DEGRADED": 1, "UNAVAILABLE": 2}
        required = (
            "backend_api",
            "database",
            "detection_engine",
            "event_collector",
            "realtime_connection",
        )
        overall: HealthStatus = max(
            (subsystems[key].status for key in required),
            key=severity.__getitem__,
        )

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
