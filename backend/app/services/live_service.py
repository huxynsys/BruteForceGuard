"""Live change feed service - "what changed since your cursor?".

One pass over the five change streams the dashboard cares about (new
events, new alerts, alert status transitions, touched attack sessions and
IP-list edits), each a small indexed range query capped at ``limit`` rows
newest-first.  No queues, no push: the caller polls with a cursor it
received from this same endpoint, so clock skew between server and browser
can never drop or duplicate changes on its own (see the overlap window).

Overlap window: the effective cutoff is ``since - CURSOR_OVERLAP_SECONDS``.
A row committed slightly *before* the previous ``server_time`` was returned
(e.g. a transaction still in flight) is therefore still visible on the next
poll instead of being lost forever.  The cost is that rows inside the
overlap are re-delivered; clients are expected to deduplicate by identity
(``id`` plus, for status changes, ``status_updated_at``) - the frontend
``liveConnection`` store does exactly that, which also makes reconnects
duplicate-free.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import BlacklistedIP, IPListType
from app.models.alert import Alert
from app.models.attack_session import AttackSession
from app.models.auth_event import AuthEvent
from app.schemas.live import (
    AlertChange,
    AlertStatusChange,
    BlacklistChange,
    EventChange,
    LiveCounts,
    LiveTotals,
    LiveTruncated,
    LiveUpdatesResponse,
    SessionChange,
)

#: Re-delivery window applied behind the caller's cursor (seconds).
CURSOR_OVERLAP_SECONDS = 5

#: Default and hard cap for each section of the feed (items are newest-first).
LIMIT_DEFAULT = 20
LIMIT_MAX = 50


def _as_utc(value: datetime) -> datetime:
    """Interpret naive datetimes as UTC (SQLite stores UTC without tz)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _cutoff_for(since: datetime | None) -> datetime | None:
    if since is None:
        return None
    return _as_utc(since) - timedelta(seconds=CURSOR_OVERLAP_SECONDS)


def _fetch_capped(db: Session, stmt, limit: int):
    """Run ``stmt`` with the limit plus one row to detect truncation."""
    rows = list(db.scalars(stmt.limit(limit + 1)).all())
    return rows[:limit], len(rows) > limit


def collect_changes(
    db: Session,
    *,
    since: datetime | None,
    limit: int = LIMIT_DEFAULT,
) -> LiveUpdatesResponse:
    """Collect every change newer than ``since`` (None = bootstrap, no replay)."""
    now = datetime.now(timezone.utc)
    cutoff = _cutoff_for(since)

    counts = LiveCounts()
    truncated = LiveTruncated()

    # --- New authentication events -------------------------------------
    events: list[EventChange] = []
    if cutoff is not None:
        stmt = select(AuthEvent).where(AuthEvent.created_at >= cutoff)
        rows, was_truncated = _fetch_capped(
            db, stmt.order_by(AuthEvent.created_at.desc()), limit
        )
        events = [
            EventChange(
                id=row.id,
                timestamp=row.timestamp,
                created_at=_as_utc(row.created_at),
                result=row.result,
                username=row.username,
                source_ip=str(row.source_ip),
                service=row.service,
            )
            for row in rows
        ]
        counts.events = len(events)
        truncated.events = was_truncated

    # --- Newly generated alerts ----------------------------------------
    alerts_new: list[AlertChange] = []
    alerts_status: list[AlertStatusChange] = []
    if cutoff is not None:
        new_stmt = select(Alert).where(Alert.created_at >= cutoff)
        new_rows, new_truncated = _fetch_capped(
            db, new_stmt.order_by(Alert.created_at.desc()), limit
        )
        alerts_new = [
            AlertChange(
                id=row.id,
                alert_type=row.alert_type,
                severity=row.severity,
                title=row.title,
                status=row.status,
                source_ip=str(row.source_ip) if row.source_ip else None,
                username=row.username,
                created_at=_as_utc(row.created_at),
            )
            for row in new_rows
        ]
        counts.alerts_new = len(alerts_new)
        truncated.alerts_new = new_truncated

        # Triage transitions: any alert whose latest status snapshot was
        # written after the cutoff.  A freshly created alert can also match
        # here only if it was triaged in the same window; the sections stay
        # semantically distinct for the UI (fresh detections vs changes).
        status_stmt = select(Alert).where(Alert.status_updated_at >= cutoff)
        status_rows, status_truncated = _fetch_capped(
            db, status_stmt.order_by(Alert.status_updated_at.desc()), limit
        )
        alerts_status = [
            AlertStatusChange(
                id=row.id,
                alert_type=row.alert_type,
                severity=row.severity,
                title=row.title,
                status=row.status,
                status_updated_at=_as_utc(row.status_updated_at),
                status_updated_by=row.status_updated_by,
            )
            for row in status_rows
        ]
        counts.alerts_status = len(alerts_status)
        truncated.alerts_status = status_truncated

    # --- Attack sessions created or touched ----------------------------
    sessions: list[SessionChange] = []
    if cutoff is not None:
        stmt = select(AttackSession).where(AttackSession.last_seen_at >= cutoff)
        rows, was_truncated = _fetch_capped(
            db, stmt.order_by(AttackSession.last_seen_at.desc()), limit
        )
        sessions = [
            SessionChange(
                id=row.id,
                session_type=row.session_type,
                severity=row.severity,
                status=row.status,
                event_count=row.event_count,
                started_at=_as_utc(row.started_at),
                last_seen_at=_as_utc(row.last_seen_at),
            )
            for row in rows
        ]
        counts.sessions = len(sessions)
        truncated.sessions = was_truncated

    # --- IP blocklist / whitelist edits --------------------------------
    blacklist: list[BlacklistChange] = []
    if cutoff is not None:
        stmt = select(BlacklistedIP).where(BlacklistedIP.updated_at >= cutoff)
        rows, was_truncated = _fetch_capped(
            db, stmt.order_by(BlacklistedIP.updated_at.desc()), limit
        )
        for row in rows:
            if row.entry_type == "SINGLE":
                value = str(row.ip_address) if row.ip_address else ""
            elif row.entry_type == "RANGE":
                value = f"{row.ip_range_start}-{row.ip_range_end}"
            else:
                value = row.region_code or ""
            blacklist.append(
                BlacklistChange(
                    id=row.id,
                    list_type=str(row.list_type),
                    entry_type=str(row.entry_type),
                    value=value,
                    updated_at=_as_utc(row.updated_at),
                )
            )
        counts.blacklist = len(blacklist)
        truncated.blacklist = was_truncated

    # Deletions leave no timestamp trace, so the client compares totals
    # between polls to notice removed entries.
    totals = LiveTotals(
        blacklist_total=int(
            db.scalar(select(func.count()).select_from(BlacklistedIP)) or 0
        ),
        blocklist_total=int(
            db.scalar(
                select(func.count())
                .select_from(BlacklistedIP)
                .where(BlacklistedIP.list_type == IPListType.BLOCKLIST.value)
            )
            or 0
        ),
        whitelist_total=int(
            db.scalar(
                select(func.count())
                .select_from(BlacklistedIP)
                .where(BlacklistedIP.list_type == IPListType.WHITELIST.value)
            )
            or 0
        ),
    )

    return LiveUpdatesResponse(
        server_time=now,
        cursor_since=_as_utc(since) if since is not None else None,
        counts=counts,
        truncated=truncated,
        totals=totals,
        events=events,
        alerts_new=alerts_new,
        alerts_status=alerts_status,
        sessions=sessions,
        blacklist=blacklist,
    )

