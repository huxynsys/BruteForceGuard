"""Data retention: archive old rows to CSV, then remove them from the database.

What is purged (older than ``RETENTION_DAYS``):

* ``auth_events``: by ``created_at`` (when the app stored the event).
* ``alerts`` that have been closed (resolved / false positive) for that long,
  measured from the last status change, together with their status history.

What is never purged: open, acknowledged and investigating alerts, attack
sessions, users, configuration, and the security audit log (append-only).

Safety order, per batch: write rows to the CSV, flush and fsync, only then
delete exactly those rows and commit. A failure before the delete leaves the
rows in place (they are archived again next run, so the worst case is a
duplicate line, never a lost row). If the archive folder cannot be written,
nothing is deleted.

Cells go through ``safe_cell`` so a username such as ``=cmd|...`` cannot run as
a spreadsheet formula when the archive is opened.
"""
from __future__ import annotations

import asyncio
import csv
import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Sequence

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.alert import Alert, AlertStatusHistory
from app.models.audit_log import AuditAction, AuditResult
from app.models.auth_event import AuthEvent
from app.services.alert_export import safe_cell
from app.services.alert_lifecycle import CLOSED_STATUSES
from app.services.audit_service import AuditService

logger = logging.getLogger(__name__)

EVENT_COLUMNS = (
    "id", "timestamp", "created_at", "source", "source_ip", "destination_ip",
    "username", "result", "service", "port", "hostname", "user_agent",
    "event_id", "raw_event",
)
ALERT_COLUMNS = (
    "id", "created_at", "severity", "status", "alert_type", "source_ip",
    "username", "service", "risk_score", "risk_level", "mitre_technique",
    "confidence", "title", "description", "evidence", "status_updated_at",
    "status_updated_by", "status_reason", "session_id",
)
HISTORY_COLUMNS = (
    "id", "alert_id", "from_status", "to_status", "changed_at", "changed_by",
    "changed_by_role", "reason",
)


class ArchiveError(RuntimeError):
    """The archive folder cannot be used, so nothing may be deleted."""


@dataclass
class RetentionResult:
    events: int = 0
    alerts: int = 0
    history: int = 0
    files: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return self.events + self.alerts + self.history


def _cell(row: Any, column: str) -> Any:
    value = getattr(row, column, None)
    if isinstance(value, (dict, list)):
        value = json.dumps(value, default=str, sort_keys=True)
    return safe_cell(value)


class _CsvArchive:
    """One CSV file, created lazily on the first batch and fsynced per batch."""

    def __init__(self, path: Path, columns: Sequence[str]):
        self.path = path
        self.columns = columns
        self._handle = None
        self._writer = None

    def write(self, rows: Sequence[Any]) -> None:
        if self._handle is None:
            try:
                self._handle = open(self.path, "x", encoding="utf-8", newline="")
            except OSError as exc:
                raise ArchiveError(f"cannot create {self.path}: {exc}") from exc
            self._writer = csv.writer(self._handle, lineterminator="\r\n")
            self._writer.writerow(self.columns)
        try:
            for row in rows:
                self._writer.writerow([_cell(row, c) for c in self.columns])
            self._handle.flush()
            os.fsync(self._handle.fileno())
        except OSError as exc:
            raise ArchiveError(f"cannot write {self.path}: {exc}") from exc

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None


def _check_archive_dir(directory: Path) -> None:
    try:
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / f".write-test-{os.getpid()}"
        probe.write_text("ok")
        probe.unlink()
    except OSError as exc:
        raise ArchiveError(f"archive folder {directory} is not writable: {exc}") from exc


def run_retention(
    db: Session,
    *,
    days: int,
    archive_dir: str | Path,
    batch_size: int = 5000,
    now: datetime | None = None,
) -> RetentionResult:
    """Archive and delete rows older than ``days``. Raises ``ArchiveError`` if
    the archive cannot be written (nothing is deleted in that case)."""
    if days < 1:
        return RetentionResult()
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    directory = Path(archive_dir)
    _check_archive_dir(directory)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    result = RetentionResult()

    events_file = _CsvArchive(directory / f"auth_events-{stamp}.csv", EVENT_COLUMNS)
    alerts_file = _CsvArchive(directory / f"alerts-{stamp}.csv", ALERT_COLUMNS)
    history_file = _CsvArchive(directory / f"alert_status_history-{stamp}.csv", HISTORY_COLUMNS)
    try:
        # --- events ----------------------------------------------------
        while True:
            rows = db.scalars(
                select(AuthEvent)
                .where(AuthEvent.created_at < cutoff)
                .order_by(AuthEvent.id)
                .limit(batch_size)
            ).all()
            if not rows:
                break
            events_file.write(rows)  # fsynced before the delete below
            db.execute(delete(AuthEvent).where(AuthEvent.id.in_([r.id for r in rows])))
            db.commit()
            result.events += len(rows)

        # --- closed alerts and their history ---------------------------
        closed_since = func.coalesce(Alert.status_updated_at, Alert.created_at)
        while True:
            alerts = db.scalars(
                select(Alert)
                .where(Alert.status.in_(CLOSED_STATUSES), closed_since < cutoff)
                .order_by(Alert.id)
                .limit(batch_size)
            ).all()
            if not alerts:
                break
            ids = [a.id for a in alerts]
            history = db.scalars(
                select(AlertStatusHistory)
                .where(AlertStatusHistory.alert_id.in_(ids))
                .order_by(AlertStatusHistory.id)
            ).all()
            alerts_file.write(alerts)
            if history:
                history_file.write(history)
            if history:
                db.execute(delete(AlertStatusHistory).where(AlertStatusHistory.alert_id.in_(ids)))
            db.execute(delete(Alert).where(Alert.id.in_(ids)))
            db.commit()
            result.alerts += len(alerts)
            result.history += len(history)
    except ArchiveError:
        db.rollback()
        raise
    finally:
        for archive in (events_file, alerts_file, history_file):
            archive.close()
            if archive.path.exists():
                result.files.append(str(archive.path))
    return result


def _audit(db: Session, outcome: AuditResult, detail: dict[str, Any]) -> None:
    try:
        AuditService(db).record(
            action=AuditAction.RETENTION_PURGE,
            result=outcome,
            actor="system",
            actor_role="system",
            target_type="retention",
            detail=detail,
        )
    except Exception:  # noqa: BLE001 - an audit failure must not stop the job
        logger.exception("could not record the retention audit entry")
        db.rollback()


def run_once() -> RetentionResult | None:
    """One scheduled pass with its own database session. Never raises."""
    from app.db.database import SessionLocal

    db = SessionLocal()
    try:
        result = run_retention(
            db,
            days=settings.retention_days,
            archive_dir=settings.retention_archive_dir,
            batch_size=settings.retention_batch_size,
        )
        if result.total:
            logger.info(
                "retention: archived and removed %d events, %d alerts, %d history rows -> %s",
                result.events, result.alerts, result.history, ", ".join(result.files),
            )
            _audit(db, AuditResult.SUCCESS, {
                "days": settings.retention_days,
                "events": result.events,
                "alerts": result.alerts,
                "history": result.history,
                "files": [Path(f).name for f in result.files],
            })
        return result
    except ArchiveError as exc:
        logger.error("retention skipped, nothing was deleted: %s", exc)
        _audit(db, AuditResult.FAILURE, {"days": settings.retention_days, "error": str(exc)[:300]})
        return None
    except Exception:  # noqa: BLE001
        logger.exception("retention run failed")
        db.rollback()
        return None
    finally:
        db.close()


async def retention_loop(first_delay_seconds: float = 20.0) -> None:
    """Run ``run_once`` every ``RETENTION_INTERVAL_MINUTES`` until cancelled."""
    await asyncio.sleep(first_delay_seconds)
    while True:
        await asyncio.to_thread(run_once)
        await asyncio.sleep(settings.retention_interval_minutes * 60)
