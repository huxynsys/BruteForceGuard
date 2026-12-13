"""Retention: old rows are archived to CSV first, then removed; nothing else is."""
import csv
import os
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, settings
from app.models.alert import Alert, AlertStatusHistory
from app.models.audit_log import SecurityAuditLog
from app.models.auth_event import AuthEvent
from app.services import retention_service as rs

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
OLD = NOW - timedelta(days=8)
FRESH = NOW - timedelta(days=2)


def _event(db, created_at, username="root"):
    event = AuthEvent(
        timestamp=created_at,
        source="test",
        source_ip="203.0.113.5",
        username=username,
        result="failure",
        service="ssh",
        created_at=created_at,
    )
    db.add(event)
    db.commit()
    return event


def _count(db, model):
    return db.scalar(select(func.count()).select_from(model))


def _rows(path):
    with open(path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _run(db, tmp_path, days=7):
    return rs.run_retention(db, days=days, archive_dir=tmp_path, now=NOW)


def test_old_events_are_archived_then_deleted(db, tmp_path):
    _event(db, OLD, "old-user")
    _event(db, FRESH, "fresh-user")

    result = _run(db, tmp_path)

    assert result.events == 1
    assert [e.username for e in db.scalars(select(AuthEvent))] == ["fresh-user"]
    files = list(tmp_path.glob("auth_events-*.csv"))
    assert len(files) == 1
    rows = _rows(files[0])
    assert [r["username"] for r in rows] == ["old-user"]


def test_nothing_to_purge_creates_no_files(db, tmp_path):
    _event(db, FRESH)
    result = _run(db, tmp_path)
    assert result.total == 0
    assert list(tmp_path.iterdir()) == []


def test_only_closed_alerts_are_purged(db, tmp_path, alert_factory):
    old_closed = alert_factory(status="resolved")
    old_false = alert_factory(status="false_positive")
    old_open = alert_factory(status="open")
    old_investigating = alert_factory(status="investigating")
    recent_closed = alert_factory(status="resolved")
    for alert in (old_closed, old_false, old_open, old_investigating):
        alert.created_at = OLD
        alert.status_updated_at = OLD
    recent_closed.created_at = OLD
    recent_closed.status_updated_at = FRESH  # closed recently, so kept
    db.commit()

    result = _run(db, tmp_path)

    assert result.alerts == 2
    left = {a.id for a in db.scalars(select(Alert))}
    assert left == {old_open.id, old_investigating.id, recent_closed.id}
    archived = {r["id"] for r in _rows(next(tmp_path.glob("alerts-*.csv")))}
    assert archived == {str(old_closed.id), str(old_false.id)}


def test_alert_history_is_archived_with_its_alert(db, tmp_path, alert_factory):
    alert = alert_factory(status="resolved")
    alert.created_at = OLD
    alert.status_updated_at = OLD
    db.add(AlertStatusHistory(
        alert_id=alert.id, from_status="open", to_status="resolved",
        changed_at=OLD, changed_by="alice", changed_by_role="analyst", reason="fixed",
    ))
    db.commit()

    result = _run(db, tmp_path)

    assert (result.alerts, result.history) == (1, 1)
    assert _count(db, AlertStatusHistory) == 0
    history = _rows(next(tmp_path.glob("alert_status_history-*.csv")))
    assert history[0]["changed_by"] == "alice"


def test_unwritable_archive_deletes_nothing(db, tmp_path):
    _event(db, OLD)
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("x")

    with pytest.raises(rs.ArchiveError):
        rs.run_retention(db, days=7, archive_dir=blocker / "sub", now=NOW)

    assert _count(db, AuthEvent) == 1


def test_failed_write_deletes_nothing(db, tmp_path, monkeypatch):
    _event(db, OLD)

    def broken_fsync(fd):
        raise OSError("disk full")

    monkeypatch.setattr(os, "fsync", broken_fsync)
    with pytest.raises(rs.ArchiveError):
        _run(db, tmp_path)
    assert _count(db, AuthEvent) == 1


def test_spreadsheet_formulas_in_the_archive_are_neutralised(db, tmp_path):
    _event(db, OLD, username="=cmd|' /C calc'!A0")
    _run(db, tmp_path)
    rows = _rows(next(tmp_path.glob("auth_events-*.csv")))
    assert rows[0]["username"].startswith("'=")


def test_batches_cover_every_row(db, tmp_path):
    for i in range(7):
        _event(db, OLD, username=f"user{i}")
    result = rs.run_retention(db, days=7, archive_dir=tmp_path, batch_size=3, now=NOW)
    assert result.events == 7
    assert _count(db, AuthEvent) == 0
    assert len(_rows(next(tmp_path.glob("auth_events-*.csv")))) == 7


def test_audit_log_is_never_purged(db, tmp_path):
    from app.services.audit_service import AuditService

    AuditService(db).record(action="auth.login", result="success", actor="a")
    row = db.scalars(select(SecurityAuditLog)).one()
    assert row is not None
    _run(db, tmp_path)
    assert _count(db, SecurityAuditLog) == 1


def test_run_once_records_an_audit_entry(db, test_engine, tmp_path, monkeypatch):
    _event(db, datetime.now(timezone.utc) - timedelta(days=9))
    monkeypatch.setattr(settings, "retention_days", 7, raising=False)
    monkeypatch.setattr(settings, "retention_archive_dir", str(tmp_path), raising=False)
    from app.db import database
    monkeypatch.setattr(database, "SessionLocal", lambda: Session(bind=test_engine))

    result = rs.run_once()

    assert result is not None and result.events == 1
    entry = db.scalars(select(SecurityAuditLog).where(SecurityAuditLog.action == "retention.purge")).one()
    assert entry.result == "success"
    assert "username" not in str(entry.detail)  # counts and file names only


def test_run_once_failure_is_audited_and_never_raises(db, test_engine, tmp_path, monkeypatch):
    _event(db, datetime.now(timezone.utc) - timedelta(days=9))
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setattr(settings, "retention_days", 7, raising=False)
    monkeypatch.setattr(settings, "retention_archive_dir", str(blocker / "sub"), raising=False)
    from app.db import database
    monkeypatch.setattr(database, "SessionLocal", lambda: Session(bind=test_engine))

    assert rs.run_once() is None
    assert _count(db, AuthEvent) == 1
    entry = db.scalars(select(SecurityAuditLog).where(SecurityAuditLog.action == "retention.purge")).one()
    assert entry.result == "failure"


def test_disabled_by_default():
    assert Settings().retention_days == 0
    assert rs.run_retention.__name__  # importable
    assert rs.RetentionResult().total == 0


@pytest.mark.parametrize("field,value", [
    ("retention_days", -1),
    ("retention_interval_minutes", 0),
    ("retention_batch_size", 10),
])
def test_invalid_settings_are_rejected(field, value):
    with pytest.raises(ValidationError):
        Settings(**{field: value})
