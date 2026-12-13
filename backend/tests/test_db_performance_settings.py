"""Settings and query shapes that keep ingestion fast on PostgreSQL under attack.

Measured on 1.5M rows with one attacking IP owning 300k of them:
* psycopg auto-prepares a statement on its sixth use and PostgreSQL may then reuse a
  generic plan; the single-account detector went from 11 ms to 299 ms.
* the detectors fetched whole rows, including large JSON payloads they never read.
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import event

from app.core.config import settings
from app.db.database import engine_options
from app.models.auth_event import AuthEvent
from app.services.detection_service import DetectionService

PG = "postgresql+psycopg://user:pw@db:5432/bfg"


def test_sqlite_gets_no_pool_or_plan_options():
    assert engine_options("sqlite+pysqlite:///:memory:") == {}


def test_postgres_uses_custom_plans_and_a_sized_pool():
    options = engine_options(PG)
    assert options["connect_args"] == {"options": "-c plan_cache_mode=force_custom_plan"}
    assert options["pool_size"] == settings.db_pool_size
    assert options["max_overflow"] == settings.db_max_overflow
    assert options["pool_timeout"] == settings.db_pool_timeout_seconds


def test_custom_plans_can_be_switched_off_for_poolers_that_reject_startup_options(monkeypatch):
    monkeypatch.setattr(settings, "db_force_custom_plans", False, raising=False)
    assert "connect_args" not in engine_options(PG)


def test_detector_queries_do_not_fetch_payload_columns(db, test_engine):
    now = datetime.now(timezone.utc)
    for i in range(6):
        db.add(
            AuthEvent(
                timestamp=now + timedelta(seconds=i),
                source="test",
                source_ip="203.0.113.9",
                username="victim",
                result="failure",
                service="ssh",
                raw_event={"line": "x" * 500},
                user_agent="Mozilla/5.0",
            )
        )
    db.commit()
    trigger = db.query(AuthEvent).order_by(AuthEvent.id.desc()).first()

    statements: list[str] = []

    def capture(conn, cursor, statement, *args):
        if "FROM auth_events" in statement:
            statements.append(statement)

    event.listen(test_engine, "before_cursor_execute", capture)
    try:
        service = DetectionService(db)
        service.detect_single_account_bruteforce(trigger)
        service.detect_password_spraying(trigger)
        service.detect_distributed_bruteforce(trigger)
        service.detect_low_and_slow(trigger)
        service.get_recent_failures(now + timedelta(seconds=10), 60)
    finally:
        event.remove(test_engine, "before_cursor_execute", capture)

    # Only the time-window scans: a single-row refresh of the triggering event after a
    # commit legitimately reloads every column of that one row.
    window_queries = [
        s for s in statements if "WHERE" in s and "auth_events.timestamp >=" in s.split("WHERE", 1)[1]
    ]
    assert len(window_queries) >= 4, "each detector should have run its window query"
    for statement in window_queries:
        select_list = statement.split("FROM auth_events", 1)[0]
        assert "raw_event" not in select_list
        assert "user_agent" not in select_list
        assert "auth_events.source_ip" in select_list  # the columns detectors do read
