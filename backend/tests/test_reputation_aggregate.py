"""Reputation is computed by the database, not by loading every event.

Same answers as the earlier object-by-object version, whatever the volume.
"""
from datetime import datetime, timedelta, timezone

from app.intelligence.reputation import ReputationService
from app.models.auth_event import AuthEvent

IP = "198.51.100.7"


def _add(db, *, ip=IP, username="admin", result="failure", service="ssh", at=None):
    db.add(
        AuthEvent(
            timestamp=at or datetime.now(timezone.utc),
            source="test",
            source_ip=ip,
            username=username,
            result=result,
            service=service,
        )
    )


def test_an_ip_with_no_events_has_an_empty_profile(db):
    profile = ReputationService(db).build_profile(IP)
    assert profile["failure_rate"] is None
    assert profile["unique_usernames"] == 0
    assert profile["first_seen"] is None and profile["last_seen"] is None
    assert profile["alert_count"] == 0


def test_counts_and_rates_cover_every_event_without_loading_them(db, monkeypatch):
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    for i in range(30):
        _add(db, username=f"user{i % 5}", service="ssh" if i % 2 else "web", at=t0 + timedelta(minutes=i))
    for i in range(10):
        _add(db, result="success", username="admin", at=t0 + timedelta(hours=1, minutes=i))
    _add(db, ip="203.0.113.1")  # another address must not leak in
    db.commit()

    # Loading rows as objects is exactly what this change removed.
    original = type(db).scalars

    def guarded(self, statement, *args, **kwargs):
        if "auth_events" in str(statement):
            raise AssertionError("reputation must not hydrate AuthEvent rows")
        return original(self, statement, *args, **kwargs)

    monkeypatch.setattr(type(db), "scalars", guarded)
    profile = ReputationService(db).build_profile(IP)

    assert profile["failure_count"] == 30
    assert profile["success_count"] == 10
    assert profile["failure_rate"] == 30 / 40
    assert profile["unique_usernames"] == 6  # user0-4 and admin
    assert profile["unique_services"] == 2
    assert profile["first_seen"] == t0
    assert profile["last_seen"] == t0 + timedelta(hours=1, minutes=9)
    assert profile["first_seen"].tzinfo is not None


def test_blank_and_missing_names_are_not_counted(db):
    _add(db, username="", service="")
    _add(db, username=None, service="")
    _add(db, username="alice", service="")
    db.commit()
    profile = ReputationService(db).build_profile(IP)
    assert profile["unique_usernames"] == 1
    assert profile["unique_services"] == 0
