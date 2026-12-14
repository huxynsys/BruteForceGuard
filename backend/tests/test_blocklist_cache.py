"""The per-request blocklist check is cached briefly and stays correct after edits."""
from ipaddress import ip_address

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import event
from sqlalchemy.orm import Session

import app.main as main_module
from app.core.config import Settings, settings
from app.crud import blacklist as crud
from app.models import BlacklistedIP
from app.schemas.blacklist import BlacklistEntryCreate

IP = "203.0.113.9"


def _block(db, ip=IP):
    return crud.create_blacklist_entry(
        db, BlacklistEntryCreate(entry_type="SINGLE", ip_address=ip, list_type="BLOCKLIST", added_by="t")
    )


@pytest.fixture()
def count_queries(test_engine):
    seen: list[str] = []

    def listener(conn, cursor, statement, *args):
        if "blacklisted_ips" in statement:
            seen.append(statement)

    event.listen(test_engine, "before_cursor_execute", listener)
    yield seen
    event.remove(test_engine, "before_cursor_execute", listener)


@pytest.fixture()
def http(test_engine, monkeypatch, db):
    """A client whose requests come from a real IP, with the middleware on the test database."""

    def session_factory():
        session = Session(bind=test_engine, autoflush=False, autocommit=False)
        try:
            yield session
        finally:
            session.close()

    monkeypatch.setattr(main_module, "get_db", session_factory)
    from app.db.database import get_db

    main_module.app.dependency_overrides[get_db] = session_factory
    monkeypatch.setattr(main_module, "engine", test_engine)
    with TestClient(main_module.app, client=(IP, 50000)) as test_client:
        yield test_client
    main_module.app.dependency_overrides.clear()


# ---------------------------------------------------------------- cache unit
def test_a_verdict_is_remembered_then_expires(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(crud.time, "monotonic", lambda: clock[0])
    assert crud.cached_blacklist_verdict(IP) is None
    crud.remember_blacklist_verdict(IP, False)
    assert crud.cached_blacklist_verdict(IP) is False
    clock[0] += settings.blocklist_cache_seconds + 0.1
    assert crud.cached_blacklist_verdict(IP) is None


def test_zero_seconds_turns_the_cache_off(monkeypatch):
    monkeypatch.setattr(settings, "blocklist_cache_seconds", 0, raising=False)
    crud.remember_blacklist_verdict(IP, True)
    assert crud.cached_blacklist_verdict(IP) is None


def test_memory_is_bounded(monkeypatch):
    monkeypatch.setattr(crud, "_MAX_CACHED_IPS", 3)
    for i in range(10):
        crud.remember_blacklist_verdict(f"198.51.100.{i}", False)
    assert len(crud._verdicts) <= 3


def test_invalid_cache_setting_is_rejected():
    with pytest.raises(ValidationError):
        Settings(blocklist_cache_seconds=-1)
    with pytest.raises(ValidationError):
        Settings(blocklist_cache_seconds=301)


# ---------------------------------------------------------------- edits clear it
def test_blocking_an_ip_takes_effect_immediately(db):
    crud.remember_blacklist_verdict(IP, False)
    _block(db)
    assert crud.cached_blacklist_verdict(IP) is None
    assert crud.is_ip_blacklisted(db, ip_address(IP)) is True


def test_unblocking_an_ip_takes_effect_immediately(db):
    entry = _block(db)
    crud.remember_blacklist_verdict(IP, True)
    crud.delete_blacklist_entry(db, entry.id)
    assert crud.cached_blacklist_verdict(IP) is None
    assert crud.is_ip_blacklisted(db, ip_address(IP)) is False


def test_deleting_a_missing_entry_keeps_the_cache(db):
    crud.remember_blacklist_verdict(IP, False)
    assert crud.delete_blacklist_entry(db, 999_999) is None
    assert crud.cached_blacklist_verdict(IP) is False


# ---------------------------------------------------------------- the middleware
def test_repeat_requests_skip_the_database(http, count_queries):
    assert http.get("/health").status_code == 200
    first = len(count_queries)
    assert first >= 1, "the first request must ask the database"
    for _ in range(5):
        assert http.get("/health").status_code == 200
    assert len(count_queries) == first, "later requests must be answered from the cache"


def test_a_blocked_ip_is_refused_and_unblocking_lets_it_back_in(http, db):
    assert http.get("/health").status_code == 200  # cached as "not blocked"
    entry = _block(db)  # an admin blocks it
    with pytest.raises(Exception) as refused:
        http.get("/health")
    assert "403" in str(refused.value) or "blacklisted" in str(refused.value).lower()
    crud.delete_blacklist_entry(db, entry.id)
    assert http.get("/health").status_code == 200


def test_the_database_is_not_touched_for_a_blocked_ip_after_the_first_check(http, db, count_queries):
    _block(db)
    count_queries.clear()
    for _ in range(3):
        with pytest.raises(Exception):
            http.get("/health")
    assert len(count_queries) <= 2  # one lookup (single + range), then cached
    assert db.query(BlacklistedIP).count() == 1
