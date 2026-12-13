"""A failed best-effort step must never poison the shared session or fail ingestion.

Found on a real PostgreSQL run, invisible on SQLite (which stores IPs as text):
a multi-IP alert has no single source IP, ``str(None)`` became the text "None",
PostgreSQL rejected it for the ``inet`` column, the transaction was aborted, no
step rolled back, and the request ended in a 500 although the event was saved.
"""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.orm import Session

from app.core.metrics import system_metrics
from app.intelligence.reputation import ReputationService
from app.intelligence.service import IntelligenceService
from app.models.auth_event import AuthEvent


def _spy_rollback(monkeypatch):
    calls = []
    original = Session.rollback

    def spy(self, *args, **kwargs):
        calls.append(1)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Session, "rollback", spy)
    return calls


def test_alert_without_a_single_ip_is_not_looked_up_as_the_text_none(db, alert_factory, monkeypatch):
    seen = []
    monkeypatch.setattr(
        ReputationService, "get_reputation", lambda self, ip: seen.append(ip) or None
    )
    alert = alert_factory(alert_type="distributed_bruteforce", source_ip=None, username="admin")

    IntelligenceService(db).enrich_alert(alert)

    assert "None" not in seen
    assert seen == [] or all(ip for ip in seen)
    assert alert.risk_score is not None  # enrichment still completed


def test_a_failed_reputation_query_rolls_the_session_back(db, monkeypatch):
    rollbacks = _spy_rollback(monkeypatch)

    def boom(self, ip):
        raise RuntimeError("current transaction is aborted")

    monkeypatch.setattr(ReputationService, "get_reputation", boom)

    assert IntelligenceService(db).get_reputation("203.0.113.5") is None
    assert rollbacks, "the failed step must roll the shared session back"


def test_a_failed_enrichment_rolls_back_and_returns_the_alert(db, alert_factory, monkeypatch):
    rollbacks = _spy_rollback(monkeypatch)
    alert = alert_factory(source_ip="203.0.113.5")
    service = IntelligenceService(db)
    monkeypatch.setattr(service, "get_mitre", lambda *_: (_ for _ in ()).throw(RuntimeError("boom")))

    assert service.enrich_alert(alert) is alert
    assert rollbacks


def test_ingest_still_answers_200_and_keeps_the_event_when_enrichment_fails(client, db, monkeypatch):
    rollbacks = _spy_rollback(monkeypatch)

    def boom(self, alert, event=None):
        raise RuntimeError("enrichment is down")

    monkeypatch.setattr(IntelligenceService, "enrich_alert", boom)
    before = system_metrics.snapshot()["processing_errors_total"] if hasattr(system_metrics, "snapshot") else None

    now = datetime.now(timezone.utc)
    codes = []
    for i in range(6):  # six failures for one account raise a brute-force alert
        response = client.post(
            "/api/v1/events/",
            json={
                "timestamp": (now + timedelta(seconds=i)).isoformat(),
                "source": "test",
                "source_ip": "203.0.113.77",
                "username": "victim",
                "result": "failure",
                "service": "ssh",
            },
        )
        codes.append(response.status_code)

    assert codes == [200] * 6
    assert rollbacks, "the failed step must clear the session"
    stored = db.query(AuthEvent).filter(AuthEvent.username == "victim").count()
    assert stored == 6
    if before is not None:
        assert system_metrics.snapshot()["processing_errors_total"] > before
