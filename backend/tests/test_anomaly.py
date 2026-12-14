"""Learned anomaly detection: trains on normal traffic, flags unlike behaviour, explains why."""
import random
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from app.core.config import Settings
from app.intelligence import anomaly
from app.models.alert import Alert
from app.models.auth_event import AuthEvent
from app.services.detection_engine import DetectionEngine
from app.services.detection_service import DetectionService

T0 = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)


def row(offset, user="alice", result="failure", service="api"):
    return SimpleNamespace(timestamp=T0 + timedelta(seconds=offset), username=user, result=result, service=service)


def normal_window(rng):
    """Ordinary traffic: mostly a few good logins, some typos, now and then a typo storm."""
    kind = rng.random()
    users = [f"user{rng.randrange(40)}"]
    if kind < 0.85:
        n_ok, n_bad = rng.randint(1, 4), 0
    elif kind < 0.97:
        n_ok, n_bad = 1, rng.randint(1, 3)
    else:
        n_ok, n_bad = 1, rng.randint(5, 7)
    stamps = sorted(rng.uniform(0, 590) for _ in range(n_ok + n_bad))
    results = ["failure"] * n_bad + ["success"] * n_ok
    rng.shuffle(results)
    return [row(t, users[0], res, rng.choice(["web", "ssh"])) for t, res in zip(stamps, results)]


def attack_window(rng):
    """Machine-regular guessing that stays below the API rule's 20-failure limit."""
    n = rng.randint(12, 19)
    gap = rng.choice([10.0, 15.0, 20.0, 30.0])
    return [row(i * gap + rng.uniform(0, 0.4), f"acct{rng.randrange(6)}", "failure", "api") for i in range(n)]


@pytest.fixture(autouse=True)
def fresh_model():
    anomaly.detector.reset()
    yield
    anomaly.detector.reset()


@pytest.fixture()
def trained():
    rng = random.Random(7)
    windows = [anomaly.window_features(normal_window(rng)) for _ in range(800)]
    assert anomaly.detector.train(windows, sensitivity=0.01, min_windows=300)
    return rng


# ---------------------------------------------------------------- features
def test_features_describe_one_window():
    f = anomaly.window_features([row(0, "a"), row(30, "b"), row(60, "a", "success", "web")])
    assert f["failures"] == 2 and f["distinct_users"] == 2 and f["distinct_services"] == 2
    assert f["failure_rate"] == pytest.approx(2 / 3)
    assert f["top_user_share"] == pytest.approx(2 / 3)
    assert anomaly.window_features([]) is None


def test_machine_regular_timing_has_low_variation():
    regular = anomaly.window_features([row(i * 10) for i in range(10)])
    human = anomaly.window_features([row(t) for t in (0, 3, 40, 41, 200, 205, 450, 600)])
    assert regular["interval_cv"] < 0.01 < human["interval_cv"]


def test_naive_database_timestamps_are_treated_as_utc():
    naive = SimpleNamespace(timestamp=datetime(2026, 12, 10, 12, 0), username="a", result="failure", service="ssh")
    assert anomaly.window_features([naive, naive]) is not None


# ---------------------------------------------------------------- training
def test_it_refuses_to_train_on_too_little_history():
    windows = [anomaly.window_features([row(0)])] * 10
    assert anomaly.detector.train(windows, 0.01, min_windows=300) is False
    assert anomaly.detector.ready is False
    assert anomaly.detector.assess([row(i) for i in range(10)]) is None


def test_detection_quality_on_synthetic_traffic(trained):
    rng = random.Random(99)
    attacks = [anomaly.detector.assess(attack_window(rng)) for _ in range(100)]
    recall = sum(v is not None for v in attacks) / len(attacks)

    normals = [normal_window(rng) for _ in range(1000)]
    scored = [w for w in normals if (f := anomaly.window_features(w))["failures"] >= 5 and f["failure_rate"] >= 0.5]
    flagged_normals = sum(anomaly.detector.assess(w) is not None for w in normals)

    # Attacks below every fixed threshold are caught; ordinary traffic almost never is.
    assert recall >= 0.9, f"recall {recall:.2f}"
    assert flagged_normals / len(normals) <= 0.02, f"{flagged_normals} of {len(normals)} normal windows flagged"
    assert len(scored) > 0  # the false-positive check above really exercised the model


def test_it_catches_a_low_volume_machine_regular_attack_that_no_fixed_rule_would(trained):
    """6-8 failures, regular timing, rotating usernames: far below every rule limit."""
    rng = random.Random(5)
    caught = 0
    for _ in range(100):
        gap = rng.choice([8.0, 12.0, 20.0])
        window = [row(i * gap + rng.uniform(0, 0.3), f"acct{rng.randrange(6)}") for i in range(rng.randint(6, 8))]
        caught += anomaly.detector.assess(window) is not None
    assert caught >= 80, f"caught {caught} of 100"


def test_quiet_or_mostly_successful_windows_are_never_scored(trained):
    assert anomaly.detector.assess([row(i * 5) for i in range(4)]) is None  # too few failures
    mixed = [row(i * 5) for i in range(5)] + [row(100 + i, result="success") for i in range(8)]
    assert anomaly.detector.assess(mixed) is None  # failure rate under 50%


def test_a_verdict_explains_itself(trained):
    verdict = anomaly.detector.assess([row(i * 15) for i in range(18)])
    assert verdict is not None and verdict.decision < 0
    assert verdict.severity in {"medium", "high"} and 50 <= verdict.confidence <= 85
    assert verdict.factors and len(verdict.factors) <= 3
    top = verdict.factors[0]
    assert top["direction"] in {"higher", "lower"} and top["label"]
    assert any(f["feature"] == "failures" and f["direction"] == "higher" for f in verdict.factors)
    assert "Behaviour unlike normal traffic" in anomaly.describe(verdict)


# ---------------------------------------------------------------- database
def _event(db, ip, ts, user="victim", result="failure", service="api"):
    db.add(AuthEvent(timestamp=ts, source="t", source_ip=ip, username=user, result=result, service=service))


def test_training_windows_come_from_events_and_skip_addresses_that_already_alerted(db, alert_factory):
    now = datetime.now(timezone.utc)
    for i in range(4):
        _event(db, "198.51.100.1", now - timedelta(minutes=1, seconds=i), result="success")
    for i in range(6):
        _event(db, "198.51.100.2", now - timedelta(minutes=2, seconds=i))
    _event(db, "198.51.100.3", now - timedelta(days=30), result="success")  # outside the horizon
    db.commit()
    alert_factory(source_ip="198.51.100.2")

    windows = anomaly.build_training_windows(db, days=7, max_events=1000, max_windows=1000, now=now)

    assert len(windows) == 1  # only .1; .2 alerted, .3 is too old
    assert windows[0]["failures"] == 0.0 and windows[0]["distinct_users"] == 1.0


def test_training_caps_the_number_of_windows(db):
    now = datetime.now(timezone.utc)
    for i in range(30):
        _event(db, f"198.51.100.{i + 1}", now - timedelta(minutes=i), result="success")
    db.commit()
    windows = anomaly.build_training_windows(db, days=7, max_events=1000, max_windows=10, now=now)
    assert len(windows) == 10


# ---------------------------------------------------------------- detector + engine
def _attack_events(db, ip="203.0.113.50", n=15, service="api"):
    now = datetime.now(timezone.utc)
    events = []
    for i in range(n):
        _event(db, ip, now - timedelta(seconds=(n - i) * 15), user=f"acct{i % 3}", service=service)
    db.commit()
    return db.scalars(select(AuthEvent).where(AuthEvent.source_ip == ip).order_by(AuthEvent.timestamp.desc())).first()


def test_it_raises_an_ml_alert_with_evidence_and_the_rule_detectors_stay_quiet(db, trained):
    trigger = _attack_events(db)  # 15 failures at the API: under the API rule's limit of 20

    results = DetectionEngine(DetectionService(db)).run(trigger)

    assert [r.rule_id for r in results] == ["ml_anomaly"]
    alert = results[0].alert
    assert alert.alert_type == "ml_anomaly" and alert.mitre_technique == "T1110"
    assert alert.evidence["failure_count"] == 15 and alert.evidence["factors"]
    assert alert.evidence["anomaly_score"] < 0 and alert.evidence["model_windows"] == 800


def test_it_stays_quiet_before_the_model_is_trained(db):
    trigger = _attack_events(db)
    assert DetectionService(db).detect_ml_anomaly(trigger) is None


def test_it_does_not_alert_on_a_success_event(db, trained):
    _attack_events(db)
    ok = AuthEvent(timestamp=datetime.now(timezone.utc), source="t", source_ip="203.0.113.50",
                   username="x", result="success", service="api")
    db.add(ok)
    db.commit()
    assert DetectionService(db).detect_ml_anomaly(ok) is None


def test_it_defers_to_an_active_alert_from_another_detector(db, trained, alert_factory):
    alert_factory(alert_type="single_account_bruteforce", source_ip="203.0.113.50", status="open")
    trigger = _attack_events(db)
    assert DetectionService(db).detect_ml_anomaly(trigger) is None


def test_repeat_detections_fold_into_one_open_alert(db, trained):
    trigger = _attack_events(db)
    service = DetectionService(db)
    first = service.detect_ml_anomaly(trigger)
    second = service.detect_ml_anomaly(trigger)
    assert first is not None and second is None  # merged into the first, not duplicated
    assert db.scalars(select(Alert).where(Alert.alert_type == "ml_anomaly")).all().__len__() == 1


def test_retrain_once_never_raises_and_returns_false_without_data(db, monkeypatch):
    from app.db import database

    monkeypatch.setattr(database, "SessionLocal", lambda: db)
    assert anomaly.retrain_once() is False


# ---------------------------------------------------------------- settings
@pytest.mark.parametrize(
    "field,value",
    [("anomaly_sensitivity", 0.0), ("anomaly_sensitivity", 0.5), ("anomaly_min_training_windows", 10),
     ("anomaly_retrain_minutes", 0), ("anomaly_training_days", 0)],
)
def test_invalid_anomaly_settings_are_rejected(field, value):
    with pytest.raises(ValidationError):
        Settings(**{field: value})
