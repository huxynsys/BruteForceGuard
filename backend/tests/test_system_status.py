"""System status surface (`GET /health/status`) — the System Status page API.

Pins the contract this feature depends on:

* the endpoint is *authenticated* — richer infrastructure detail is never
  served anonymously, unlike the public liveness/readiness probes;
* every subsystem answers in the strict HEALTHY / DEGRADED / UNAVAILABLE
  vocabulary, derived from real probes (never a hard-coded "healthy");
* a failed probe reports generically — connection strings, credentials and
  tracebacks never reach the response;
* the operational counters move only because the ingestion pipeline moved
  them, and the EPS window closes on every read.
"""

from __future__ import annotations

import copy
import time
from datetime import datetime, timedelta

import pytest
from sqlalchemy.exc import OperationalError

from app.core.metrics import SystemMetrics, system_metrics
from app.services.health_service import HealthService

STATUS_URL = "/health/status"

TRI_STATE = {"HEALTHY", "DEGRADED", "UNAVAILABLE"}

REQUIRED_SUBSYSTEMS = {
    "backend_api",
    "database",
    "detection_engine",
    "event_collector",
    "realtime_connection",
    "notifications",
}

METRIC_KEYS = {
    "last_event_received",
    "events_processed_total",
    "events_per_second",
    "alerts_generated_total",
    "processing_errors_total",
    "queue_depth",
}


class _UnavailableSession:
    """Session stand-in whose every query fails (full database outage)."""

    def execute(self, *args, **kwargs):
        raise OperationalError(
            "SELECT 1",
            {},
            Exception(
                "connection to postgresql+psycopg://bfg_user:supersecret@db:5432/x failed"
            ),
        )

    def scalars(self, *args, **kwargs):
        raise OperationalError("SELECT", {}, Exception("database is gone"))

    def scalar(self, *args, **kwargs):
        raise OperationalError("SELECT", {}, Exception("database is gone"))

    def close(self):
        pass


@pytest.fixture(autouse=True)
def isolate_metrics():
    """Keep the process-global counters hermetic to this file.

    ``system_metrics`` is a module-level singleton shared with the ingestion
    pipeline, so each test snapshots it before and restores it after.
    """
    with system_metrics._lock:
        saved = copy.deepcopy(system_metrics._metrics)
    yield
    with system_metrics._lock:
        system_metrics._metrics.clear()
        system_metrics._metrics.update(saved)


def _post_failure(client, timestamp, **overrides):
    payload = {
        "timestamp": timestamp,
        "source": "linux",
        "source_ip": "10.10.10.10",
        "username": "admin",
        "result": "failure",
        "service": "ssh",
        "port": 22,
    }
    payload.update(overrides)
    response = client.post("/api/v1/events/", json=payload)
    assert response.status_code == 200, response.text
    return response.json()


# ---------------------------------------------------------------------------
# Authentication: the rich surface is not public
# ---------------------------------------------------------------------------


def test_status_requires_a_principal(client):
    response = client.get(STATUS_URL)

    assert response.status_code == 401


def test_public_probes_stay_unauthenticated(client):
    """The liveness/readiness probes must not start demanding credentials."""
    assert client.get("/health").status_code == 200
    assert client.get("/health/ready").status_code == 200


# ---------------------------------------------------------------------------
# Contract: tri-state subsystems, real metrics
# ---------------------------------------------------------------------------


def test_status_reports_every_subsystem_in_the_tri_state(client, reader_headers):
    response = client.get(STATUS_URL, headers=reader_headers)

    assert response.status_code == 200
    body = response.json()

    assert set(body["subsystems"]) == REQUIRED_SUBSYSTEMS
    for key, subsystem in body["subsystems"].items():
        assert subsystem["status"] in TRI_STATE, key
        assert subsystem["name"]
        assert subsystem["details"]
        assert subsystem["last_checked_at"]

    assert body["overall_status"] in TRI_STATE
    assert set(body["metrics"]) == METRIC_KEYS
    # Synchronous pipeline: there is no queue to report, honestly 0.
    assert body["metrics"]["queue_depth"] == 0
    assert body["last_updated_at"]


def test_absent_notifications_never_fail_the_rollup(client, reader_headers):
    """Notifications do not exist — honestly UNAVAILABLE, never "healthy"."""
    body = client.get(STATUS_URL, headers=reader_headers).json()

    notifications = body["subsystems"]["notifications"]
    assert notifications["status"] == "UNAVAILABLE"
    assert "No notification subsystem" in notifications["details"]

    # The optional subsystem is excluded from the overall roll-up: a healthy
    # deployment must not read UNAVAILABLE just because no notifier exists.
    required = (
        "backend_api",
        "database",
        "detection_engine",
        "event_collector",
        "realtime_connection",
    )
    if all(body["subsystems"][key]["status"] == "HEALTHY" for key in required):
        assert body["overall_status"] == "HEALTHY"


def test_detection_engine_reports_its_real_rule_count(client, reader_headers):
    body = client.get(STATUS_URL, headers=reader_headers).json()
    engine = body["subsystems"]["detection_engine"]

    assert engine["status"] == "HEALTHY"
    assert "detection rules compiled" in engine["details"]


# ---------------------------------------------------------------------------
# Failure handling: generic, never leaky
# ---------------------------------------------------------------------------


def test_database_outage_is_unavailable_without_leaking_internals():
    status = HealthService.get_system_status(_UnavailableSession())

    database = status.subsystems["database"]
    assert database.status == "UNAVAILABLE"
    assert database.details == "Database probe failed"
    # Core plumbing is down, so the required roll-up is UNAVAILABLE too.
    assert status.overall_status == "UNAVAILABLE"

    payload = status.model_dump_json()
    assert "supersecret" not in payload
    assert "postgresql+psycopg" not in payload
    assert "bfg_user" not in payload
    assert "Traceback" not in payload


# ---------------------------------------------------------------------------
# Operational counters: moved by the real pipeline
# ---------------------------------------------------------------------------


def test_ingestion_increments_the_event_counter(client):
    before = system_metrics.get_all_metrics()["events_processed_total"]

    _post_failure(client, datetime.now().isoformat() + "Z")

    snapshot = system_metrics.get_all_metrics()
    assert snapshot["events_processed_total"] == before + 1
    assert snapshot["last_event_received"] is not None


def test_a_generated_alert_increments_the_alert_counter(client):
    before = system_metrics.get_all_metrics()["alerts_generated_total"]

    base = datetime.now()
    for i in range(5):
        _post_failure(client, (base + timedelta(seconds=i * 5)).isoformat() + "Z")

    # Five failures in one session fire the single-account brute-force rule.
    assert system_metrics.get_all_metrics()["alerts_generated_total"] >= before + 1


def test_a_failing_detector_counts_a_processing_error(client, monkeypatch):
    import app.services.detection_service as ds

    def explode(self, event, **kwargs):
        raise RuntimeError("simulated detector failure")

    # No service-family filter: this detector is attempted on every failure
    # event, so its explosion is guaranteed to hit the isolation handler.
    monkeypatch.setattr(ds.DetectionService, "detect_low_and_slow", explode)
    before = system_metrics.get_all_metrics()["processing_errors_total"]

    _post_failure(client, datetime.now().isoformat() + "Z")

    assert system_metrics.get_all_metrics()["processing_errors_total"] > before


def test_status_metrics_match_the_live_counters(client, reader_headers):
    """The endpoint must surface the same counters the pipeline incremented."""
    _post_failure(client, datetime.now().isoformat() + "Z")

    body = client.get(STATUS_URL, headers=reader_headers).json()

    assert (
        body["metrics"]["events_processed_total"]
        == system_metrics.get_all_metrics()["events_processed_total"]
    )
    assert body["metrics"]["last_event_received"] is not None


def test_events_per_second_measures_the_window_between_reads(monkeypatch):
    """EPS covers the interval since the previous read, which closes it."""
    # ``time.monotonic()`` ticks coarsely on some platforms (Windows), so
    # microsecond-apart statements can measure as an interval of zero.  Pin
    # the clock: the window opens at t=10s, the first read happens at t=11s.
    ticks = iter([10.0, 11.0, 13.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))

    metrics = SystemMetrics()  # opens the window at t=10s
    metrics.increment_events_processed()
    metrics.increment_events_processed()

    first = metrics.get_all_metrics()  # read at t=11s → 2 events / 1 s
    assert first["events_per_second"] == 2.0
    assert first["events_processed_total"] == 2

    # The window closed on the previous read: with no new events the rate
    # drops to zero (t=13s) while the cumulative totals stay put.
    second = metrics.get_all_metrics()
    assert second["events_per_second"] == 0.0
    assert second["events_processed_total"] == 2
