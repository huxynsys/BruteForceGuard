"""GET /metrics: valid Prometheus text, real numbers, optional token, no side effects."""
import re

import pytest

from app.core.config import settings
from app.core.metrics import system_metrics
from app.services.metrics_exposition import Exposition

# One "name{labels} value" line; HELP/TYPE comments are checked separately.
SAMPLE = re.compile(r'^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[^}]*\})? -?\d+(\.\d+)?$')


def _samples(text):
    return {l.split(" ")[0]: float(l.rsplit(" ", 1)[1]) for l in text.splitlines() if l and not l.startswith("#")}


def test_output_is_valid_exposition_format(client):
    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain; version=0.0.4")
    for line in response.text.splitlines():
        assert line.startswith("# HELP ") or line.startswith("# TYPE ") or SAMPLE.match(line), line
    assert response.text.endswith("\n")


def test_every_metric_has_help_and_type(client):
    lines = client.get("/metrics").text.splitlines()
    names = {l.split(" ")[0].split("{")[0] for l in lines if l and not l.startswith("#")}
    for name in names:
        assert f"# HELP {name} " in "\n".join(lines)
        assert f"# TYPE {name} " in "\n".join(lines)


def test_counters_and_gauges_reflect_real_activity(client, alert_factory):
    alert_factory(severity="high")
    alert_factory(severity="critical")
    before = _samples(client.get("/metrics").text)
    system_metrics.increment_events_processed()
    system_metrics.increment_alerts_generated()
    after = _samples(client.get("/metrics").text)
    assert after["bruteforceguard_events_processed_total"] == before["bruteforceguard_events_processed_total"] + 1
    assert after["bruteforceguard_alerts_generated_total"] == before["bruteforceguard_alerts_generated_total"] + 1
    assert after['bruteforceguard_alerts{status="open"}'] == 2
    assert after["bruteforceguard_database_up"] == 1
    assert after["bruteforceguard_last_event_timestamp_seconds"] > 1e9


def test_scraping_does_not_reset_the_status_page_events_per_second(client):
    system_metrics.increment_events_processed()
    client.get("/metrics")
    client.get("/metrics")
    assert system_metrics.get_all_metrics()["events_per_second"] > 0


def test_token_is_enforced_when_configured(client, monkeypatch):
    monkeypatch.setattr(settings, "metrics_token", "scrape-secret", raising=False)
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer scrape-secret"}).status_code == 200


def test_open_when_no_token_is_configured(client):
    assert client.get("/metrics").status_code == 200


def test_label_values_are_escaped():
    out = Exposition()
    out.metric("x", "gauge", "h", [({"k": 'a"b\\c\nd'}, 1)])
    assert 'k="a\\"b\\\\c\\nd"' in out.render()


def test_nginx_never_serves_metrics_publicly():
    from pathlib import Path

    conf = (Path(__file__).resolve().parents[2] / "nginx" / "nginx.conf").read_text()
    assert re.search(r"location = /metrics \{\s*return 404;", conf)


def test_scrape_survives_a_database_failure(client):
    from app.db.database import get_db
    from app.main import app

    class BrokenSession:
        def execute(self, *a, **k):
            raise RuntimeError("db down")

        scalar = execute

        def rollback(self):
            pass

    app.dependency_overrides[get_db] = lambda: BrokenSession()
    try:
        response = client.get("/metrics")
    finally:
        app.dependency_overrides.pop(get_db, None)
    assert response.status_code == 200
    samples = _samples(response.text)
    assert samples["bruteforceguard_database_up"] == 0
    assert "bruteforceguard_events_processed_total" in samples
