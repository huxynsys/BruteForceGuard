"""Webhook notifications: right alerts, safe payloads, never harms ingestion."""
import json
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import Settings, settings
from app.services import notification_service as ns

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import seed_demo  # noqa: E402


class _Alert:
    id = 7
    severity = "critical"
    alert_type = "failed_then_success"
    title = "Multiple Failed Logins Followed By Success"
    source_ip = "203.0.113.30"
    username = "deploy"
    service = "ssh"
    risk_score = 58
    mitre_technique = "T1110"
    created_at = datetime(2026, 12, 7, tzinfo=timezone.utc)


@pytest.fixture()
def hook(monkeypatch):
    """Webhook on, delivery run inline and captured instead of sent."""
    sent = []
    monkeypatch.setattr(settings, "alert_webhook_url", "https://hooks.example.com/T000/SECRET", raising=False)
    monkeypatch.setattr(settings, "alert_webhook_min_severity", "critical", raising=False)
    monkeypatch.setattr(ns, "_submit", lambda job: job())
    monkeypatch.setattr(ns, "_post", lambda url, payload, timeout: sent.append((url, payload)))
    return sent


def test_off_by_default(monkeypatch):
    sent = []
    monkeypatch.setattr(ns, "_submit", lambda job: job())
    monkeypatch.setattr(ns, "_post", lambda *a: sent.append(a))
    ns.notify_alert(_Alert())
    assert sent == []


def test_sends_a_critical_alert(hook):
    ns.notify_alert(_Alert())
    assert len(hook) == 1
    payload = hook[0][1]
    assert payload["alert"]["source_ip"] == "203.0.113.30"
    assert "[CRITICAL]" in payload["text"] and payload["text"] == payload["content"]


@pytest.mark.parametrize("severity,expected", [("high", 0), ("critical", 1)])
def test_minimum_severity_is_respected(hook, severity, expected):
    alert = _Alert()
    alert.severity = severity
    ns.notify_alert(alert)
    assert len(hook) == expected


def test_lower_threshold_includes_high(hook, monkeypatch):
    monkeypatch.setattr(settings, "alert_webhook_min_severity", "high", raising=False)
    alert = _Alert()
    alert.severity = "high"
    ns.notify_alert(alert)
    assert len(hook) == 1


def test_attacker_controlled_text_is_flattened_to_one_line(hook):
    alert = _Alert()
    alert.username = "root\n@everyone <http://evil|click>\r\n" + "A" * 500
    ns.notify_alert(alert)
    text = hook[0][1]["text"]
    assert "\n" not in text and "\r" not in text
    assert len(hook[0][1]["alert"]["username"]) <= 120


def test_failures_are_swallowed_and_the_url_is_never_logged(monkeypatch, caplog):
    monkeypatch.setattr(settings, "alert_webhook_url", "https://hooks.example.com/T000/SECRET", raising=False)
    monkeypatch.setattr(ns, "_submit", lambda job: job())

    def boom(*a):
        raise OSError("connection refused")

    monkeypatch.setattr(ns, "_post", boom)
    with caplog.at_level("INFO"):
        ns.notify_alert(_Alert())  # must not raise
    assert "SECRET" not in caplog.text and "hooks.example.com" in caplog.text


def test_invalid_settings_are_rejected():
    for bad in ({"alert_webhook_url": "ftp://x"}, {"alert_webhook_min_severity": "urgent"}):
        with pytest.raises(ValidationError):
            Settings(database_url="sqlite+pysqlite:///:memory:", app_env="development", **bad)


def test_real_http_delivery_to_a_local_server(monkeypatch):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append((self.headers["Content-Type"], json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        ns._deliver(f"http://127.0.0.1:{server.server_port}/hook", ns.build_payload(_Alert()), 3.0)
    finally:
        server.shutdown()
    assert received[0][0] == "application/json"
    assert received[0][1]["alert"]["id"] == 7


def test_ingest_still_works_when_the_webhook_is_dead(client, reader_headers, monkeypatch):
    monkeypatch.setattr(settings, "alert_webhook_url", "http://127.0.0.1:9/dead", raising=False)
    monkeypatch.setattr(ns, "_submit", lambda job: job())  # run inline: worst case for the request
    for events in seed_demo.build_scenarios().values():
        for event in events:
            assert client.post("/api/v1/events/", json=event).status_code == 200
    assert len(client.get("/api/v1/alerts/", headers=reader_headers).json()) == 3


def test_demo_flow_sends_exactly_one_message_for_the_critical_alert(client, hook):
    for events in seed_demo.build_scenarios().values():
        for event in events:
            client.post("/api/v1/events/", json=event)
    assert [p["alert"]["source_ip"] for _, p in hook] == ["203.0.113.30"]


def test_deliveries_run_on_a_bounded_pool():
    assert ns._executor._max_workers == 2
